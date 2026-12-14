import { backendOrigin } from "../backend.js";
import { WormholeRemoteClient } from "../remote-client.js";
import {
  buildRemoteCapabilitiesUrl,
  buildSessionProxyUrl,
  buildV2ProxyUrl,
  decodeTargetUrl,
  DEFAULT_REMOTE_ORIGINS,
  googleAccountsDestination,
  parseRemoteFragment,
  proxyCall,
  remoteNavigationDestination,
} from "../url.js";

export function parseFrameParams(search) {
  const params = new URLSearchParams(search || "");
  const rawToken = (params.get("token") || "").trim();
  const isLiveSession = rawToken !== "" && rawToken !== "demo";
  const rawEnc = (params.get("enc") || "").trim().toLowerCase();
  const encodeTarget = rawEnc === "1" || rawEnc === "true";
  const rawAutoNav = (params.get("autonav") || "").trim().toLowerCase();
  const autoNav = rawAutoNav === "1" || rawAutoNav === "true";
  const rawBridge = (params.get("bridge") || "").trim().toLowerCase();
  const bridge = rawBridge === "1" || rawBridge === "true";
  const bridgeOrigin = (params.get("bridge_origin") || "").trim();
  return {
    token: isLiveSession ? rawToken : "demo",
    isLiveSession,
    initialUrl: params.get("url") || "",
    encodeTarget,
    autoNav,
    bridge,
    bridgeOrigin,
  };
}

export function parseTransportMode(search) {
  const params = new URLSearchParams(search || "");
  const raw = (params.get("transport") || params.get("mode") || "").trim().toLowerCase();
  if (raw === "v1" || raw === "http") return "v1";
  if (raw === "remote") return "remote";
  return "v2";
}

export function resolveProxyBase(loc, fallbackOrigin = backendOrigin) {
  if (
    loc &&
    (loc.protocol === "http:" || loc.protocol === "https:") &&
    typeof loc.origin === "string" &&
    loc.origin &&
    loc.origin !== "null"
  ) {
    const baseOrigin = loc.origin.replace(/\/+$/, "");
    const pathname = typeof loc.pathname === "string" ? loc.pathname : "";
    const match = /^(.*)\/frame(?:\/.*)?$/.exec(pathname);
    const prefix = match && match[1] ? match[1].replace(/\/+$/, "") : "";
    return baseOrigin + prefix;
  }
  return (typeof fallbackOrigin === "string" ? fallbackOrigin.trim() : "").replace(/\/+$/, "");
}

export function resolveProxyOrigin(loc, fallbackOrigin = backendOrigin) {
  return resolveProxyBase(loc, fallbackOrigin);
}

export function formatSessionError(reason) {
  switch (reason) {
    case "empty":
      return "Enter a URL to browse.";
    case "missing-origin":
      return "Proxy origin is not configured.";
    case "missing-token":
      return "Browse session token is missing.";
    case "bad-scheme":
      return "Only http and https URLs are supported.";
    default:
      return "Enter a valid http or https URL.";
  }
}

export function buildFrameNavigationUrl({
  proxyBase,
  token,
  targetUrl,
  transportMode = "v2",
  encodeTarget = false,
}) {
  if (transportMode === "v2" || transportMode === "remote") {
    return buildV2ProxyUrl(proxyBase, token, targetUrl, { encodeTarget });
  }
  return buildSessionProxyUrl(proxyBase, token, targetUrl, { encodeTarget });
}

export function buildHandoffV2Url({
  proxyBase,
  token,
  targetUrl,
  encodeTarget = false,
  isPopup = false,
}) {
  const res = buildV2ProxyUrl(proxyBase, token, targetUrl, { encodeTarget });
  if (!res.ok) return null;
  if (!isPopup) return res.url;
  const marker = `/frame/v2/${encodeURIComponent(String(token || "").trim())}/`;
  const idx = res.url.indexOf(marker);
  if (idx === -1) return res.url;
  return res.url.slice(0, idx + marker.length) + "popup/" + res.url.slice(idx + marker.length);
}

function sendSwMessage(worker, payload, timeoutMs = 2000) {
  if (!worker || typeof worker.postMessage !== "function") {
    return Promise.resolve({ ok: false });
  }
  if (typeof MessageChannel === "undefined") {
    worker.postMessage(payload);
    return Promise.resolve({ ok: true });
  }
  return new Promise((resolve) => {
    const channel = new MessageChannel();
    const timer = setTimeout(() => {
      channel.port1.onmessage = null;
      channel.port1.close?.();
      resolve({ ok: true, timedOut: true });
    }, timeoutMs);
    if (typeof timer.unref === "function") timer.unref();
    channel.port1.onmessage = (event) => {
      clearTimeout(timer);
      channel.port1.onmessage = null;
      channel.port1.close?.();
      resolve(event && event.data ? event.data : { ok: true });
    };
    worker.postMessage(payload, [channel.port2]);
  });
}

export async function exportV2Cookies({
  proxyBase,
  token,
  encodeTarget = false,
  worker,
} = {}) {
  if (!worker) return [];
  const res = await sendSwMessage(worker, {
    type: "wormhole:v2-cookies-export",
    proxyBase,
    token,
    encodeTarget: Boolean(encodeTarget),
  });
  return res && Array.isArray(res.cookies) ? res.cookies : [];
}

export async function importV2Cookies({
  proxyBase,
  token,
  encodeTarget = false,
  cookies = [],
  worker,
} = {}) {
  if (!worker) return { ok: false, imported: 0 };
  const res = await sendSwMessage(worker, {
    type: "wormhole:v2-cookies-import",
    proxyBase,
    token,
    encodeTarget: Boolean(encodeTarget),
    cookies: Array.isArray(cookies) ? cookies : [],
  });
  return res || { ok: false, imported: 0 };
}

export async function fetchRemoteCapabilities({
  proxyBase,
  token,
  remoteCapabilities,
  fetchImpl,
} = {}) {
  const fallback = { enabled: false, origins: DEFAULT_REMOTE_ORIGINS.slice() };
  if (remoteCapabilities !== undefined) {
    return {
      enabled: Boolean(remoteCapabilities && remoteCapabilities.enabled),
      origins:
        remoteCapabilities && Array.isArray(remoteCapabilities.origins)
          ? remoteCapabilities.origins
          : DEFAULT_REMOTE_ORIGINS.slice(),
    };
  }
  if (!token || token === "demo") return fallback;
  const capUrl = buildRemoteCapabilitiesUrl(proxyBase, token);
  if (!capUrl.ok) return fallback;
  const fn =
    typeof fetchImpl === "function"
      ? fetchImpl
      : typeof fetch === "function"
        ? fetch
        : null;
  if (!fn) return fallback;
  try {
    const opts = { credentials: "omit" };
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      opts.signal = AbortSignal.timeout(1500);
    }
    const res = await fn(capUrl.url, opts);
    if (!res || !res.ok) return fallback;
    const data = await res.json();
    return {
      enabled: Boolean(data && data.enabled),
      origins:
        data && Array.isArray(data.origins)
          ? data.origins
          : DEFAULT_REMOTE_ORIGINS.slice(),
    };
  } catch {
    return fallback;
  }
}

async function waitForController(swContainer, registration) {
  if (swContainer.controller) {
    return swContainer.controller;
  }
  if (typeof swContainer.addEventListener !== "function") {
    return (registration && (registration.active || registration.installing || registration.waiting)) || null;
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (worker) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (typeof swContainer.removeEventListener === "function") {
        swContainer.removeEventListener("controllerchange", onChange);
      }
      resolve(worker);
    };
    const onChange = () => {
      if (swContainer.controller) {
        finish(swContainer.controller);
      }
    };
    const timer = setTimeout(() => {
      finish(
        swContainer.controller ||
          (registration && (registration.active || registration.installing || registration.waiting)) ||
          null,
      );
    }, 2000);
    if (typeof timer.unref === "function") timer.unref();
    swContainer.addEventListener("controllerchange", onChange);
  });
}

export async function ensureV2ServiceWorker({
  proxyBase,
  token,
  encodeTarget = false,
  enableJsRewriting = undefined,
  bridge = undefined,
  bridgeOrigin = undefined,
  trustedCerts = null,
  rejectUnauthorized = true,
  serviceWorkerContainer = typeof navigator !== "undefined" ? navigator.serviceWorker : null,
} = {}) {
  if (!serviceWorkerContainer || typeof serviceWorkerContainer.register !== "function") {
    throw new Error("Service Worker is not available in this browser context.");
  }
  const cleanBase = (typeof proxyBase === "string" ? proxyBase.trim() : "").replace(/\/+$/, "");
  const swUrl = `${cleanBase}/frame/sw.js`;
  const scope = `${cleanBase}/frame/`;

  const existingController = serviceWorkerContainer.controller || null;
  let registration = null;
  let targetWorker = existingController;
  if (existingController) {
    // Trigger SW registration/update without blocking an already-active controller.
    try {
      Promise.resolve(
        serviceWorkerContainer.register(swUrl, {
          type: "module",
          scope,
        }),
      )
        .then((reg) => {
          registration = reg || null;
        })
        .catch(() => {});
    } catch {
      // Ignore background registration error when controller is already active.
    }
  } else {
    registration = await serviceWorkerContainer.register(swUrl, {
      type: "module",
      scope,
    });
    targetWorker =
      serviceWorkerContainer.controller ||
      (registration && registration.active) ||
      null;
    if (!targetWorker) {
      const readyReg = serviceWorkerContainer.ready ? await serviceWorkerContainer.ready : registration;
      const activeReg = readyReg || registration;
      const controller = await waitForController(serviceWorkerContainer, activeReg);
      targetWorker =
        controller ||
        (activeReg && (activeReg.active || activeReg.waiting || activeReg.installing)) ||
        null;
      if (!targetWorker) return { registration: activeReg, worker: null };
      registration = activeReg;
    }
  }

  const initPayload = {
    type: "wormhole:v2-init",
    proxyBase: cleanBase,
    token,
    encodeTarget: Boolean(encodeTarget),
    trustedCerts,
    rejectUnauthorized: rejectUnauthorized !== false,
  };
  if (enableJsRewriting !== undefined) {
    initPayload.enableJsRewriting = Boolean(enableJsRewriting);
  }
  if (bridge !== undefined) {
    initPayload.bridge = Boolean(bridge);
  }
  if (typeof bridgeOrigin === "string" && bridgeOrigin) {
    initPayload.bridgeOrigin = bridgeOrigin;
  }
  await sendSwMessage(targetWorker, initPayload);
  return { registration, worker: targetWorker };
}

export function initFrame(options = {}) {
  const doc = options.doc || (typeof document !== "undefined" ? document : null);
  const loc = options.loc || (typeof location !== "undefined" ? location : null);
  const win = options.win || (typeof window !== "undefined" ? window : null);
  const nav = options.nav || (typeof navigator !== "undefined" ? navigator : null);
  if (!doc || !loc) return null;

  const {
    token,
    isLiveSession,
    initialUrl,
    encodeTarget,
    autoNav,
    bridge,
    bridgeOrigin,
  } = parseFrameParams(loc.search);
  const demoSection = doc.querySelector("#demo-mode");
  const sessionSection = doc.querySelector("#session-mode");
  const result = doc.querySelector("#result");

  if (!isLiveSession) {
    if (demoSection) demoSection.hidden = false;
    if (sessionSection) sessionSection.hidden = true;

    const openFixture = doc.querySelector("#open-fixture");
    if (openFixture) {
      openFixture.addEventListener("click", () => {
        const call = proxyCall(backendOrigin, token);
        if (!call.ok) {
          result.textContent = call.reason === "missing-origin"
            ? "Backend origin is not configured."
            : "The fixture is the only target.";
          return;
        }
        loc.assign(call.url);
      });
    }
    return { isLiveSession: false, token };
  }

  const searchParams = new URLSearchParams(loc.search || "");
  const rawTransportParam = (searchParams.get("transport") || searchParams.get("mode") || "")
    .trim()
    .toLowerCase();
  const isPopup = (() => {
    const p = (searchParams.get("popup") || "").trim().toLowerCase();
    if (p === "1" || p === "true") return true;
    try {
      return Boolean(win?.frameElement?.getAttribute?.("data-wormhole-popup") === "1");
    } catch {
      return false;
    }
  })();

  const hashStr = loc.hash || "";
  const googleHandoff = hashStr.startsWith("#google=");
  const remoteHandoff = hashStr.startsWith("#remote=");
  const explicitRemoteMode = rawTransportParam === "remote";
  const hideFormForAutoNav =
    googleHandoff ||
    remoteHandoff ||
    Boolean(autoNav && initialUrl) ||
    Boolean(explicitRemoteMode && initialUrl);

  if (demoSection) demoSection.hidden = true;
  if (sessionSection) sessionSection.hidden = hideFormForAutoNav;
  if (doc.documentElement) {
    if (hideFormForAutoNav) doc.documentElement.dataset.autonav = "1";
    else delete doc.documentElement.dataset.autonav;
  }

  const proxyBase = resolveProxyBase(loc, backendOrigin);
  const accounts = doc.querySelector("#google-accounts");
  const link = doc.querySelector("#google-link");
  const remoteViewport = doc.querySelector("#remote-viewport");
  const remoteCanvas = doc.querySelector("#remote-canvas");
  const remoteBackBtn = doc.querySelector("#remote-back");
  const remoteForwardBtn = doc.querySelector("#remote-forward");
  const remoteReloadBtn = doc.querySelector("#remote-reload");
  const remoteReturnBtn = doc.querySelector("#remote-return");
  const remoteStatusEl = doc.querySelector("#remote-status");
  const remoteUrlEl = doc.querySelector("#remote-url");
  const remoteBannerEl = doc.querySelector("#remote-banner");

  function showGoogle(destination) {
    if (!destination || !accounts || !link) {
      if (accounts) accounts.hidden = true;
      link?.removeAttribute("href");
      if (result) result.textContent = "Invalid Google Accounts destination.";
      return;
    }
    if (result) result.textContent = "";
    link.href = destination;
    accounts.hidden = false;
  }

  if (googleHandoff) {
    // Move handling below startRemoteViewport so enabled servers upgrade #google= seamlessly.
  }

  const explicitV2 = rawTransportParam === "v2" || rawTransportParam === "tunnel";
  const swContainer = options.serviceWorkerContainer || (nav && nav.serviceWorker) || null;
  let transportMode = parseTransportMode(loc.search);
  if (
    transportMode === "v2" &&
    !explicitV2 &&
    (!swContainer || typeof swContainer.register !== "function")
  ) {
    transportMode = "v1";
  }

  const v2Config = (win && win.wormholeV2Config) || {};
  const trustedCerts =
    options.trustedCerts !== undefined ? options.trustedCerts : v2Config.trustedCerts || null;
  const rejectUnauthorized =
    options.rejectUnauthorized !== undefined
      ? options.rejectUnauthorized
      : v2Config.rejectUnauthorized !== false;
  const enableJsRewriting =
    options.enableJsRewriting !== undefined
      ? options.enableJsRewriting
      : v2Config.enableJsRewriting;

  let swReadyPromise = null;
  function getSwReadyPromise() {
    if (swReadyPromise) return swReadyPromise;
    if (swContainer && typeof swContainer.register === "function") {
      swReadyPromise = ensureV2ServiceWorker({
        proxyBase,
        token,
        encodeTarget,
        enableJsRewriting,
        bridge,
        bridgeOrigin,
        trustedCerts,
        rejectUnauthorized,
        serviceWorkerContainer: swContainer,
      });
    } else {
      swReadyPromise = Promise.reject(
        new Error("Service Worker is required for ?transport=v2 navigation."),
      );
    }
    swReadyPromise.catch(() => {});
    return swReadyPromise;
  }

  if (transportMode === "v2") {
    getSwReadyPromise();
  }

  let capabilitiesPromise = null;
  function getCapabilities() {
    if (!capabilitiesPromise) {
      capabilitiesPromise = fetchRemoteCapabilities({
        proxyBase,
        token,
        remoteCapabilities: options.remoteCapabilities,
        fetchImpl: options.fetchImpl,
      });
    }
    return capabilitiesPromise;
  }

  const buildUrl = (targetUrl, mode = transportMode) =>
    buildFrameNavigationUrl({ proxyBase, token, targetUrl, transportMode: mode, encodeTarget });
  const clients =
    googleHandoff || remoteHandoff || explicitRemoteMode
      ? null
      : clientModule?.createFrameClients(win, {
          proxyBase,
          token,
          encodeTarget,
          transportMode,
          trustedCerts,
          rejectUnauthorized,
        });
  if (win) {
    win.wormholeV2 = {
      mode: transportMode,
      ensureServiceWorker: () => getSwReadyPromise(),
      buildNavigationUrl: (targetUrl) => buildUrl(targetUrl),
    };
  }

  const form = doc.querySelector("#browse-form");
  const input = doc.querySelector("#target-url");

  function postBridge(payload) {
    if (!bridge || !win?.parent || win.parent === win) return;
    try {
      win.parent.postMessage(payload, bridgeOrigin || "*");
    } catch {
      // Ignore cross-origin parent notification error.
    }
  }

  function showRemoteBanner(message) {
    if (remoteBannerEl) {
      remoteBannerEl.textContent = message || "";
      remoteBannerEl.hidden = !message;
    } else if (result && message) {
      result.textContent = message;
    }
  }

  let activeRemoteClient = null;
  let toolbarWired = false;
  let activeRemoteUrl = "";
  let handoffInProgress = false;
  let remoteDocId = "";

  function wireRemoteToolbar() {
    if (toolbarWired) return;
    toolbarWired = true;
    remoteBackBtn?.addEventListener("click", () => activeRemoteClient?.back());
    remoteForwardBtn?.addEventListener("click", () => activeRemoteClient?.forward());
    remoteReloadBtn?.addEventListener("click", () => activeRemoteClient?.reload());
    remoteReturnBtn?.addEventListener("click", () => {
      if (!activeRemoteClient || !activeRemoteClient.requestHandoff()) {
        const fallbackTarget = activeRemoteUrl || initialUrl || "";
        const v2Url = fallbackTarget
          ? buildHandoffV2Url({
              proxyBase,
              token,
              targetUrl: fallbackTarget,
              encodeTarget,
              isPopup,
            })
          : null;
        if (v2Url) {
          if (typeof loc.replace === "function") loc.replace(v2Url);
          else loc.assign(v2Url);
        }
      }
    });
    win?.addEventListener?.("pagehide", () => {
      activeRemoteClient?.close(1000, "pagehide");
    });
  }

  async function startRemoteViewport(targetUrl) {
    if (!targetUrl) {
      if (result) result.textContent = "Invalid remote browser destination.";
      showRemoteBanner("Invalid remote browser destination.");
      return null;
    }
    handoffInProgress = false;
    activeRemoteUrl = targetUrl;
    remoteDocId = `remote-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    if (demoSection) demoSection.hidden = true;
    if (sessionSection) sessionSection.hidden = true;
    if (accounts) accounts.hidden = true;
    if (remoteViewport) remoteViewport.hidden = false;
    if (doc.documentElement) {
      doc.documentElement.dataset.remote = "1";
    }
    if (result) result.textContent = "";
    showRemoteBanner("");
    if (remoteStatusEl) remoteStatusEl.textContent = "Connecting…";
    if (remoteUrlEl) {
      remoteUrlEl.textContent = targetUrl;
      remoteUrlEl.title = targetUrl;
    }
    if (remoteBackBtn) remoteBackBtn.disabled = true;
    if (remoteForwardBtn) remoteForwardBtn.disabled = true;

    wireRemoteToolbar();

    postBridge({
      type: "wormhole:loading",
      url: targetUrl,
      title: "",
      docId: remoteDocId,
    });

    let swWorker = swContainer?.controller || null;
    const cookiesPromise = (async () => {
      if (!swContainer || (typeof swContainer.register !== "function" && !swContainer.controller)) {
        return [];
      }
      try {
        if (swContainer.controller) {
          swWorker = swContainer.controller;
          if (typeof swContainer.register === "function") {
            getSwReadyPromise()
              .then((swInfo) => {
                if (swInfo && swInfo.worker) swWorker = swInfo.worker;
              })
              .catch(() => {});
          }
        } else if (typeof swContainer.register === "function") {
          const swInfo = await getSwReadyPromise();
          swWorker = (swInfo && swInfo.worker) || swContainer.controller || null;
        }
        if (!swWorker) return [];
        const exported = await exportV2Cookies({
          proxyBase,
          token,
          encodeTarget,
          worker: swWorker,
        });
        return Array.isArray(exported) ? exported : [];
      } catch {
        // Proceed without SW cookies if SW is unavailable.
        return [];
      }
    })();

    if (activeRemoteClient) {
      activeRemoteClient.close(1000, "restart");
      activeRemoteClient = null;
    }

    let firstNavSent = false;
    let lastNavUrl = "";
    const returnMode = rawTransportParam === "v1" ? "v1" : "v2";

    const client = new WormholeRemoteClient({
      proxyBase,
      token,
      url: targetUrl,
      canvas: remoteCanvas,
      returnMode,
      cookiesPromise,
      win,
      WebSocketImpl: options.WebSocketImpl,
      ResizeObserverImpl: options.ResizeObserverImpl,
      createImageBitmapImpl: options.createImageBitmapImpl,
      ImageImpl: options.ImageImpl,
      URLImpl: options.URLImpl,
      BlobImpl: options.BlobImpl,
      onReady(msg) {
        if (remoteStatusEl) remoteStatusEl.textContent = "Remote";
        if (msg && typeof msg.url === "string" && msg.url) {
          activeRemoteUrl = msg.url;
          if (remoteUrlEl) {
            remoteUrlEl.textContent = msg.url;
            remoteUrlEl.title = msg.url;
          }
        }
      },
      onNav(msg) {
        const navUrl =
          msg && typeof msg.url === "string" && msg.url ? msg.url : client.currentUrl || targetUrl;
        const navTitle = msg && typeof msg.title === "string" ? msg.title : "";
        activeRemoteUrl = navUrl;
        if (remoteStatusEl) remoteStatusEl.textContent = "Remote";
        if (remoteUrlEl) {
          remoteUrlEl.textContent = navUrl;
          remoteUrlEl.title = navUrl;
        }
        if (remoteBackBtn) remoteBackBtn.disabled = !msg?.canGoBack;
        if (remoteForwardBtn) remoteForwardBtn.disabled = !msg?.canGoForward;
        if (navTitle && "title" in doc) {
          try {
            doc.title = `${navTitle} | Wormhole`;
          } catch {
            // Ignore readonly document.title mocks.
          }
        }
        const mode = !firstNavSent ? "load" : navUrl === lastNavUrl ? "update" : "push";
        firstNavSent = true;
        lastNavUrl = navUrl;
        postBridge({
          type: "wormhole:navigated",
          url: navUrl,
          title: navTitle,
          docId: remoteDocId,
          mode,
        });
      },
      async onHandoff(handoff) {
        if (handoffInProgress) return;
        handoffInProgress = true;
        const nextUrl =
          handoff && typeof handoff.url === "string" && handoff.url
            ? handoff.url
            : client.currentUrl || activeRemoteUrl || targetUrl;
        const handoffTitle = handoff && typeof handoff.title === "string" ? handoff.title : "";
        const handoffCookies =
          handoff && Array.isArray(handoff.cookies) ? handoff.cookies : [];

        if (remoteStatusEl) remoteStatusEl.textContent = "Returning to v2…";

        const workerForImport = swWorker || swContainer?.controller || null;
        if (workerForImport) {
          try {
            await importV2Cookies({
              proxyBase,
              token,
              encodeTarget,
              cookies: handoffCookies,
              worker: workerForImport,
            });
          } catch {
            // Continue handoff even if cookie import fails.
          }
        }

        client.close(1000, "handoff");

        postBridge({
          type: "wormhole:loading",
          url: nextUrl,
          title: handoffTitle,
          docId: remoteDocId,
        });

        const destProxyUrl =
          rawTransportParam === "v1"
            ? buildSessionProxyUrl(proxyBase, token, nextUrl, { encodeTarget })?.url
            : buildHandoffV2Url({
                proxyBase,
                token,
                targetUrl: nextUrl,
                encodeTarget,
                isPopup,
              });
        if (destProxyUrl) {
          if (typeof loc.replace === "function") loc.replace(destProxyUrl);
          else loc.assign(destProxyUrl);
        }
      },
      onError(err) {
        showRemoteBanner((err && err.message) || "Remote browser error.");
      },
      onClose(info) {
        if (handoffInProgress) return;
        if (info && info.byteLimitExceeded) {
          if (remoteStatusEl) remoteStatusEl.textContent = "Byte limit";
          showRemoteBanner("Session byte limit reached.");
        } else if (info && info.code !== 1000) {
          if (remoteStatusEl) remoteStatusEl.textContent = "Disconnected";
          showRemoteBanner(info.reason || "Remote browser connection closed.");
        }
      },
    });

    activeRemoteClient = client;
    if (win) {
      win.wormholeRemote = client;
    }

    try {
      await client.connect();
    } catch (err) {
      if (!handoffInProgress) {
        showRemoteBanner((err && err.message) || "Could not connect to Remote Chromium.");
      }
    }
    return client;
  }

  if (googleHandoff) {
    function currentGoogleDest() {
      const encoded = (loc.hash || "").startsWith("#google=")
        ? (loc.hash || "").slice("#google=".length)
        : "";
      return googleAccountsDestination(decodeTargetUrl(encoded));
    }
    function renderHandoff() {
      const dest = currentGoogleDest();
      if (options.remoteCapabilities && options.remoteCapabilities.enabled && dest) {
        startRemoteViewport(dest);
        return;
      }
      showGoogle(dest);
      if (dest && options.remoteCapabilities === undefined) {
        getCapabilities().then((caps) => {
          if (caps && caps.enabled && currentGoogleDest() === dest) {
            if (activeRemoteClient && !activeRemoteClient._closed) {
              activeRemoteClient.navigate(dest);
            } else {
              startRemoteViewport(dest);
            }
          }
        }).catch(() => {});
      }
    }
    renderHandoff();
    win?.addEventListener?.("hashchange", renderHandoff);
    return { isLiveSession: true, token, proxyBase };
  }

  let remotePromise = null;
  if (remoteHandoff) {
    const initialRemoteTarget = parseRemoteFragment(hashStr);
    if (!initialRemoteTarget) {
      if (result) result.textContent = "Invalid remote browser destination.";
      showRemoteBanner("Invalid remote browser destination.");
    } else {
      remotePromise = startRemoteViewport(initialRemoteTarget);
    }
    win?.addEventListener?.("hashchange", () => {
      const currentHash = loc.hash || "";
      if (!currentHash.startsWith("#remote=")) return;
      const nextRemote = parseRemoteFragment(currentHash);
      if (!nextRemote) {
        showRemoteBanner("Invalid remote browser destination.");
        return;
      }
      if (activeRemoteClient && !activeRemoteClient._closed) {
        activeRemoteClient.navigate(nextRemote);
      } else {
        startRemoteViewport(nextRemote);
      }
    });
    return {
      isLiveSession: true,
      token,
      proxyBase,
      transportMode: "remote",
      encodeTarget,
      autoNav,
      bridge,
      remotePromise,
      get remoteClient() {
        return activeRemoteClient;
      },
    };
  }

  async function navigate(call, replace) {
    if (transportMode === "remote") {
      await startRemoteViewport(call.target);
      return;
    }

    const caps = await getCapabilities();
    if (caps.enabled) {
      const remoteDest = remoteNavigationDestination(call.target, caps.origins);
      if (remoteDest !== null) {
        if (!remoteDest || token === "demo") {
          if (result) result.textContent = "Invalid remote browser destination.";
          return;
        }
        await startRemoteViewport(remoteDest);
        return;
      }
    } else {
      const destination = googleAccountsDestination(call.target);
      if (destination !== null) {
        showGoogle(destination);
        return;
      }
    }

    let navUrl = call.url;
    if (transportMode === "v2") {
      try {
        await getSwReadyPromise();
      } catch (err) {
        const fallback = !explicitV2 && buildUrl(call.target, "v1");
        if (!fallback?.ok) {
          if (result) result.textContent = err?.message || "Service Worker is required for v2 tunnel browsing.";
          return;
        }
        navUrl = fallback.url;
      }
    }
    if (replace) {
      postBridge({ type: "wormhole:loading", url: call.target, title: "", docId: null });
    }
    if (!replace && result) result.textContent = "";
    if (replace && typeof loc.replace === "function") loc.replace(navUrl);
    else loc.assign(navUrl);
  }

  let autoNavPromise = null;
  if (initialUrl) {
    if (input) input.value = initialUrl;
    const call = buildUrl(initialUrl);
    if (result) result.textContent = call.ok ? (autoNav || explicitRemoteMode ? "Connecting…" : "") : formatSessionError(call.reason);
    if (call.ok && (autoNav || explicitRemoteMode)) {
      autoNavPromise = navigate(call, true);
    }
  }

  if (form && input) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (accounts) accounts.hidden = true;
      const call = buildUrl(input.value);
      if (!call.ok) {
        if (result) result.textContent = formatSessionError(call.reason);
        return;
      }
      await navigate(call, false);
    });
  }

  return {
    isLiveSession: true,
    token,
    proxyBase,
    transportMode,
    encodeTarget,
    autoNav,
    bridge,
    ...clients,
    swReadyPromise,
    autoNavPromise,
    remotePromise,
    get remoteClient() {
      return activeRemoteClient;
    },
  };
}

// The fixture and an immediately replaced document only need navigation.
// Keep synchronous initFrame() and the client API for interactive/programmatic callers.
const inFrame = typeof document !== "undefined" && typeof location !== "undefined";
const params = inFrame ? parseFrameParams(location.search) : null;
const rawMode = inFrame ? parseTransportMode(location.search) : "v2";
const clientModule = params && (
  !params.isLiveSession ||
  location.hash.startsWith("#google=") ||
  location.hash.startsWith("#remote=") ||
  rawMode === "remote" ||
  (params.autoNav && params.initialUrl)
)
  ? null
  : await import("./clients.js");
if (inFrame) initFrame();
