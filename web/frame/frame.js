import { backendOrigin } from "../backend.js";
import { WormholeCookieJar } from "../cookie-jar.js";
import { WormholeHttpClient } from "../http-client.js";
import { initNetWasm } from "../net-wasm.js";
import { attachTunnelBridge, WormholeTransport } from "../tunnel.js";
import { buildSessionProxyUrl, buildV2ProxyUrl, proxyCall } from "../url.js";
import { connectWebSocket, WormholeWebSocket } from "../ws-client.js";
import { initDefaultTrustedCerts } from "../x509.js";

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
  return raw === "v1" || raw === "http" ? "v1" : "v2";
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
  if (transportMode === "v2") {
    return buildV2ProxyUrl(proxyBase, token, targetUrl, { encodeTarget });
  }
  return buildSessionProxyUrl(proxyBase, token, targetUrl, { encodeTarget });
}

function sendSwInit(worker, payload) {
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
      resolve({ ok: true, timedOut: true });
    }, 2000);
    if (typeof timer.unref === "function") timer.unref();
    channel.port1.onmessage = (event) => {
      clearTimeout(timer);
      channel.port1.onmessage = null;
      resolve(event && event.data ? event.data : { ok: true });
    };
    worker.postMessage(payload, [channel.port2]);
  });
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

  const registration = await serviceWorkerContainer.register(swUrl, {
    type: "module",
    scope,
  });
  let targetWorker =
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
    if (targetWorker) {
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
      await sendSwInit(targetWorker, initPayload);
    }
    return { registration: activeReg, worker: targetWorker };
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
  await sendSwInit(targetWorker, initPayload);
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

  const hideFormForAutoNav = Boolean(autoNav && initialUrl);
  if (demoSection) demoSection.hidden = true;
  if (sessionSection) sessionSection.hidden = hideFormForAutoNav;
  if (doc.documentElement) {
    if (hideFormForAutoNav) doc.documentElement.dataset.autonav = "1";
    else delete doc.documentElement.dataset.autonav;
  }

  const proxyBase = resolveProxyBase(loc, backendOrigin);
  const rawTransportParam = (() => {
    const params = new URLSearchParams(loc.search || "");
    return (params.get("transport") || params.get("mode") || "").trim().toLowerCase();
  })();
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

  const transport = new WormholeTransport({
    proxyBase,
    token,
    encodeTarget,
    mode: transportMode,
  });
  const cookieJar = new WormholeCookieJar();
  const httpClient = new WormholeHttpClient({
    transport,
    cookieJar,
    trustedCerts,
    rejectUnauthorized,
    keepAlive: true,
  });

  let swReadyPromise = null;
  if (transportMode === "v2") {
    initNetWasm().catch(() => {});
    if ((trustedCerts === null || trustedCerts === undefined) && rejectUnauthorized !== false) {
      initDefaultTrustedCerts().catch(() => {});
    }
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
    // Avoid unhandled rejection if user hasn't submitted yet.
    swReadyPromise.catch(() => {});
  }

  if (win) {
    win.wormholeTransport = transport;
    win.wormholeCookieJar = cookieJar;
    win.wormholeHttpClient = httpClient;
    win.WormholeWebSocket = WormholeWebSocket;
    win.wormholeConnectWebSocket = (targetUrl, protocols, wsOpts = {}) =>
      connectWebSocket(targetUrl, protocols, {
        transport,
        cookieJar,
        trustedCerts,
        rejectUnauthorized,
        ...wsOpts,
      });
    win.wormholeV2 = {
      mode: transportMode,
      ensureServiceWorker: () => swReadyPromise,
      buildNavigationUrl: (targetUrl) =>
        buildFrameNavigationUrl({ proxyBase, token, targetUrl, transportMode, encodeTarget }),
    };
    const detachBridge = attachTunnelBridge(win, transport);
    if (typeof win.addEventListener === "function") {
      win.addEventListener("pagehide", () => {
        detachBridge();
        httpClient.close().catch(() => {});
        transport.closeAll(1000, "pagehide");
      });
    }
  }
  const form = doc.querySelector("#browse-form");
  const input = doc.querySelector("#target-url");

  if (input && initialUrl) {
    input.value = initialUrl;
    const precheck = buildFrameNavigationUrl({
      proxyBase,
      token,
      targetUrl: initialUrl,
      transportMode,
      encodeTarget,
    });
    if (!precheck.ok) {
      result.textContent = formatSessionError(precheck.reason);
    } else {
      result.textContent = "";
    }
  }

  let autoNavPromise = null;
  if (autoNav && initialUrl) {
    const autoCall = buildFrameNavigationUrl({
      proxyBase,
      token,
      targetUrl: initialUrl,
      transportMode,
      encodeTarget,
    });
    if (!autoCall.ok) {
      if (result) result.textContent = formatSessionError(autoCall.reason);
    } else {
      if (result) result.textContent = "Connecting…";
      autoNavPromise = (async () => {
        let navUrl = autoCall.url;
        if (transportMode === "v2") {
          try {
            await swReadyPromise;
          } catch (err) {
            if (!explicitV2) {
              const v1Fallback = buildFrameNavigationUrl({
                proxyBase,
                token,
                targetUrl: initialUrl,
                transportMode: "v1",
                encodeTarget,
              });
              if (v1Fallback.ok) {
                navUrl = v1Fallback.url;
              } else {
                if (result) {
                  result.textContent =
                    err && err.message ? err.message : "Service Worker is required for v2 tunnel browsing.";
                }
                return;
              }
            } else {
              if (result) {
                result.textContent =
                  err && err.message ? err.message : "Service Worker is required for v2 tunnel browsing.";
              }
              return;
            }
          }
        }
        if (bridge && win && win.parent && win.parent !== win) {
          try {
            win.parent.postMessage(
              { type: "wormhole:loading", url: autoCall.target, title: "", docId: null },
              bridgeOrigin || "*",
            );
          } catch {
            // Ignore cross-origin parent notification error.
          }
        }
        if (typeof loc.replace === "function") {
          loc.replace(navUrl);
        } else {
          loc.assign(navUrl);
        }
      })();
    }
  }

  if (form && input) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const call = buildFrameNavigationUrl({
        proxyBase,
        token,
        targetUrl: input.value,
        transportMode,
        encodeTarget,
      });
      if (!call.ok) {
        result.textContent = formatSessionError(call.reason);
        return;
      }
      if (transportMode === "v2") {
        try {
          await swReadyPromise;
        } catch (err) {
          if (!explicitV2) {
            const v1Fallback = buildFrameNavigationUrl({
              proxyBase,
              token,
              targetUrl: input.value,
              transportMode: "v1",
              encodeTarget,
            });
            if (v1Fallback.ok) {
              result.textContent = "";
              loc.assign(v1Fallback.url);
              return;
            }
          }
          result.textContent =
            err && err.message
              ? err.message
              : "Service Worker is required for v2 tunnel browsing.";
          return;
        }
      }
      result.textContent = "";
      loc.assign(call.url);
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
    transport,
    cookieJar,
    httpClient,
    swReadyPromise,
    autoNavPromise,
  };
}

if (typeof document !== "undefined" && typeof location !== "undefined") {
  initFrame();
}
