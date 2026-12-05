const FIXTURE_TARGET = "https://fixture.local/page";
const SCHEME_PREFIX = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
const HOST_PORT_PREFIX = /^(?:(?:[a-zA-Z0-9-]+\.)+[a-zA-Z0-9-]+|localhost):\d{1,5}(?:[/?#]|$)/i;

export function fixtureCheck(target) {
  return target === FIXTURE_TARGET;
}

export function buildProxyUrl(frameOrigin, token, target) {
  if (!fixtureCheck(target)) {
    return { ok: false };
  }
  return {
    ok: true,
    url: frameOrigin + "/p/" + token + "/" + FIXTURE_TARGET,
  };
}

export function proxyCall(backendOrigin, token) {
  const origin = (backendOrigin || "").replace(/\/$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }
  return buildProxyUrl(origin, token, FIXTURE_TARGET);
}

export function encodeTargetUrl(targetUrl) {
  const bytes = new TextEncoder().encode(String(targetUrl || ""));
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeTargetUrl(encoded) {
  if (typeof encoded !== "string" || !encoded || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    return null;
  }
  if (encoded.length % 4 === 1) {
    return null;
  }
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function buildSessionProxyUrl(frameOrigin, token, rawInput, options = {}) {
  const trimmed = typeof rawInput === "string" ? rawInput.trim() : "";
  if (!trimmed) {
    return { ok: false, reason: "empty" };
  }

  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }

  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return { ok: false, reason: "missing-token" };
  }

  let normalized;
  const schemeMatch = !HOST_PORT_PREFIX.test(trimmed) ? SCHEME_PREFIX.exec(trimmed) : null;
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return { ok: false, reason: "bad-scheme" };
    }
    normalized = trimmed;
  } else if (!/\s/.test(trimmed) && trimmed.startsWith("//")) {
    normalized = "https:" + trimmed;
  } else if (!/\s/.test(trimmed) && (trimmed.includes(".") || trimmed.includes(":"))) {
    normalized = "https://" + trimmed;
  } else {
    return { ok: false, reason: "invalid-url" };
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return { ok: false, reason: "invalid-url" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "bad-scheme" };
  }
  if (!parsed.hostname) {
    return { ok: false, reason: "invalid-url" };
  }

  const encodeTarget = Boolean(options && options.encodeTarget);
  if (encodeTarget) {
    const hashIdx = parsed.href.indexOf("#");
    const bare = hashIdx === -1 ? parsed.href : parsed.href.slice(0, hashIdx);
    const fragment = hashIdx === -1 ? "" : parsed.href.slice(hashIdx);
    return {
      ok: true,
      url: origin + "/p/" + encodeURIComponent(cleanToken) + "/e/" + encodeTargetUrl(bare) + fragment,
      target: parsed.href,
    };
  }

  return {
    ok: true,
    url: origin + "/p/" + encodeURIComponent(cleanToken) + "/" + parsed.href,
    target: parsed.href,
  };
}
