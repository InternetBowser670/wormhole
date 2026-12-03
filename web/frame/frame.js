import { backendOrigin } from "../backend.js";
import { buildSessionProxyUrl, proxyCall } from "../url.js";

export function parseFrameParams(search) {
  const params = new URLSearchParams(search || "");
  const rawToken = (params.get("token") || "").trim();
  const isLiveSession = rawToken !== "" && rawToken !== "demo";
  return {
    token: isLiveSession ? rawToken : "demo",
    isLiveSession,
    initialUrl: params.get("url") || "",
  };
}

export function resolveProxyOrigin(loc, fallbackOrigin = backendOrigin) {
  if (
    loc &&
    (loc.protocol === "http:" || loc.protocol === "https:") &&
    typeof loc.origin === "string" &&
    loc.origin &&
    loc.origin !== "null"
  ) {
    return loc.origin.replace(/\/+$/, "");
  }
  return (typeof fallbackOrigin === "string" ? fallbackOrigin.trim() : "").replace(/\/+$/, "");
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

function initFrame() {
  const { token, isLiveSession, initialUrl } = parseFrameParams(location.search);
  const demoSection = document.querySelector("#demo-mode");
  const sessionSection = document.querySelector("#session-mode");
  const result = document.querySelector("#result");

  if (!isLiveSession) {
    if (demoSection) demoSection.hidden = false;
    if (sessionSection) sessionSection.hidden = true;

    const openFixture = document.querySelector("#open-fixture");
    if (openFixture) {
      openFixture.addEventListener("click", () => {
        const call = proxyCall(backendOrigin, token);
        if (!call.ok) {
          result.textContent = call.reason === "missing-origin"
            ? "Backend origin is not configured."
            : "The fixture is the only target.";
          return;
        }
        location.assign(call.url);
      });
    }
    return;
  }

  if (demoSection) demoSection.hidden = true;
  if (sessionSection) sessionSection.hidden = false;

  const origin = resolveProxyOrigin(location, backendOrigin);
  const form = document.querySelector("#browse-form");
  const input = document.querySelector("#target-url");

  if (input && initialUrl) {
    input.value = initialUrl;
    const precheck = buildSessionProxyUrl(origin, token, initialUrl);
    if (!precheck.ok) {
      result.textContent = formatSessionError(precheck.reason);
    } else {
      result.textContent = "";
    }
  }

  if (form && input) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const call = buildSessionProxyUrl(origin, token, input.value);
      if (!call.ok) {
        result.textContent = formatSessionError(call.reason);
        return;
      }
      result.textContent = "";
      location.assign(call.url);
    });
  }
}

if (typeof document !== "undefined" && typeof location !== "undefined") {
  initFrame();
}
