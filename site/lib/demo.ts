import type { EmbedderAccount } from "@/lib/dashboard";

export type DemoLimits = {
  dailyBytes: number;
  dailyRequests: number;
  requestsPerMinute: number;
  maxBodyBytes: number;
  inflightCap: number;
  sessionTtlSeconds: number;
  maxTabs: number;
  methods: string[];
  mediaBlocked: boolean;
};

export type DemoUsage = {
  bytesUsed: number;
  bytesRemaining: number;
  requestsUsed: number;
  requestsRemaining: number;
  requestsLastMinute: number;
  windowResetEpochSec: number;
};

export type DemoSessionGrant = {
  token: string;
  expiresAtEpochSec: number;
  ttlSeconds: number;
  proxyBase: string;
};

export type SignedOutDemoStatus = {
  ok: true;
  signedIn: false;
  googleConfigured: boolean;
  limits: DemoLimits;
};

export type SignedInDemoStatus = {
  ok: true;
  signedIn: true;
  googleConfigured: boolean;
  unlimited: boolean;
  csrf: string;
  embedder: EmbedderAccount;
  limits: DemoLimits;
  usage: DemoUsage;
  session?: DemoSessionGrant;
};

export type DemoStatusPayload = SignedOutDemoStatus | SignedInDemoStatus;

export type DemoSessionMintResponse = SignedInDemoStatus & {
  session: DemoSessionGrant;
};

export type DemoMintResult =
  | { ok: true; data: DemoSessionMintResponse }
  | { ok: false; error: string };

export const DEFAULT_DEMO_LIMITS: DemoLimits = {
  dailyBytes: 5242880,
  dailyRequests: 60,
  requestsPerMinute: 15,
  maxBodyBytes: 524288,
  inflightCap: 2,
  sessionTtlSeconds: 600,
  maxTabs: 3,
  methods: ["GET", "HEAD"],
  mediaBlocked: true,
};

export type SearchEngine = "ddg" | "google";

export const SEARCH_ENGINES: Record<
  SearchEngine,
  { id: SearchEngine; label: string; shortLabel: string; buildUrl: (query: string) => string }
> = {
  ddg: {
    id: "ddg",
    label: "DuckDuckGo",
    shortLabel: "DDG",
    buildUrl: (query: string) =>
      `https://duckduckgo.com/?q=${encodeURIComponent(query)}`,
  },
  google: {
    id: "google",
    label: "Google",
    shortLabel: "Google",
    buildUrl: (query: string) =>
      `https://www.google.com/search?q=${encodeURIComponent(query)}`,
  },
};

export function buildSearchResolution(
  query: string,
  engine: SearchEngine = "ddg",
): { kind: "search"; query: string; url: string; label: string } {
  const meta = SEARCH_ENGINES[engine];
  return {
    kind: "search",
    query,
    url: meta.buildUrl(query),
    label: `${query} · ${meta.label}`,
  };
}

export type OmniboxResolution =
  | { kind: "url"; url: string; label: string }
  | { kind: "search"; query: string; url: string; label: string };

const HOST_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const TLD_RE = /^[a-zA-Z]{2,24}$/;

function looksLikeHostPath(input: string): boolean {
  if (!input || /\s/.test(input)) return false;

  const authorityEnd = input.search(/[/?#]/);
  const authority = authorityEnd === -1 ? input : input.slice(0, authorityEnd);
  if (!authority || authority.includes("@")) return false;

  // Reject non-http(s) schemes such as javascript:, data:, mailto:, ftp:.
  const colonIdx = authority.indexOf(":");
  let host = authority;
  if (colonIdx !== -1) {
    const maybePort = authority.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(maybePort)) {
      return false;
    }
    const portNum = Number(maybePort);
    if (portNum < 1 || portNum > 65535) return false;
    host = authority.slice(0, colonIdx);
  }

  const lower = host.toLowerCase();
  if (lower === "fixture.local") return true;

  if (!lower.includes(".")) return false;
  const labels = lower.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!HOST_LABEL_RE.test(label)) return false;
  }
  const tld = labels[labels.length - 1];
  return TLD_RE.test(tld);
}

// A rejected sign-in URL can include the user's email and transient flow IDs.
// Start fresh instead of saving those values in the demo's history.
function demoNavigationUrl(url: URL): string {
  if (url.origin === "https://accounts.google.com" && !url.username && !url.password &&
      /^\/(?:v\d+\/)?signin\/rejected\/?$/i.test(url.pathname)) {
    return url.origin + "/";
  }
  return url.href;
}

export function resolveOmniboxInput(
  raw: string,
  engine: SearchEngine = "ddg",
): OmniboxResolution | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (/^https?:\/\//i.test(trimmed)) {
    if (!/\s/.test(trimmed)) {
      try {
        const parsed = new URL(trimmed);
        if (
          (parsed.protocol === "http:" || parsed.protocol === "https:") &&
          parsed.hostname.length > 0
        ) {
          return {
            kind: "url",
            url: demoNavigationUrl(parsed),
            label: parsed.hostname,
          };
        }
      } catch {
        return null;
      }
    }
    return buildSearchResolution(trimmed, engine);
  }

  if (looksLikeHostPath(trimmed)) {
    try {
      const parsed = new URL(`https://${trimmed}`);
      if (parsed.hostname.length > 0) {
        return {
          kind: "url",
          url: demoNavigationUrl(parsed),
          label: parsed.hostname,
        };
      }
    } catch {
      // Fall through to web search if URL construction fails.
    }
  }

  return buildSearchResolution(trimmed, engine);
}

export function buildProxiedTabUrl(
  proxyBase: string,
  targetUrl: string,
  { bridge = true, remoteChromium = false } = {},
): string {
  const normalizedBase = proxyBase.endsWith("/") ? proxyBase : `${proxyBase}/`;
  const match = /^(https?:\/\/[^/?#]+)(?:\/p\/([^/]+)\/?)$/i.exec(normalizedBase);
  if (match) {
    const origin = match[1];
    const token = match[2];
    let target: URL | null = null;
    try {
      target = new URL(targetUrl);
    } catch {
      // Let the frame report invalid input.
    }
    if (target?.hostname === "accounts.google.com") {
      // The fragment stays local. The shell revalidates the destination.
      const encoded = btoa(demoNavigationUrl(target)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
      const hashPrefix = remoteChromium ? "#remote=" : "#google=";
      return `${origin}/frame/?token=${encodeURIComponent(token)}${remoteChromium && bridge ? "&bridge=1" : ""}${hashPrefix}${encoded}`;
    }
    if (target?.hostname !== "fixture.local") {
      return `${origin}/frame/?token=${encodeURIComponent(token)}&url=${encodeURIComponent(targetUrl)}&autonav=1${bridge ? "&bridge=1" : ""}`;
    }
  }
  return `${normalizedBase}${targetUrl}`;
}

function isGoogleHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  let rest = "";
  if (lower.startsWith("google.")) {
    rest = lower.slice(7);
  } else {
    const idx = lower.indexOf(".google.");
    if (idx <= 0) return false;
    rest = lower.slice(idx + 8);
  }
  return /^[a-z]{2,6}(\.[a-z]{2,6})?$/.test(rest);
}

function isDuckDuckGoHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "duckduckgo.com" || lower.endsWith(".duckduckgo.com");
}

function rawQueryParam(search: string, key: string): string {
  if (!search.startsWith("?")) return "";
  for (const part of search.slice(1).split("&")) {
    const eq = part.indexOf("=");
    const k = eq === -1 ? part : part.slice(0, eq);
    if (k !== key) continue;
    const v = eq === -1 ? "" : part.slice(eq + 1);
    try {
      return decodeURIComponent(v);
    } catch {
      return v;
    }
  }
  return "";
}

export function unwrapGoogleRedirectUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    let candidate = "";
    if (isGoogleHost(parsed.hostname) && parsed.pathname === "/url") {
      candidate = rawQueryParam(parsed.search, "q");
      if (!candidate || !/^https?:\/\//i.test(candidate)) {
        candidate = rawQueryParam(parsed.search, "url");
      }
    } else if (
      isDuckDuckGoHost(parsed.hostname) &&
      (parsed.pathname === "/l/" || parsed.pathname === "/l")
    ) {
      candidate = rawQueryParam(parsed.search, "uddg");
    } else {
      return parsed.toString();
    }
    if (candidate && /^https?:\/\//i.test(candidate)) {
      const inner = new URL(candidate);
      if (
        (inner.protocol === "http:" || inner.protocol === "https:") &&
        inner.hostname.length > 0
      ) {
        return inner.toString();
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

export function resolveNavigatedUrl(
  rawUrl: string,
  title?: string,
): OmniboxResolution | null {
  try {
    const unwrapped = unwrapGoogleRedirectUrl(rawUrl.trim());
    const parsed = new URL(unwrapped);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.hostname.length === 0
    ) {
      return null;
    }
    const cleanTitle = (title ?? "").replace(/\s+/g, " ").trim().slice(0, 80);
    if (isGoogleHost(parsed.hostname) && parsed.pathname === "/search") {
      const q = (parsed.searchParams.get("q") ?? "").trim();
      if (q) {
        return {
          kind: "search",
          query: q,
          url: parsed.toString(),
          label: cleanTitle || `${q} · Google`,
        };
      }
    }
    if (
      isDuckDuckGoHost(parsed.hostname) &&
      (parsed.pathname === "/" || parsed.pathname.startsWith("/html"))
    ) {
      const q = (parsed.searchParams.get("q") ?? "").trim();
      if (q) {
        return {
          kind: "search",
          query: q,
          url: parsed.toString(),
          label: cleanTitle || `${q} · DuckDuckGo`,
        };
      }
    }
    return {
      kind: "url",
      url: demoNavigationUrl(parsed),
      label: cleanTitle || parsed.hostname,
    };
  } catch {
    return null;
  }
}

export type BridgeNavMode = "load" | "update" | "replace" | "push" | "hash" | "popstate";

export type DemoBridgeMessage =
  | {
      type: "wormhole:open-tab";
      url: string;
      title: string;
      activate: boolean;
      fallbackCurrentTab: boolean;
    }
  | {
      type: "wormhole:navigated";
      url: string;
      title: string;
      docId: string | null;
      mode: BridgeNavMode;
    }
  | {
      type: "wormhole:loading";
      url: string;
      title: string;
      docId: string | null;
    };

function parseBridgeNavMode(raw: unknown): BridgeNavMode {
  switch (raw) {
    case "load":
    case "update":
    case "replace":
    case "push":
    case "hash":
    case "popstate":
      return raw;
    default:
      return "load";
  }
}

function parseDocId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= 64 ? trimmed : null;
}

export function parseDemoBridgeMessage(raw: unknown): DemoBridgeMessage | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.type !== "string" || typeof r.url !== "string") return null;
  const resolved = resolveNavigatedUrl(r.url);
  if (!resolved) return null;

  if (r.type === "wormhole:open-tab") {
    return {
      type: "wormhole:open-tab",
      url: resolved.url,
      title: typeof r.title === "string" ? r.title.replace(/\s+/g, " ").trim().slice(0, 80) : "",
      activate: r.activate === true,
      fallbackCurrentTab: r.fallbackCurrentTab === true,
    };
  }
  if (r.type === "wormhole:navigated") {
    return {
      type: "wormhole:navigated",
      url: resolved.url,
      title: typeof r.title === "string" ? r.title.replace(/\s+/g, " ").trim().slice(0, 80) : "",
      docId: parseDocId(r.docId),
      mode: parseBridgeNavMode(r.mode),
    };
  }
  if (r.type === "wormhole:loading") {
    return {
      type: "wormhole:loading",
      url: resolved.url,
      title: typeof r.title === "string" ? r.title.replace(/\s+/g, " ").trim().slice(0, 80) : "",
      docId: parseDocId(r.docId),
    };
  }
  return null;
}

export type TabHistoryEntry =
  | { kind: "home"; url: ""; label: "New Tab" }
  | { kind: "search"; url: string; label: string; query: string }
  | { kind: "url"; url: string; label: string };

export type BrowserTab = {
  id: string;
  history: TabHistoryEntry[];
  historyIndex: number;
  renderedSrc: string | null;
  reloadKey: number;
  loading: boolean;
  pendingNav: boolean;
  currentDocId: string | null;
  pendingFromDocId: string | null;
};

function stripUrlHash(url: string): string {
  const idx = url.indexOf("#");
  return idx === -1 ? url : url.slice(0, idx);
}

export function resolutionToHistoryEntry(
  resolution: OmniboxResolution,
): Exclude<TabHistoryEntry, { kind: "home" }> {
  return resolution.kind === "search"
    ? {
        kind: "search",
        url: resolution.url,
        label: resolution.label,
        query: resolution.query,
      }
    : {
        kind: "url",
        url: resolution.url,
        label: resolution.label,
      };
}

export function createHomeTab(id: string): BrowserTab {
  return {
    id,
    history: [{ kind: "home", url: "", label: "New Tab" }],
    historyIndex: 0,
    renderedSrc: null,
    reloadKey: 0,
    loading: false,
    pendingNav: false,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function createProxiedTab(
  id: string,
  resolution: OmniboxResolution,
  proxyBase: string,
  remoteChromium = false,
): BrowserTab {
  const nextEntry = resolutionToHistoryEntry(resolution);
  return {
    id,
    history: [{ kind: "home", url: "", label: "New Tab" }, nextEntry],
    historyIndex: 1,
    renderedSrc: buildProxiedTabUrl(proxyBase, resolution.url, { remoteChromium }),
    reloadKey: 1,
    loading: true,
    pendingNav: true,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function currentTabEntry(tab: BrowserTab): TabHistoryEntry {
  return tab.history[tab.historyIndex] ?? tab.history[0];
}

export function entryToOmniboxValue(entry: TabHistoryEntry): string {
  return entry.kind === "home" ? "" : entry.url;
}

export function shellNavigateTab(
  tab: BrowserTab,
  resolution: OmniboxResolution,
  proxyBase: string,
  remoteChromium = false,
): BrowserTab {
  const nextEntry = resolutionToHistoryEntry(resolution);
  const current = currentTabEntry(tab);
  const proxiedSrc = buildProxiedTabUrl(proxyBase, resolution.url, { remoteChromium });

  if (current.kind !== "home" && current.url === nextEntry.url) {
    return {
      ...tab,
      renderedSrc: proxiedSrc,
      reloadKey: tab.reloadKey + 1,
      loading: true,
      pendingNav: true,
      currentDocId: null,
      pendingFromDocId: null,
    };
  }

  const truncated = tab.history.slice(0, tab.historyIndex + 1);
  const updatedHistory = [...truncated, nextEntry];
  return {
    ...tab,
    history: updatedHistory,
    historyIndex: updatedHistory.length - 1,
    renderedSrc: proxiedSrc,
    reloadKey: tab.reloadKey + 1,
    loading: true,
    pendingNav: true,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function stepTabHistory(
  tab: BrowserTab,
  delta: -1 | 1,
  proxyBase: string,
  remoteChromium = false,
): BrowserTab {
  const targetIdx = tab.historyIndex + delta;
  if (targetIdx < 0 || targetIdx >= tab.history.length) return tab;
  const targetEntry = tab.history[targetIdx];
  if (!targetEntry) return tab;

  if (targetEntry.kind === "home") {
    return {
      ...tab,
      historyIndex: targetIdx,
      renderedSrc: null,
      loading: false,
      pendingNav: false,
      currentDocId: null,
      pendingFromDocId: null,
    };
  }

  const proxiedSrc = buildProxiedTabUrl(proxyBase, targetEntry.url, { remoteChromium });
  return {
    ...tab,
    historyIndex: targetIdx,
    renderedSrc: proxiedSrc,
    reloadKey: tab.reloadKey + 1,
    loading: true,
    pendingNav: true,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function reloadTabEntry(tab: BrowserTab, proxyBase: string, remoteChromium = false): BrowserTab {
  const current = currentTabEntry(tab);
  if (current.kind === "home") return tab;
  return {
    ...tab,
    renderedSrc: buildProxiedTabUrl(proxyBase, current.url, { remoteChromium }),
    reloadKey: tab.reloadKey + 1,
    loading: true,
    pendingNav: true,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function navigateTabHome(tab: BrowserTab): BrowserTab {
  const current = currentTabEntry(tab);
  if (current.kind === "home") return tab;
  const truncated = tab.history.slice(0, tab.historyIndex + 1);
  const updatedHistory: TabHistoryEntry[] = [
    ...truncated,
    { kind: "home", url: "", label: "New Tab" },
  ];
  return {
    ...tab,
    history: updatedHistory,
    historyIndex: updatedHistory.length - 1,
    renderedSrc: null,
    loading: false,
    pendingNav: false,
    currentDocId: null,
    pendingFromDocId: null,
  };
}

export function applyIframeLoad(tab: BrowserTab, loadedReloadKey: number): BrowserTab {
  if (tab.reloadKey !== loadedReloadKey || !tab.loading) return tab;
  return { ...tab, loading: false };
}

function replaceHistoryAt(
  history: TabHistoryEntry[],
  index: number,
  nextEntry: Exclude<TabHistoryEntry, { kind: "home" }>,
  hasTitle: boolean,
): TabHistoryEntry[] {
  return history.map((item, i) => {
    if (i !== index) return item;
    if (!hasTitle && item.kind !== "home") {
      if (item.url === nextEntry.url) return item;
      if (stripUrlHash(item.url) === stripUrlHash(nextEntry.url)) {
        return { ...nextEntry, label: item.label };
      }
    }
    return nextEntry;
  });
}

export function applyBridgeLoading(
  tab: BrowserTab,
  msg: Extract<DemoBridgeMessage, { type: "wormhole:loading" }>,
): BrowserTab {
  const current = currentTabEntry(tab);
  if (current.kind === "home") return tab;

  const resolution = resolveNavigatedUrl(msg.url, msg.title);
  if (!resolution) {
    return tab.loading ? tab : { ...tab, loading: true };
  }
  const nextEntry = resolutionToHistoryEntry(resolution);

  if (current.url === nextEntry.url) {
    return {
      ...tab,
      loading: true,
      pendingNav: true,
      currentDocId: null,
      pendingFromDocId: msg.docId,
    };
  }

  if (
    tab.pendingNav &&
    tab.pendingFromDocId !== null &&
    msg.docId !== null &&
    tab.pendingFromDocId === msg.docId
  ) {
    return {
      ...tab,
      history: replaceHistoryAt(tab.history, tab.historyIndex, nextEntry, msg.title.length > 0),
      loading: true,
      pendingNav: true,
      currentDocId: null,
      pendingFromDocId: msg.docId,
    };
  }

  const truncated = tab.history.slice(0, tab.historyIndex + 1);
  const updatedHistory = [...truncated, nextEntry];
  return {
    ...tab,
    history: updatedHistory,
    historyIndex: updatedHistory.length - 1,
    loading: true,
    pendingNav: true,
    currentDocId: null,
    pendingFromDocId: msg.docId,
  };
}

export function applyBridgeNavigated(
  tab: BrowserTab,
  msg: Extract<DemoBridgeMessage, { type: "wormhole:navigated" }>,
): BrowserTab {
  const current = currentTabEntry(tab);
  if (current.kind === "home") return tab;

  const resolution = resolveNavigatedUrl(msg.url, msg.title);
  if (!resolution) return tab;

  const nextEntry = resolutionToHistoryEntry(resolution);
  const hasTitle = msg.title.length > 0;
  const sameDoc =
    tab.currentDocId !== null && msg.docId !== null && tab.currentDocId === msg.docId;

  const replaceCurrent = (nextDocId: string | null): BrowserTab => ({
    ...tab,
    history: replaceHistoryAt(tab.history, tab.historyIndex, nextEntry, hasTitle),
    loading: false,
    pendingNav: false,
    currentDocId: nextDocId,
    pendingFromDocId: null,
  });

  const appendNew = (nextDocId: string | null): BrowserTab => {
    const truncated = tab.history.slice(0, tab.historyIndex + 1);
    const updatedHistory = [...truncated, nextEntry];
    return {
      ...tab,
      history: updatedHistory,
      historyIndex: updatedHistory.length - 1,
      loading: false,
      pendingNav: false,
      currentDocId: nextDocId,
      pendingFromDocId: null,
    };
  };

  if (msg.mode === "replace") {
    return replaceCurrent(msg.docId ?? tab.currentDocId);
  }

  if (msg.mode === "update") {
    if (
      sameDoc ||
      tab.pendingNav ||
      current.url === nextEntry.url ||
      stripUrlHash(current.url) === stripUrlHash(nextEntry.url)
    ) {
      return replaceCurrent(msg.docId ?? tab.currentDocId);
    }
    return tab;
  }

  if (msg.mode === "popstate") {
    if (current.url === nextEntry.url) {
      return replaceCurrent(msg.docId ?? tab.currentDocId);
    }
    if (tab.historyIndex > 0) {
      const prevEntry = tab.history[tab.historyIndex - 1];
      if (prevEntry && prevEntry.kind !== "home" && prevEntry.url === nextEntry.url) {
        const targetIdx = tab.historyIndex - 1;
        return {
          ...tab,
          history: replaceHistoryAt(tab.history, targetIdx, nextEntry, hasTitle),
          historyIndex: targetIdx,
          loading: false,
          pendingNav: false,
          currentDocId: msg.docId ?? tab.currentDocId,
          pendingFromDocId: null,
        };
      }
    }
    if (tab.historyIndex < tab.history.length - 1) {
      const fwdEntry = tab.history[tab.historyIndex + 1];
      if (fwdEntry && fwdEntry.kind !== "home" && fwdEntry.url === nextEntry.url) {
        const targetIdx = tab.historyIndex + 1;
        return {
          ...tab,
          history: replaceHistoryAt(tab.history, targetIdx, nextEntry, hasTitle),
          historyIndex: targetIdx,
          loading: false,
          pendingNav: false,
          currentDocId: msg.docId ?? tab.currentDocId,
          pendingFromDocId: null,
        };
      }
    }
    if (sameDoc || tab.pendingNav) {
      return replaceCurrent(msg.docId ?? tab.currentDocId);
    }
    return appendNew(msg.docId);
  }

  if (msg.mode === "push" || msg.mode === "hash") {
    if (current.url === nextEntry.url) {
      return replaceCurrent(msg.docId ?? tab.currentDocId);
    }
    if (
      msg.mode === "hash" &&
      tab.pendingNav &&
      stripUrlHash(current.url) === stripUrlHash(nextEntry.url)
    ) {
      return replaceCurrent(msg.docId ?? tab.currentDocId);
    }
    return appendNew(msg.docId ?? tab.currentDocId);
  }

  // mode === "load" (initial DOMContentLoaded of a new document, or legacy bridge message)
  if (tab.pendingNav || sameDoc || current.url === nextEntry.url) {
    return replaceCurrent(msg.docId ?? tab.currentDocId);
  }
  if (msg.docId === null && stripUrlHash(current.url) === stripUrlHash(nextEntry.url)) {
    return replaceCurrent(null);
  }
  return appendNew(msg.docId);
}

export function formatBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  if (safe < 1024) {
    return `${Math.round(safe)} B`;
  }
  const kib = safe / 1024;
  if (kib < 1024) {
    const rounded = kib >= 100 ? Math.round(kib) : Math.round(kib * 10) / 10;
    return `${rounded} KiB`;
  }
  const mib = kib / 1024;
  const rounded = mib >= 10 ? Math.round(mib * 10) / 10 : Math.round(mib * 100) / 100;
  return `${rounded} MiB`;
}

export function formatCountdown(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const seconds = safe % 60;
  if (hours > 0) {
    return `${hours}h ${String(minutes).padStart(2, "0")}m`;
  }
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function parseLimits(raw: unknown): DemoLimits | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.dailyBytes !== "number" ||
    typeof r.dailyRequests !== "number" ||
    typeof r.requestsPerMinute !== "number" ||
    typeof r.maxBodyBytes !== "number" ||
    typeof r.inflightCap !== "number" ||
    typeof r.sessionTtlSeconds !== "number" ||
    typeof r.maxTabs !== "number" ||
    !Array.isArray(r.methods) ||
    typeof r.mediaBlocked !== "boolean"
  ) {
    return null;
  }
  const methods = r.methods.filter((item): item is string => typeof item === "string");
  return {
    dailyBytes: r.dailyBytes,
    dailyRequests: r.dailyRequests,
    requestsPerMinute: r.requestsPerMinute,
    maxBodyBytes: r.maxBodyBytes,
    inflightCap: r.inflightCap,
    sessionTtlSeconds: r.sessionTtlSeconds,
    maxTabs: r.maxTabs,
    methods: methods.length > 0 ? methods : ["GET", "HEAD"],
    mediaBlocked: r.mediaBlocked,
  };
}

function parseUsage(raw: unknown): DemoUsage | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.bytesUsed !== "number" ||
    typeof r.bytesRemaining !== "number" ||
    typeof r.requestsUsed !== "number" ||
    typeof r.requestsRemaining !== "number" ||
    typeof r.requestsLastMinute !== "number" ||
    typeof r.windowResetEpochSec !== "number"
  ) {
    return null;
  }
  return {
    bytesUsed: r.bytesUsed,
    bytesRemaining: r.bytesRemaining,
    requestsUsed: r.requestsUsed,
    requestsRemaining: r.requestsRemaining,
    requestsLastMinute: r.requestsLastMinute,
    windowResetEpochSec: r.windowResetEpochSec,
  };
}

function parseEmbedder(raw: unknown): EmbedderAccount | null {
  if (typeof raw !== "object" || raw === null) return null;
  const emb = raw as Record<string, unknown>;
  if (
    typeof emb.subject !== "string" ||
    typeof emb.email !== "string" ||
    typeof emb.name !== "string" ||
    typeof emb.admin !== "boolean" ||
    typeof emb.unlimited !== "boolean" ||
    typeof emb.balance !== "number"
  ) {
    return null;
  }
  return {
    subject: emb.subject,
    email: emb.email,
    name: emb.name,
    admin: emb.admin,
    unlimited: emb.unlimited,
    balance: emb.balance,
  };
}

function parseSessionGrant(raw: unknown): DemoSessionGrant | null {
  if (typeof raw !== "object" || raw === null) return null;
  const s = raw as Record<string, unknown>;
  if (
    typeof s.token !== "string" ||
    typeof s.expiresAtEpochSec !== "number" ||
    typeof s.ttlSeconds !== "number" ||
    typeof s.proxyBase !== "string"
  ) {
    return null;
  }
  return {
    token: s.token,
    expiresAtEpochSec: s.expiresAtEpochSec,
    ttlSeconds: s.ttlSeconds,
    proxyBase: s.proxyBase,
  };
}

function parseDemoStatus(raw: unknown): DemoStatusPayload | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (r.ok !== true) return null;
  const limits = parseLimits(r.limits);
  if (!limits) return null;

  if (r.signedIn === false) {
    return {
      ok: true,
      signedIn: false,
      googleConfigured: r.googleConfigured !== false,
      limits,
    };
  }

  if (r.signedIn === true && typeof r.csrf === "string") {
    const embedder = parseEmbedder(r.embedder);
    const usage = parseUsage(r.usage);
    if (!embedder || !usage) return null;

    const payload: SignedInDemoStatus = {
      ok: true,
      signedIn: true,
      googleConfigured: r.googleConfigured !== false,
      unlimited: r.unlimited === true || embedder.admin,
      csrf: r.csrf,
      embedder,
      limits,
      usage,
    };
    if (r.session !== undefined) {
      const session = parseSessionGrant(r.session);
      if (!session) return null;
      payload.session = session;
    }
    return payload;
  }

  return null;
}

export async function fetchDemoStatus(
  origin: string,
  signal?: AbortSignal,
): Promise<DemoStatusPayload> {
  const clean = origin.replace(/\/$/, "");
  const response = await fetch(`${clean}/dashboard/demo/status`, {
    method: "GET",
    credentials: "include",
    cache: "no-store",
    headers: { Accept: "application/json" },
    signal,
  });
  if (!response.ok) {
    throw new Error(`Demo status check failed with HTTP ${response.status}.`);
  }
  const parsed = parseDemoStatus(await response.json());
  if (!parsed) {
    throw new Error("Demo status response was unreadable.");
  }
  return parsed;
}

export async function mintDemoSession(
  origin: string,
  csrf: string,
): Promise<DemoMintResult> {
  const clean = origin.replace(/\/$/, "");
  const body = new URLSearchParams({ csrf });
  try {
    const response = await fetch(`${clean}/dashboard/demo/session`, {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });

    let json: unknown = null;
    try {
      json = await response.json();
    } catch {
      json = null;
    }

    if (!response.ok) {
      const errorText =
        typeof json === "object" &&
        json !== null &&
        typeof (json as Record<string, unknown>).error === "string"
          ? ((json as Record<string, unknown>).error as string)
          : `Session request failed with HTTP ${response.status}.`;
      return { ok: false, error: errorText };
    }

    const parsed = parseDemoStatus(json);
    if (!parsed || !parsed.signedIn || !parsed.session) {
      return { ok: false, error: "Server returned an unreadable demo session response." };
    }

    return {
      ok: true,
      data: parsed as DemoSessionMintResponse,
    };
  } catch {
    return { ok: false, error: "Could not reach the Wormhole API server." };
  }
}
