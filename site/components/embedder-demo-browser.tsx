"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { FixtureDemo } from "@/components/fixture-demo";
import { GoogleSignIn } from "@/components/google-sign-in";
import { RefreshIcon } from "@/components/icons";
import { authErrorMessage } from "@/lib/dashboard";
import {
  buildProxiedTabUrl,
  buildSearchResolution,
  DEFAULT_DEMO_LIMITS,
  fetchDemoStatus,
  formatBytes,
  formatCountdown,
  mintDemoSession,
  parseDemoBridgeMessage,
  resolveNavigatedUrl,
  resolveOmniboxInput,
  SEARCH_ENGINES,
  type DemoLimits,
  type DemoSessionGrant,
  type DemoStatusPayload,
  type OmniboxResolution,
  type SearchEngine,
} from "@/lib/demo";

type TabHistoryEntry =
  | { kind: "home"; url: ""; label: "New Tab" }
  | { kind: "search"; url: string; label: string; query: string }
  | { kind: "url"; url: string; label: string };

type BrowserTab = {
  id: string;
  history: TabHistoryEntry[];
  historyIndex: number;
  renderedSrc: string | null;
  reloadKey: number;
  loading: boolean;
  initiatedByShell: boolean;
};

function resolutionToHistoryEntry(resolution: OmniboxResolution): TabHistoryEntry {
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

type QuickStarter = {
  label: string;
  input: string;
  kind: "search" | "url";
};

const QUICK_STARTERS: readonly QuickStarter[] = [
  { label: "Wormhole proxy", input: "Wormhole proxy", kind: "search" },
  { label: "example.com", input: "example.com", kind: "url" },
  {
    label: "en.wikipedia.org/wiki/Web_proxy",
    input: "en.wikipedia.org/wiki/Web_proxy",
    kind: "url",
  },
  { label: "fixture.local/page", input: "fixture.local/page", kind: "url" },
];

function createHomeTab(id: string): BrowserTab {
  return {
    id,
    history: [{ kind: "home", url: "", label: "New Tab" }],
    historyIndex: 0,
    renderedSrc: null,
    reloadKey: 0,
    loading: false,
    initiatedByShell: false,
  };
}

function currentTabEntry(tab: BrowserTab): TabHistoryEntry {
  return tab.history[tab.historyIndex] ?? tab.history[0];
}

function entryToOmniboxValue(entry: TabHistoryEntry): string {
  return entry.kind === "home" ? "" : entry.url;
}

function BackIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
      <path
        d="M9.75 3.5 5.25 8l4.5 4.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ForwardIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
      <path
        d="M6.25 3.5 10.75 8l-4.5 4.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function HomeIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
      <path
        d="M2.5 7.25 8 2.75l5.5 4.5V13a.75.75 0 0 1-.75.75H9.75V9.5h-3.5v4.25H3.25A.75.75 0 0 1 2.5 13V7.25Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.45"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function SearchIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      <circle cx="7" cy="7" r="4.25" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="m10.25 10.25 3.25 3.25"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

function GlobeIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.4" />
      <ellipse cx="8" cy="8" rx="2.5" ry="5.5" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="M2.75 8h10.5" fill="none" stroke="currentColor" strokeWidth="1.3" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      <path
        d="M8 3.25v9.5M3.25 8h9.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true">
      <path
        d="m4.25 4.25 7.5 7.5m0-7.5-7.5 7.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

function FreeTierSpecsList({ limits }: { limits: DemoLimits }) {
  const ttlMinutes = Math.max(1, Math.round(limits.sessionTtlSeconds / 60));
  return (
    <dl className="demo-limits-grid">
      <div className="demo-limit-item">
        <dt>Daily byte cap</dt>
        <dd className="nums">{formatBytes(limits.dailyBytes)} / 24h</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Daily request cap</dt>
        <dd className="nums">{limits.dailyRequests} req / 24h</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Burst rate cap</dt>
        <dd className="nums">{limits.requestsPerMinute} req / min</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Max response size</dt>
        <dd className="nums">{formatBytes(limits.maxBodyBytes)} / response</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Concurrency</dt>
        <dd className="nums">{limits.inflightCap} in-flight fetches</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Browser tabs</dt>
        <dd className="nums">{limits.maxTabs} tabs max</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Session lifetime</dt>
        <dd className="nums">{ttlMinutes} minutes</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Allowed methods</dt>
        <dd>
          <code>{limits.methods.join(", ")}</code> only
        </dd>
      </div>
      <div className="demo-limit-item">
        <dt>Media &amp; binaries</dt>
        <dd>{limits.mediaBlocked ? "Audio, video & binary blocked" : "Allowed"}</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Address guard</dt>
        <dd>SSRF &amp; private IPs refused per hop</dd>
      </div>
      <div className="demo-limit-item">
        <dt>Rewriter scope</dt>
        <dd>HTML &amp; CSS only (scripts unchanged)</dd>
      </div>
    </dl>
  );
}

export function EmbedderDemoBrowser({ origin }: { origin: string }) {
  const [status, setStatus] = useState<DemoStatusPayload | null>(null);
  const [sessionGrant, setSessionGrant] = useState<DemoSessionGrant | null>(null);
  const [loading, setLoading] = useState(Boolean(origin));
  const [refreshing, setRefreshing] = useState(false);
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState("");
  const [error, setError] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  const [tabs, setTabs] = useState<BrowserTab[]>(() => [createHomeTab("tab-1")]);
  const [activeTabId, setActiveTabId] = useState("tab-1");
  const nextTabSeqRef = useRef(2);
  const iframeRefs = useRef<Map<string, HTMLIFrameElement>>(new Map());

  const [omniboxInput, setOmniboxInput] = useState("");
  const [homeQuery, setHomeQuery] = useState("");
  const [searchEngine, setSearchEngine] = useState<SearchEngine>("ddg");
  const [browserNotice, setBrowserNotice] = useState("");
  const [limitsOpen, setLimitsOpen] = useState(false);
  const [nowSec, setNowSec] = useState(0);

  const refreshStatus = useCallback(async () => {
    if (!origin) return;
    try {
      const next = await fetchDemoStatus(origin);
      setStatus(next);
      if (next.signedIn && next.session) {
        setSessionGrant(next.session);
      } else if (!next.signedIn) {
        setSessionGrant(null);
      }
      setError("");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not reach the Wormhole API server.",
      );
    }
  }, [origin]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const code = params.get("auth_error");
    if (code) {
      params.delete("auth_error");
      const nextUrl =
        window.location.pathname +
        (params.toString() ? `?${params.toString()}` : "") +
        window.location.hash;
      window.history.replaceState(null, "", nextUrl);
    }

    if (!origin) return;
    let cancelled = false;
    const controller = new AbortController();

    fetchDemoStatus(origin, controller.signal)
      .then(async (next) => {
        if (cancelled) return;
        if (code) setAuthError(authErrorMessage(code));
        setStatus(next);
        setError("");
        setNowSec(Math.floor(Date.now() / 1000));

        if (next.signedIn) {
          if (next.session) {
            setSessionGrant(next.session);
          } else {
            setMinting(true);
            const minted = await mintDemoSession(origin, next.csrf);
            if (cancelled) return;
            setMinting(false);
            if (minted.ok) {
              setStatus(minted.data);
              setSessionGrant(minted.data.session);
              setMintError("");
              setNowSec(Math.floor(Date.now() / 1000));
            } else {
              setMintError(minted.error);
            }
          }
        }
      })
      .catch((err: unknown) => {
        if (cancelled || (err instanceof Error && err.name === "AbortError")) return;
        if (code) setAuthError(authErrorMessage(code));
        setError(
          err instanceof Error
            ? err.message
            : "Could not reach the Wormhole API server.",
        );
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [origin]);

  useEffect(() => {
    if (!status?.signedIn) return;
    const timer = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [status?.signedIn]);

  async function onRetryLoad() {
    if (!origin) return;
    setRefreshing(true);
    try {
      const next = await fetchDemoStatus(origin);
      setStatus(next);
      setError("");
      setNowSec(Math.floor(Date.now() / 1000));
      if (next.signedIn) {
        if (next.session) {
          setSessionGrant(next.session);
        } else {
          setMinting(true);
          const minted = await mintDemoSession(origin, next.csrf);
          setMinting(false);
          if (minted.ok) {
            setStatus(minted.data);
            setSessionGrant(minted.data.session);
            setMintError("");
          } else {
            setMintError(minted.error);
          }
        }
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not reach the Wormhole API server.",
      );
    } finally {
      setRefreshing(false);
    }
  }

  async function onMintOrRenewSession() {
    if (!origin || !status || !status.signedIn) return;
    setMinting(true);
    setMintError("");
    setBrowserNotice("");
    const minted = await mintDemoSession(origin, status.csrf);
    setMinting(false);
    if (!minted.ok) {
      setMintError(minted.error);
      return;
    }
    setStatus(minted.data);
    setSessionGrant(minted.data.session);
    setNowSec(Math.floor(Date.now() / 1000));
  }

  const limits = status?.limits ?? DEFAULT_DEMO_LIMITS;
  const maxTabs = Math.max(1, limits.maxTabs);
  const isAdminUnlimited = Boolean(
    status?.signedIn && (status.unlimited || status.embedder.admin),
  );

  const activeTab = tabs.find((tab) => tab.id === activeTabId) ?? tabs[0];
  const activeEntry = currentTabEntry(activeTab);

  const effectiveNowSec = nowSec;
  const sessionSecondsLeft =
    sessionGrant && effectiveNowSec > 0
      ? Math.max(0, sessionGrant.expiresAtEpochSec - effectiveNowSec)
      : sessionGrant
        ? sessionGrant.ttlSeconds
        : 0;
  const sessionExpired = Boolean(sessionGrant) && effectiveNowSec > 0 && sessionSecondsLeft <= 0;

  const usage = status?.signedIn ? status.usage : null;
  const bytesExhausted = !isAdminUnlimited && Boolean(usage && usage.bytesRemaining <= 0);
  const requestsExhausted = !isAdminUnlimited && Boolean(usage && usage.requestsRemaining <= 0);
  const quotaExhausted = !isAdminUnlimited && (bytesExhausted || requestsExhausted);

  const resetSecondsLeft =
    usage && effectiveNowSec > 0
      ? Math.max(0, usage.windowResetEpochSec - effectiveNowSec)
      : 0;

  const navigateTab = useCallback(
    (tabId: string, resolution: OmniboxResolution) => {
      if (!sessionGrant) {
        setBrowserNotice("Start a free-tier browse session before opening pages.");
        return;
      }
      if (sessionExpired) {
        setBrowserNotice(
          "Your 10-minute demo session expired. Renew your session to continue browsing.",
        );
        return;
      }
      if (quotaExhausted) {
        setBrowserNotice(
          "Your 24-hour free-tier quota is exhausted. Wait for the window reset to browse again.",
        );
        return;
      }

      setBrowserNotice("");
      const proxiedSrc = buildProxiedTabUrl(sessionGrant.proxyBase, resolution.url);
      const nextEntry = resolutionToHistoryEntry(resolution);

      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.id !== tabId) return tab;
          const truncated = tab.history.slice(0, tab.historyIndex + 1);
          const updatedHistory = [...truncated, nextEntry];
          return {
            ...tab,
            history: updatedHistory,
            historyIndex: updatedHistory.length - 1,
            renderedSrc: proxiedSrc,
            reloadKey: tab.reloadKey + 1,
            loading: true,
            initiatedByShell: true,
          };
        }),
      );

      if (tabId === activeTab.id) {
        setOmniboxInput(resolution.url);
      }
    },
    [activeTab.id, quotaExhausted, sessionExpired, sessionGrant],
  );

  const openUrlInNewProxyTab = useCallback(
    (
      sourceTabId: string,
      resolution: OmniboxResolution,
      activate: boolean,
      fallbackCurrentTab: boolean,
    ) => {
      if (!sessionGrant) {
        setBrowserNotice("Start a free-tier browse session before opening pages.");
        return;
      }
      if (sessionExpired) {
        setBrowserNotice(
          "Your 10-minute demo session expired. Renew your session to continue browsing.",
        );
        return;
      }
      if (quotaExhausted) {
        setBrowserNotice(
          "Your 24-hour free-tier quota is exhausted. Wait for the window reset to browse again.",
        );
        return;
      }

      if (!isAdminUnlimited && tabs.length >= maxTabs) {
        if (fallbackCurrentTab) {
          navigateTab(sourceTabId, resolution);
        } else {
          setBrowserNotice(
            `All ${maxTabs} free-tier tabs are open. Close a tab to open another link in a new tab.`,
          );
        }
        return;
      }

      const newId = `tab-${nextTabSeqRef.current++}`;
      const proxiedSrc = buildProxiedTabUrl(sessionGrant.proxyBase, resolution.url);
      const nextEntry = resolutionToHistoryEntry(resolution);
      const newTab: BrowserTab = {
        id: newId,
        history: [{ kind: "home", url: "", label: "New Tab" }, nextEntry],
        historyIndex: 1,
        renderedSrc: proxiedSrc,
        reloadKey: 1,
        loading: true,
        initiatedByShell: true,
      };

      setBrowserNotice("");
      setTabs((prev) => {
        if (!isAdminUnlimited && prev.length >= maxTabs) return prev;
        const sourceIdx = prev.findIndex((t) => t.id === sourceTabId);
        if (sourceIdx === -1) return [...prev, newTab];
        const next = [...prev];
        next.splice(sourceIdx + 1, 0, newTab);
        return next;
      });

      if (activate) {
        setActiveTabId(newId);
        setOmniboxInput(resolution.url);
        setHomeQuery("");
      }
    },
    [
      isAdminUnlimited,
      maxTabs,
      navigateTab,
      quotaExhausted,
      sessionExpired,
      sessionGrant,
      tabs.length,
    ],
  );

  useEffect(() => {
    const cleanOrigin = origin.replace(/\/$/, "");
    if (!cleanOrigin) return;

    function onMessage(event: MessageEvent) {
      if (event.origin !== cleanOrigin) return;
      const msg = parseDemoBridgeMessage(event.data);
      if (!msg) return;

      let sourceTabId: string | null = null;
      for (const [tabId, iframe] of iframeRefs.current.entries()) {
        if (iframe.contentWindow && iframe.contentWindow === event.source) {
          sourceTabId = tabId;
          break;
        }
      }
      if (!sourceTabId) return;

      if (msg.type === "wormhole:open-tab") {
        const resolution = resolveNavigatedUrl(msg.url, msg.title);
        if (!resolution) return;
        openUrlInNewProxyTab(
          sourceTabId,
          resolution,
          msg.activate,
          msg.fallbackCurrentTab,
        );
        return;
      }

      if (msg.type === "wormhole:loading") {
        setTabs((prev) =>
          prev.map((tab) =>
            tab.id === sourceTabId
              ? { ...tab, loading: true, initiatedByShell: false }
              : tab,
          ),
        );
        return;
      }

      if (msg.type === "wormhole:navigated") {
        const resolution = resolveNavigatedUrl(msg.url, msg.title);
        if (!resolution) return;
        const nextEntry = resolutionToHistoryEntry(resolution);

        setTabs((prev) =>
          prev.map((tab) => {
            if (tab.id !== sourceTabId) return tab;
            const current = currentTabEntry(tab);
            if (current.kind !== "home" && current.url === nextEntry.url) {
              const updatedLabel = msg.title ? nextEntry.label : current.label;
              if (updatedLabel === current.label && !tab.loading && !tab.initiatedByShell) {
                return tab;
              }
              const updatedHistory = tab.history.map((item, index) =>
                index === tab.historyIndex && item.kind !== "home"
                  ? { ...item, label: updatedLabel }
                  : item,
              );
              return {
                ...tab,
                history: updatedHistory,
                loading: false,
                initiatedByShell: false,
              };
            }
            if (tab.initiatedByShell && current.kind !== "home") {
              const updatedHistory = tab.history.map((item, index) =>
                index === tab.historyIndex ? nextEntry : item,
              );
              return {
                ...tab,
                history: updatedHistory,
                loading: false,
                initiatedByShell: false,
              };
            }
            const truncated = tab.history.slice(0, tab.historyIndex + 1);
            const updatedHistory = [...truncated, nextEntry];
            return {
              ...tab,
              history: updatedHistory,
              historyIndex: updatedHistory.length - 1,
              loading: false,
              initiatedByShell: false,
            };
          }),
        );

        if (sourceTabId === activeTab.id) {
          setOmniboxInput(nextEntry.url);
        }
        void refreshStatus();
      }
    }

    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [activeTab.id, openUrlInNewProxyTab, origin, refreshStatus]);

  function onSelectTab(tabId: string) {
    const target = tabs.find((tab) => tab.id === tabId);
    if (!target) return;
    setActiveTabId(tabId);
    setOmniboxInput(entryToOmniboxValue(currentTabEntry(target)));
    setHomeQuery("");
    setBrowserNotice("");
  }

  function onNewTab() {
    if (!isAdminUnlimited && tabs.length >= maxTabs) return;
    const newId = `tab-${nextTabSeqRef.current++}`;
    const fresh = createHomeTab(newId);
    setTabs((prev) => [...prev, fresh]);
    setActiveTabId(newId);
    setOmniboxInput("");
    setHomeQuery("");
    setBrowserNotice("");
  }

  function onCloseTab(tabId: string) {
    if (tabs.length <= 1) {
      const replacementId = `tab-${nextTabSeqRef.current++}`;
      const fresh = createHomeTab(replacementId);
      setTabs([fresh]);
      setActiveTabId(replacementId);
      setOmniboxInput("");
      setHomeQuery("");
      setBrowserNotice("");
      return;
    }

    const idx = tabs.findIndex((tab) => tab.id === tabId);
    if (idx === -1) return;
    const nextTabs = tabs.filter((tab) => tab.id !== tabId);
    setTabs(nextTabs);

    if (tabId === activeTab.id) {
      const fallback = nextTabs[Math.min(idx, nextTabs.length - 1)];
      setActiveTabId(fallback.id);
      setOmniboxInput(entryToOmniboxValue(currentTabEntry(fallback)));
      setHomeQuery("");
    }
  }

  function onBack() {
    if (activeTab.historyIndex <= 0) return;
    const targetIdx = activeTab.historyIndex - 1;
    const targetEntry = activeTab.history[targetIdx];
    if (!targetEntry) return;

    if (targetEntry.kind === "home") {
      setTabs((prev) =>
        prev.map((tab) =>
          tab.id === activeTab.id
            ? {
                ...tab,
                historyIndex: targetIdx,
                renderedSrc: null,
                loading: false,
                initiatedByShell: false,
              }
            : tab,
        ),
      );
      setOmniboxInput("");
      setBrowserNotice("");
      return;
    }

    if (!sessionGrant || sessionExpired) {
      setBrowserNotice(
        "Your 10-minute demo session expired. Renew your session to navigate back.",
      );
      return;
    }
    if (quotaExhausted) {
      setBrowserNotice("Daily free-tier quota is exhausted.");
      return;
    }

    const proxiedSrc = buildProxiedTabUrl(sessionGrant.proxyBase, targetEntry.url);
    setTabs((prev) =>
      prev.map((tab) =>
        tab.id === activeTab.id
          ? {
              ...tab,
              historyIndex: targetIdx,
              renderedSrc: proxiedSrc,
              reloadKey: tab.reloadKey + 1,
              loading: true,
              initiatedByShell: true,
            }
          : tab,
      ),
    );
    setOmniboxInput(targetEntry.url);
    setBrowserNotice("");
  }

  function onForward() {
    if (activeTab.historyIndex >= activeTab.history.length - 1) return;
    const targetIdx = activeTab.historyIndex + 1;
    const targetEntry = activeTab.history[targetIdx];
    if (!targetEntry) return;

    if (targetEntry.kind === "home") {
      setTabs((prev) =>
        prev.map((tab) =>
          tab.id === activeTab.id
            ? {
                ...tab,
                historyIndex: targetIdx,
                renderedSrc: null,
                loading: false,
                initiatedByShell: false,
              }
            : tab,
        ),
      );
      setOmniboxInput("");
      setBrowserNotice("");
      return;
    }

    if (!sessionGrant || sessionExpired) {
      setBrowserNotice(
        "Your 10-minute demo session expired. Renew your session to navigate forward.",
      );
      return;
    }
    if (quotaExhausted) {
      setBrowserNotice("Daily free-tier quota is exhausted.");
      return;
    }

    const proxiedSrc = buildProxiedTabUrl(sessionGrant.proxyBase, targetEntry.url);
    setTabs((prev) =>
      prev.map((tab) =>
        tab.id === activeTab.id
          ? {
              ...tab,
              historyIndex: targetIdx,
              renderedSrc: proxiedSrc,
              reloadKey: tab.reloadKey + 1,
              loading: true,
              initiatedByShell: true,
            }
          : tab,
      ),
    );
    setOmniboxInput(targetEntry.url);
    setBrowserNotice("");
  }

  function onReload() {
    if (activeEntry.kind === "home") return;
    if (!sessionGrant || sessionExpired) {
      setBrowserNotice(
        "Your 10-minute demo session expired. Renew your session to reload this page.",
      );
      return;
    }
    if (quotaExhausted) {
      setBrowserNotice("Daily free-tier quota is exhausted.");
      return;
    }

    const proxiedSrc = buildProxiedTabUrl(sessionGrant.proxyBase, activeEntry.url);
    setBrowserNotice("");
    setTabs((prev) =>
      prev.map((tab) =>
        tab.id === activeTab.id
          ? {
              ...tab,
              renderedSrc: proxiedSrc,
              reloadKey: tab.reloadKey + 1,
              loading: true,
              initiatedByShell: true,
            }
          : tab,
      ),
    );
  }

  function onHome() {
    if (activeEntry.kind === "home") return;
    setBrowserNotice("");
    setTabs((prev) =>
      prev.map((tab) => {
        if (tab.id !== activeTab.id) return tab;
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
          initiatedByShell: false,
        };
      }),
    );
    setOmniboxInput("");
    setHomeQuery("");
  }

  function onSubmitOmnibox(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const resolved = resolveOmniboxInput(omniboxInput, searchEngine);
    if (!resolved) return;
    navigateTab(activeTab.id, resolved);
  }

  function onSubmitHomeSearch(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = homeQuery.trim();
    if (!trimmed) return;
    navigateTab(activeTab.id, buildSearchResolution(trimmed, searchEngine));
  }

  function onLaunchStarter(starter: QuickStarter) {
    const resolved = resolveOmniboxInput(starter.input, searchEngine);
    if (!resolved) return;
    navigateTab(activeTab.id, resolved);
  }

  function handleTabLoad(tabId: string) {
    setTabs((prev) =>
      prev.map((tab) =>
        tab.id === tabId ? { ...tab, loading: false, initiatedByShell: false } : tab,
      ),
    );
    void refreshStatus();
  }

  const activeEngine = SEARCH_ENGINES[searchEngine];
  const omniboxPreview = resolveOmniboxInput(omniboxInput, searchEngine);
  const omniboxModeLabel = !omniboxPreview
    ? "Search / URL"
    : omniboxPreview.kind === "search"
      ? activeEngine.shortLabel
      : "URL";

  const bytesPercent =
    usage && limits.dailyBytes > 0
      ? Math.min(100, Math.round((usage.bytesUsed / limits.dailyBytes) * 100))
      : 0;

  return (
    <div className="container">
      <article className="stack">
        <header className="page-head">
          <p className="eyebrow">
            {isAdminUnlimited ? "Admin browser demo" : "Demo"}
          </p>
          <h1>
            {isAdminUnlimited
              ? "Browser demo (no usage limits)"
              : status?.signedIn
                ? "Free-tier browser demo"
                : "Wormhole demo"}
          </h1>
          <p className="lede">
            {isAdminUnlimited
              ? "Signed in as an admin. Browse with DuckDuckGo or Google search, unlimited tabs, a unified search & address bar, and live HTML/CSS rewriting with all usage limits waived."
              : status?.signedIn
                ? "An interactive multi-tab browser inside Wormhole for signed-in embed accounts, with DuckDuckGo & Google search, a unified search & address bar, and live HTML/CSS rewriting."
                : "Try the original built-in fixture demo immediately below, or sign in with your Google embed account to unlock the multi-tab browser demo."}
          </p>
        </header>

        <hr className="section-rule" />

        {authError ? (
          <section className="surface-card" role="alert">
            <div className="card-head">
              <h2>Sign-in did not complete</h2>
              <span className="status-chip" data-tone="bad">
                Error
              </span>
            </div>
            <p className="aside">{authError}</p>
          </section>
        ) : null}

        {!origin ? (
          <section className="surface-card restricted-card">
            <div className="card-head">
              <h2>Backend not configured</h2>
              <span className="status-chip" data-tone="muted">
                Unconfigured
              </span>
            </div>
            <p className="aside">
              Set <code>NEXT_PUBLIC_BACKEND_ORIGIN</code> to connect this demo
              browser to a Wormhole server.
            </p>
          </section>
        ) : loading ? (
          <section className="surface-card restricted-card" aria-live="polite">
            <div className="card-head">
              <h2>Checking demo access</h2>
              <span className="status-chip" data-tone="muted">
                Loading…
              </span>
            </div>
            <p className="aside">
              Contacting <code>{origin}</code> to check your embed account and
              free-tier quota.
            </p>
          </section>
        ) : error ? (
          <section className="surface-card restricted-card" role="alert">
            <div className="card-head">
              <h2>Could not load browser demo</h2>
              <span className="status-chip" data-tone="bad">
                Unavailable
              </span>
            </div>
            <p className="aside">{error}</p>
            <div className="actions">
              <button
                type="button"
                className="button primary"
                disabled={refreshing}
                onClick={() => void onRetryLoad()}
              >
                <RefreshIcon spinning={refreshing} />
                <span>{refreshing ? "Retrying…" : "Try again"}</span>
              </button>
              <Link className="button" href="/status">
                Check API status
              </Link>
            </div>
          </section>
        ) : status && !status.signedIn ? (
          <>
            <FixtureDemo embeddedOnDemoPage />

            <hr className="section-rule" />

            <section
              className="surface-card demo-gate-card"
              aria-labelledby="demo-gate-heading"
            >
              <div className="card-head">
                <div>
                  <p className="eyebrow">Embed account required</p>
                  <h2 id="demo-gate-heading">
                    Sign in for the multi-tab browser demo
                  </h2>
                </div>
                <span
                  className="status-chip"
                  data-tone={status.googleConfigured ? "on" : "warn"}
                >
                  {status.googleConfigured ? "Free Tier" : "OAuth not configured"}
                </span>
              </div>
              <p className="aside">
                Already have an embed account? Sign in with Google to unlock the
                multi-tab browser demo with DuckDuckGo (default) &amp; Google
                search, an omnibox search/address bar, and live HTML/CSS
                rewriting under free-tier limits (admins have no usage limits).
              </p>

              <div className="demo-gate-columns">
                <div className="demo-gate-box">
                  <h3>What is unlocked</h3>
                  <ul className="demo-feature-list">
                    <li>
                      DuckDuckGo HTML (default) &amp; Google search from the
                      start screen or omnibox
                    </li>
                    <li>
                      Up to {limits.maxTabs} concurrent browser tabs with kept tab
                      state (unlimited for admins)
                    </li>
                    <li>
                      Unified search &amp; address bar with live URL / search
                      detection
                    </li>
                    <li>
                      Same server-side HTML &amp; CSS rewriter used by embedded
                      frames
                    </li>
                  </ul>
                </div>
                <div className="demo-gate-box">
                  <h3>Strict free-tier limits</h3>
                  <FreeTierSpecsList limits={limits} />
                </div>
              </div>

              <div className="actions">
                <GoogleSignIn
                  origin={origin}
                  nextPath="/demo"
                  disabled={!status.googleConfigured}
                />
              </div>
            </section>
          </>
        ) : status && status.signedIn && usage ? (
          <section className="demo-workspace" aria-label="Free-tier browser workspace">
            <div className="demo-telemetry-card">
              <div className="demo-telemetry-row">
                <div className="demo-telemetry-identity">
                  <span className="demo-mark">
                    {isAdminUnlimited ? "Admin · No limits" : "Free Tier"}
                  </span>
                  <span className="demo-account-label">
                    {status.embedder.email || status.embedder.name || status.embedder.subject}
                  </span>
                  <Link className="demo-inline-link" href="/dashboard">
                    Account
                  </Link>
                </div>

                <div className="demo-telemetry-metrics">
                  {isAdminUnlimited ? (
                    <>
                      <div className="demo-stat-pill">
                        <span className="demo-stat-label">Bytes used</span>
                        <span className="demo-stat-value nums" data-tone="ok">
                          {formatBytes(usage.bytesUsed)} · Unlimited
                        </span>
                      </div>

                      <div className="demo-stat-pill">
                        <span className="demo-stat-label">Requests</span>
                        <span className="demo-stat-value nums" data-tone="ok">
                          {usage.requestsUsed} · Unlimited
                        </span>
                      </div>

                      <div className="demo-stat-pill">
                        <span className="demo-stat-label">Rate cap</span>
                        <span className="demo-stat-value nums" data-tone="ok">
                          None
                        </span>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="demo-quota-block">
                        <div className="demo-quota-head">
                          <span>Daily bytes</span>
                          <span className="nums">
                            {formatBytes(usage.bytesUsed)} / {formatBytes(limits.dailyBytes)}
                          </span>
                        </div>
                        <div
                          className="demo-progress-track"
                          role="progressbar"
                          aria-label="Daily free-tier bytes used"
                          aria-valuemin={0}
                          aria-valuemax={limits.dailyBytes}
                          aria-valuenow={usage.bytesUsed}
                          data-tone={
                            bytesExhausted
                              ? "bad"
                              : bytesPercent >= 80
                                ? "warn"
                                : "ok"
                          }
                        >
                          <span
                            className="demo-progress-fill"
                            style={{ width: `${bytesPercent}%` }}
                          />
                        </div>
                      </div>

                      <div className="demo-stat-pill">
                        <span className="demo-stat-label">Requests</span>
                        <span
                          className="demo-stat-value nums"
                          data-tone={requestsExhausted ? "bad" : undefined}
                        >
                          {usage.requestsUsed} / {limits.dailyRequests} req
                        </span>
                      </div>

                      <div className="demo-stat-pill">
                        <span className="demo-stat-label">Rate cap</span>
                        <span className="demo-stat-value nums">
                          {usage.requestsLastMinute} / {limits.requestsPerMinute}/min
                        </span>
                      </div>
                    </>
                  )}

                  <div className="demo-stat-pill">
                    <span className="demo-stat-label">Session</span>
                    <span
                      className="demo-stat-value nums"
                      data-tone={
                        !sessionGrant || sessionExpired
                          ? "warn"
                          : sessionSecondsLeft <= 60
                            ? "warn"
                            : "ok"
                      }
                    >
                      {minting
                        ? "Starting…"
                        : sessionGrant
                          ? sessionExpired
                            ? "Expired"
                            : formatCountdown(sessionSecondsLeft)
                          : "Not started"}
                    </span>
                  </div>
                </div>

                <div className="demo-telemetry-actions">
                  {!sessionGrant || sessionExpired ? (
                    <button
                      type="button"
                      className="button primary compact"
                      disabled={minting}
                      onClick={() => void onMintOrRenewSession()}
                    >
                      {minting
                        ? "Starting…"
                        : sessionExpired
                          ? isAdminUnlimited
                            ? "Renew session"
                            : "Renew 10-min session"
                          : "Start session"}
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="button compact"
                    aria-expanded={limitsOpen}
                    aria-controls="free-tier-limits-panel"
                    onClick={() => setLimitsOpen((open) => !open)}
                  >
                    {limitsOpen
                      ? "Hide limits"
                      : isAdminUnlimited
                        ? "Limits (exempt)"
                        : "Free-tier limits"}
                  </button>
                </div>
              </div>

              {limitsOpen ? (
                <div
                  id="free-tier-limits-panel"
                  className="demo-limits-panel"
                >
                  {isAdminUnlimited ? (
                    <p className="aside">
                      <strong>Admin exemption active:</strong> saved admin
                      accounts have no usage limits (no byte, request, burst
                      rate, response size, concurrency, tab, HTTP method, or
                      media/binary caps). Usage counters continue recording for
                      visibility, and the SSRF address guard stays active.
                    </p>
                  ) : (
                    <>
                      <p className="aside">
                        All limits below are enforced by the Wormhole backend
                        for every free-tier browse session.
                      </p>
                      <FreeTierSpecsList limits={limits} />
                    </>
                  )}
                </div>
              ) : null}
            </div>

            {mintError ? (
              <div className="demo-alert-banner" role="alert" data-tone="bad">
                <span>
                  Could not mint a demo session: {mintError}
                </span>
                <button
                  type="button"
                  className="button compact primary"
                  disabled={minting}
                  onClick={() => void onMintOrRenewSession()}
                >
                  {minting ? "Retrying…" : "Retry session"}
                </button>
              </div>
            ) : null}

            {sessionExpired ? (
              <div className="demo-alert-banner" role="status" data-tone="warn">
                <span>
                  Your 10-minute free-tier browse session has expired. Open tabs
                  stay visible, and renewing switches future reloads and
                  navigations to a fresh token.
                </span>
                <button
                  type="button"
                  className="button compact primary"
                  disabled={minting}
                  onClick={() => void onMintOrRenewSession()}
                >
                  {minting ? "Renewing…" : "Renew 10-min session"}
                </button>
              </div>
            ) : null}

            {quotaExhausted ? (
              <div className="demo-alert-banner" role="alert" data-tone="bad">
                <span>
                  {bytesExhausted && requestsExhausted
                    ? "Daily free-tier byte and request limits reached (0 remaining)."
                    : bytesExhausted
                      ? "Daily free-tier byte limit reached (0 B remaining)."
                      : "Daily free-tier request limit reached (0 requests remaining)."}{" "}
                  Window resets{" "}
                  {resetSecondsLeft > 0
                    ? `in ${formatCountdown(resetSecondsLeft)}`
                    : "soon"}
                  .
                </span>
              </div>
            ) : null}

            {browserNotice ? (
              <div className="demo-alert-banner" role="status" data-tone="warn">
                <span>{browserNotice}</span>
              </div>
            ) : null}

            <div className="demo-frame-mat">
              <div className="browser-bezel">
                <div className="browser-tabstrip">
                  <span className="bezel-dots" aria-hidden="true">
                    <span className="dot dot-accent" />
                    <span className="dot dot-warm" />
                    <span className="dot dot-stone" />
                  </span>

                  <div
                    className="browser-tabs"
                    role="tablist"
                    aria-label="Browser tabs"
                  >
                    {tabs.map((tab) => {
                      const entry = currentTabEntry(tab);
                      const isActive = tab.id === activeTab.id;
                      return (
                        <div
                          key={tab.id}
                          className={`browser-tab-item${isActive ? " is-active" : ""}`}
                        >
                          <button
                            type="button"
                            role="tab"
                            id={`demo-tab-${tab.id}`}
                            aria-selected={isActive}
                            aria-controls={`demo-panel-${tab.id}`}
                            className="browser-tab-btn"
                            onClick={() => onSelectTab(tab.id)}
                            onMouseDown={(event) => {
                              if (event.button === 1) event.preventDefault();
                            }}
                            onAuxClick={(event) => {
                              if (event.button === 1) {
                                event.preventDefault();
                                onCloseTab(tab.id);
                              }
                            }}
                            title={entry.label}
                          >
                            <span
                              className={`browser-tab-icon${tab.loading ? " is-loading" : ""}`}
                              aria-hidden="true"
                            >
                              {entry.kind === "home" ? (
                                <HomeIcon />
                              ) : entry.kind === "search" ? (
                                <SearchIcon />
                              ) : (
                                <GlobeIcon />
                              )}
                            </span>
                            <span className="browser-tab-title">{entry.label}</span>
                          </button>
                          <button
                            type="button"
                            className="browser-tab-close"
                            aria-label={`Close ${entry.label} tab`}
                            title={`Close ${entry.label}`}
                            onClick={() => onCloseTab(tab.id)}
                          >
                            <CloseIcon />
                          </button>
                        </div>
                      );
                    })}

                    <button
                      type="button"
                      className="browser-new-tab-btn"
                      disabled={!isAdminUnlimited && tabs.length >= maxTabs}
                      onClick={onNewTab}
                      aria-label="New tab"
                      title={
                        !isAdminUnlimited && tabs.length >= maxTabs
                          ? `${tabs.length}/${maxTabs} free-tier tabs open`
                          : "Open new tab"
                      }
                    >
                      <PlusIcon />
                    </button>
                  </div>

                  <span className="browser-tab-cap nums">
                    {isAdminUnlimited
                      ? `${tabs.length} ${tabs.length === 1 ? "tab" : "tabs"} · Unlimited`
                      : `${tabs.length}/${maxTabs} ${tabs.length >= maxTabs ? "free-tier tabs" : "tabs"}`}
                  </span>
                </div>

                <div className="browser-toolbar">
                  <div className="browser-nav-btns">
                    <button
                      type="button"
                      className="browser-nav-btn"
                      disabled={activeTab.historyIndex <= 0}
                      onClick={onBack}
                      aria-label="Back"
                      title="Back"
                    >
                      <BackIcon />
                    </button>
                    <button
                      type="button"
                      className="browser-nav-btn"
                      disabled={activeTab.historyIndex >= activeTab.history.length - 1}
                      onClick={onForward}
                      aria-label="Forward"
                      title="Forward"
                    >
                      <ForwardIcon />
                    </button>
                    <button
                      type="button"
                      className="browser-nav-btn"
                      disabled={
                        activeEntry.kind === "home" ||
                        !sessionGrant ||
                        sessionExpired ||
                        quotaExhausted
                      }
                      onClick={onReload}
                      aria-label="Reload"
                      title="Reload"
                    >
                      <RefreshIcon spinning={activeTab.loading} />
                    </button>
                    <button
                      type="button"
                      className="browser-nav-btn"
                      disabled={activeEntry.kind === "home"}
                      onClick={onHome}
                      aria-label="Home (Search start page)"
                      title="Home (Search start page)"
                    >
                      <HomeIcon />
                    </button>
                  </div>

                  <form className="omnibox-form" onSubmit={onSubmitOmnibox}>
                    <span
                      className="omnibox-mode-pill"
                      data-mode={omniboxPreview?.kind ?? "idle"}
                    >
                      {omniboxModeLabel}
                    </span>
                    <input
                      type="text"
                      className="omnibox-input"
                      value={omniboxInput}
                      onChange={(event) => setOmniboxInput(event.target.value)}
                      placeholder={`Search ${activeEngine.label} or type a URL (e.g. example.com)`}
                      aria-label={`Search ${activeEngine.label} or enter URL`}
                      spellCheck={false}
                      autoCapitalize="none"
                      autoCorrect="off"
                    />
                    <button
                      type="submit"
                      className="omnibox-go-btn"
                      disabled={!omniboxPreview || !sessionGrant || sessionExpired || quotaExhausted}
                    >
                      Go
                    </button>
                  </form>

                  <div
                    className="browser-engine-switch"
                    role="group"
                    aria-label="Search engine"
                  >
                    {(["ddg", "google"] as const).map((engineId) => {
                      const item = SEARCH_ENGINES[engineId];
                      const active = searchEngine === engineId;
                      return (
                        <button
                          key={engineId}
                          type="button"
                          className={`browser-engine-btn${active ? " is-active" : ""}`}
                          aria-pressed={active}
                          onClick={() => setSearchEngine(engineId)}
                          title={`Use ${item.label} for searches`}
                        >
                          {item.shortLabel}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="browser-viewport">
                  {tabs.map((tab) => {
                    const entry = currentTabEntry(tab);
                    const isActive = tab.id === activeTab.id;
                    return (
                      <div
                        key={tab.id}
                        id={`demo-panel-${tab.id}`}
                        role="tabpanel"
                        aria-labelledby={`demo-tab-${tab.id}`}
                        hidden={!isActive}
                        className={
                          isActive
                            ? "browser-tabpanel"
                            : "browser-tabpanel is-hidden"
                        }
                      >
                        {entry.kind !== "home" && tab.renderedSrc ? (
                          <iframe
                            ref={(el) => {
                              if (el) iframeRefs.current.set(tab.id, el);
                              else iframeRefs.current.delete(tab.id);
                            }}
                            key={`${tab.id}-${tab.reloadKey}`}
                            title={entry.label}
                            src={tab.renderedSrc}
                            sandbox="allow-same-origin allow-scripts allow-forms"
                            onLoad={() => handleTabLoad(tab.id)}
                          />
                        ) : (
                          <div className="browser-start-screen">
                            <div className="browser-start-inner">
                              <p className="demo-mark">
                                Proxied {activeEngine.label} Search
                              </p>
                              <h2>Search or browse through Wormhole</h2>
                              <p className="aside">
                                {isAdminUnlimited
                                  ? "Every search and page opens inside Wormhole’s server-side HTML/CSS rewriter (scripts stay unchanged in v1) with no admin usage limits."
                                  : "Every search and page opens inside Wormhole’s server-side HTML/CSS rewriter (scripts stay unchanged in v1) under free-tier caps."}
                              </p>

                              <form
                                className="browser-start-search"
                                onSubmit={onSubmitHomeSearch}
                              >
                                <input
                                  type="search"
                                  className="browser-start-input"
                                  value={homeQuery}
                                  onChange={(event) =>
                                    setHomeQuery(event.target.value)
                                  }
                                  placeholder={`Search ${activeEngine.label}…`}
                                  aria-label={`Search ${activeEngine.label}`}
                                />
                                <button
                                  type="submit"
                                  className="button primary"
                                  disabled={
                                    !homeQuery.trim() ||
                                    !sessionGrant ||
                                    sessionExpired ||
                                    quotaExhausted
                                  }
                                >
                                  <SearchIcon />
                                  <span>Search with {activeEngine.label}</span>
                                </button>
                              </form>

                              <div className="browser-starters">
                                <span className="browser-starters-label">
                                  Quick launch
                                </span>
                                <div className="browser-starters-list">
                                  {QUICK_STARTERS.map((starter) => (
                                    <button
                                      key={starter.input}
                                      type="button"
                                      className="browser-starter-pill"
                                      disabled={
                                        !sessionGrant ||
                                        sessionExpired ||
                                        quotaExhausted
                                      }
                                      onClick={() => onLaunchStarter(starter)}
                                    >
                                      {starter.kind === "search" ? (
                                        <SearchIcon />
                                      ) : (
                                        <GlobeIcon />
                                      )}
                                      <span>{starter.label}</span>
                                    </button>
                                  ))}
                                </div>
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>
        ) : null}
      </article>
    </div>
  );
}
