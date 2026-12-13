import assert from "node:assert/strict";
import test from "node:test";
import {
  applyBridgeLoading,
  applyBridgeNavigated,
  applyIframeLoad,
  buildProxiedTabUrl,
  createHomeTab,
  createProxiedTab,
  currentTabEntry,
  entryToOmniboxValue,
  navigateTabHome,
  parseDemoBridgeMessage,
  reloadTabEntry,
  resolveNavigatedUrl,
  resolveOmniboxInput,
  shellNavigateTab,
  stepTabHistory,
} from "../../../site/lib/demo.ts";

const PROXY_BASE = "https://wormhole-api.example/p/tok123/";

function navMsg(raw) {
  const parsed = parseDemoBridgeMessage(raw);
  assert.ok(parsed && parsed.type === "wormhole:navigated", `expected navigated msg: ${JSON.stringify(raw)}`);
  return parsed;
}

function loadMsg(raw) {
  const parsed = parseDemoBridgeMessage(raw);
  assert.ok(parsed && parsed.type === "wormhole:loading", `expected loading msg: ${JSON.stringify(raw)}`);
  return parsed;
}

function historyUrls(tab) {
  return tab.history.map((e) => (e.kind === "home" ? "<home>" : e.url));
}

test("Wikipedia Web_proxy replaceState updates single entry cleanly without duplicate or Back loop", () => {
  let tab = createHomeTab("tab-1");
  const starter = resolveOmniboxInput("en.wikipedia.org/wiki/Web_proxy", "ddg");
  assert.ok(starter);

  // 1. User clicks en.wikipedia.org/wiki/Web_proxy quick starter.
  tab = shellNavigateTab(tab, starter, PROXY_BASE);
  assert.deepEqual(historyUrls(tab), ["<home>", "https://en.wikipedia.org/wiki/Web_proxy"]);
  assert.equal(tab.historyIndex, 1);
  assert.equal(tab.pendingNav, true);

  // 2. DOMContentLoaded fires for /wiki/Web_proxy.
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Web_proxy",
      title: "Proxy server - Wikipedia",
      docId: "doc-wiki-1",
      mode: "load",
    }),
  );
  assert.deepEqual(historyUrls(tab), ["<home>", "https://en.wikipedia.org/wiki/Web_proxy"]);
  assert.equal(tab.historyIndex, 1);
  assert.equal(tab.pendingNav, false);

  // 3. mediawiki.action.view.redirect executes history.replaceState(..., "/wiki/Proxy_server#Web_proxy_servers").
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
      title: "Proxy server - Wikipedia",
      docId: "doc-wiki-1",
      mode: "replace",
    }),
  );
  // 4. Subsequent load and pageshow lifecycle updates for the same docId do not duplicate.
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
      title: "Proxy server - Wikipedia",
      docId: "doc-wiki-1",
      mode: "update",
    }),
  );
  tab = applyIframeLoad(tab, tab.reloadKey);

  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
  ]);
  assert.equal(tab.historyIndex, 1);
  assert.equal(
    entryToOmniboxValue(currentTabEntry(tab)),
    "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
  );

  // 5. Clicking a link to Reverse_proxy, then stepping Back twice reaches Home without looping.
  tab = applyBridgeLoading(
    tab,
    loadMsg({
      type: "wormhole:loading",
      url: "https://en.wikipedia.org/wiki/Reverse_proxy",
      title: "Reverse proxy",
      docId: "doc-wiki-1",
    }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Reverse_proxy",
      title: "Reverse proxy - Wikipedia",
      docId: "doc-wiki-2",
      mode: "load",
    }),
  );
  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
    "https://en.wikipedia.org/wiki/Reverse_proxy",
  ]);
  assert.equal(tab.historyIndex, 2);

  // Back #1 -> Proxy_server#Web_proxy_servers (forward entry Reverse_proxy preserved!).
  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(tab.historyIndex, 1);
  assert.equal(
    entryToOmniboxValue(currentTabEntry(tab)),
    "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
  );
  tab = applyIframeLoad(tab, tab.reloadKey);
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Proxy_server#Web_proxy_servers",
      title: "Proxy server - Wikipedia",
      docId: "doc-wiki-3",
      mode: "load",
    }),
  );
  assert.equal(tab.history.length, 3);
  assert.equal(tab.historyIndex, 1);

  // Back #2 -> Home (both forward entries preserved!).
  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(tab.historyIndex, 0);
  assert.equal(currentTabEntry(tab).kind, "home");
  assert.equal(tab.history.length, 3);

  // Forward #1 -> Proxy_server#Web_proxy_servers, Forward #2 -> Reverse_proxy.
  tab = stepTabHistory(tab, 1, PROXY_BASE);
  assert.equal(tab.historyIndex, 1);
  tab = stepTabHistory(tab, 1, PROXY_BASE);
  assert.equal(tab.historyIndex, 2);
  assert.equal(
    entryToOmniboxValue(currentTabEntry(tab)),
    "https://en.wikipedia.org/wiki/Reverse_proxy",
  );
});

test("Legacy bridge messages without docId/mode do not duplicate same-page hash updates", () => {
  let tab = createHomeTab("tab-1");
  tab = shellNavigateTab(tab, resolveOmniboxInput("en.wikipedia.org/wiki/Web_proxy", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Web_proxy",
      title: "Proxy server - Wikipedia",
    }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://en.wikipedia.org/wiki/Web_proxy#Web_proxy_servers",
      title: "Proxy server - Wikipedia",
    }),
  );
  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://en.wikipedia.org/wiki/Web_proxy#Web_proxy_servers",
  ]);
  assert.equal(tab.historyIndex, 1);
});

test("Back does not skip previous site when a clicked link fails with 413/403/502 or is still loading", () => {
  let tab = createHomeTab("tab-1");
  tab = shellNavigateTab(tab, resolveOmniboxInput("Wormhole proxy", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://duckduckgo.com/?q=Wormhole%20proxy",
      title: "Wormhole proxy at DuckDuckGo",
      docId: "ddg-1",
      mode: "load",
    }),
  );

  // Click result -> SiteA loads normally.
  tab = applyBridgeLoading(
    tab,
    loadMsg({
      type: "wormhole:loading",
      url: "https://example.com/article",
      title: "Example Article",
      docId: "ddg-1",
    }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://example.com/article",
      title: "Example Article",
      docId: "site-a",
      mode: "load",
    }),
  );

  // Click link on SiteA -> SiteB returns 413 (no bridge script is injected).
  tab = applyBridgeLoading(
    tab,
    loadMsg({
      type: "wormhole:loading",
      url: "https://example.com/huge-page",
      title: "Huge Page",
      docId: "site-a",
    }),
  );
  // Only iframe onLoad fires for the 413 error page; no wormhole:navigated ever arrives.
  tab = applyIframeLoad(tab, tab.reloadKey);

  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://duckduckgo.com/?q=Wormhole%20proxy",
    "https://example.com/article",
    "https://example.com/huge-page",
  ]);
  assert.equal(tab.historyIndex, 3);
  assert.equal(tab.loading, false);

  // Clicking Back MUST go to SiteA (example.com/article), NOT skip it to DuckDuckGo!
  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(tab.historyIndex, 2);
  assert.equal(entryToOmniboxValue(currentTabEntry(tab)), "https://example.com/article");

  // Clicking Forward returns to the failed URL so the user can retry it.
  tab = stepTabHistory(tab, 1, PROXY_BASE);
  assert.equal(tab.historyIndex, 3);
  assert.equal(entryToOmniboxValue(currentTabEntry(tab)), "https://example.com/huge-page");
});

test("iframe onLoad firing before wormhole:navigated on Back/Redirect preserves forward history", () => {
  let tab = createHomeTab("tab-1");
  tab = shellNavigateTab(tab, resolveOmniboxInput("https://site-a.example/", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://site-a.example/", title: "A", docId: "d1", mode: "load" }),
  );
  tab = applyBridgeLoading(
    tab,
    loadMsg({ type: "wormhole:loading", url: "https://site-b.example/old", docId: "d1" }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://site-b.example/old", title: "B", docId: "d2", mode: "load" }),
  );
  tab = applyBridgeLoading(
    tab,
    loadMsg({ type: "wormhole:loading", url: "https://site-c.example/", docId: "d2" }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://site-c.example/", title: "C", docId: "d3", mode: "load" }),
  );

  // Step Back from C to B.
  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(tab.historyIndex, 2);

  // Simulate iframe onLoad firing BEFORE queued wormhole:navigated, AND B redirecting to /canonical.
  tab = applyIframeLoad(tab, tab.reloadKey);
  assert.equal(tab.loading, false);
  assert.equal(tab.pendingNav, true);

  tab = applyBridgeNavigated(
    tab,
    navMsg({
      type: "wormhole:navigated",
      url: "https://site-b.example/canonical",
      title: "B Canonical",
      docId: "d4",
      mode: "load",
    }),
  );

  // Forward entry C MUST still be at index 3, and index 2 is updated in place!
  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://site-a.example/",
    "https://site-b.example/canonical",
    "https://site-c.example/",
  ]);
  assert.equal(tab.historyIndex, 2);

  // Forward goes cleanly to C.
  tab = stepTabHistory(tab, 1, PROXY_BASE);
  assert.equal(tab.historyIndex, 3);
  assert.equal(entryToOmniboxValue(currentTabEntry(tab)), "https://site-c.example/");
});

test("Rapid Back and Forward steps traverse every site in exact order without skipping", () => {
  let tab = createHomeTab("tab-1");
  const urls = [
    "https://one.example/",
    "https://two.example/",
    "https://three.example/",
    "https://four.example/",
  ];

  for (let i = 0; i < urls.length; i++) {
    if (i === 0) {
      tab = shellNavigateTab(tab, resolveOmniboxInput(urls[i], "ddg"), PROXY_BASE);
    } else {
      tab = applyBridgeLoading(
        tab,
        loadMsg({ type: "wormhole:loading", url: urls[i], docId: `doc-${i - 1}` }),
      );
    }
    tab = applyBridgeNavigated(
      tab,
      navMsg({ type: "wormhole:navigated", url: urls[i], title: `Page ${i + 1}`, docId: `doc-${i}`, mode: "load" }),
    );
  }

  assert.deepEqual(historyUrls(tab), ["<home>", ...urls]);
  assert.equal(tab.historyIndex, 4);

  // Rapidly click Back 4 times without waiting for iframes to load.
  const backVisited = [];
  for (let i = 0; i < 4; i++) {
    tab = stepTabHistory(tab, -1, PROXY_BASE);
    backVisited.push(currentTabEntry(tab).kind === "home" ? "<home>" : currentTabEntry(tab).url);
  }
  assert.deepEqual(backVisited, [
    "https://three.example/",
    "https://two.example/",
    "https://one.example/",
    "<home>",
  ]);
  assert.equal(tab.historyIndex, 0);

  // Rapidly click Forward 4 times without waiting for iframes to load.
  const fwdVisited = [];
  for (let i = 0; i < 4; i++) {
    tab = stepTabHistory(tab, 1, PROXY_BASE);
    fwdVisited.push(currentTabEntry(tab).url);
  }
  assert.deepEqual(fwdVisited, urls);
  assert.equal(tab.historyIndex, 4);
});

test("Stale iframe onLoad from an earlier reloadKey does not clear loading on current navigation", () => {
  let tab = createHomeTab("tab-1");
  tab = shellNavigateTab(tab, resolveOmniboxInput("https://first.example/", "ddg"), PROXY_BASE);
  const firstKey = tab.reloadKey;
  tab = shellNavigateTab(tab, resolveOmniboxInput("https://second.example/", "ddg"), PROXY_BASE);
  assert.equal(tab.reloadKey, firstKey + 1);
  assert.equal(tab.loading, true);

  tab = applyIframeLoad(tab, firstKey);
  assert.equal(tab.loading, true);

  tab = applyIframeLoad(tab, tab.reloadKey);
  assert.equal(tab.loading, false);
});

test("HTTP 302 redirect on link click updates pending entry in place so Back skips redirector cleanly", () => {
  let tab = createProxiedTab("tab-1", resolveOmniboxInput("https://start.example/", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://start.example/", title: "Start", docId: "d1", mode: "load" }),
  );
  tab = applyBridgeLoading(
    tab,
    loadMsg({ type: "wormhole:loading", url: "https://short.example/go", docId: "d1" }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://final.example/dest", title: "Final", docId: "d2", mode: "load" }),
  );

  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://start.example/",
    "https://final.example/dest",
  ]);
  assert.equal(tab.historyIndex, 2);

  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(entryToOmniboxValue(currentTabEntry(tab)), "https://start.example/");
});

test("Double-clicking two links from the same doc replaces uncommitted pending entry instead of leaking it", () => {
  let tab = createProxiedTab("tab-1", resolveOmniboxInput("https://start.example/", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://start.example/", title: "Start", docId: "d1", mode: "load" }),
  );
  tab = applyBridgeLoading(
    tab,
    loadMsg({ type: "wormhole:loading", url: "https://slow.example/a", docId: "d1" }),
  );
  tab = applyBridgeLoading(
    tab,
    loadMsg({ type: "wormhole:loading", url: "https://fast.example/b", docId: "d1" }),
  );
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://fast.example/b", title: "Fast B", docId: "d2", mode: "load" }),
  );

  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://start.example/",
    "https://fast.example/b",
  ]);
  assert.equal(tab.historyIndex, 2);
});

test("SPA pushState, hashchange, popstate, reload, and home keep tab traces accurate", () => {
  let tab = createProxiedTab("tab-1", resolveOmniboxInput("https://spa.example/", "ddg"), PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/", title: "Home", docId: "s1", mode: "load" }),
  );

  // SPA pushState -> /docs
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/docs", title: "Docs", docId: "s1", mode: "push" }),
  );
  // In-page hashchange -> /docs#api
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/docs#api", title: "Docs", docId: "s1", mode: "hash" }),
  );
  assert.deepEqual(historyUrls(tab), [
    "<home>",
    "https://spa.example/",
    "https://spa.example/docs",
    "https://spa.example/docs#api",
  ]);
  assert.equal(tab.historyIndex, 3);

  // Browser popstate back to /docs moves historyIndex without pushing duplicate.
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/docs", title: "Docs", docId: "s1", mode: "popstate" }),
  );
  assert.equal(tab.historyIndex, 2);
  assert.equal(tab.history.length, 4);

  // Browser popstate forward to /docs#api restores index 3.
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/docs#api", title: "Docs", docId: "s1", mode: "popstate" }),
  );
  assert.equal(tab.historyIndex, 3);

  // Reloading keeps history intact and does not duplicate.
  const beforeReloadKey = tab.reloadKey;
  tab = reloadTabEntry(tab, PROXY_BASE);
  assert.equal(tab.reloadKey, beforeReloadKey + 1);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://spa.example/docs#api", title: "Docs", docId: "s2", mode: "load" }),
  );
  assert.equal(tab.history.length, 4);
  assert.equal(tab.historyIndex, 3);

  // Navigating to Home appends a home entry cleanly, and Back returns to /docs#api.
  tab = navigateTabHome(tab);
  assert.equal(tab.historyIndex, 4);
  assert.equal(currentTabEntry(tab).kind, "home");
  tab = stepTabHistory(tab, -1, PROXY_BASE);
  assert.equal(tab.historyIndex, 3);
  assert.equal(entryToOmniboxValue(currentTabEntry(tab)), "https://spa.example/docs#api");
});

test("Submitting the same URL in omnibox reloads in place without duplicating history", () => {
  let tab = createHomeTab("tab-1");
  const res = resolveOmniboxInput("example.com", "ddg");
  tab = shellNavigateTab(tab, res, PROXY_BASE);
  tab = applyBridgeNavigated(
    tab,
    navMsg({ type: "wormhole:navigated", url: "https://example.com/", title: "Example", docId: "e1", mode: "load" }),
  );
  const key1 = tab.reloadKey;
  tab = shellNavigateTab(tab, res, PROXY_BASE);
  assert.equal(tab.reloadKey, key1 + 1);
  assert.deepEqual(historyUrls(tab), ["<home>", "https://example.com/"]);
  assert.equal(tab.historyIndex, 1);
});

test("Default DuckDuckGo search uses duckduckgo.com and navigated URL detection matches both ddg and ddg-html", () => {
  const defaultSearch = resolveOmniboxInput("Wormhole proxy");
  assert.deepEqual(defaultSearch, {
    kind: "search",
    query: "Wormhole proxy",
    url: "https://duckduckgo.com/?q=Wormhole%20proxy",
    label: "Wormhole proxy — DuckDuckGo",
  });

  const ddgNav = resolveNavigatedUrl("https://duckduckgo.com/?q=Wormhole+proxy", "Wormhole proxy at DuckDuckGo");
  assert.deepEqual(ddgNav, {
    kind: "search",
    query: "Wormhole proxy",
    url: "https://duckduckgo.com/?q=Wormhole+proxy",
    label: "Wormhole proxy at DuckDuckGo",
  });

  const ddgHtmlNav = resolveNavigatedUrl("https://html.duckduckgo.com/html/?q=Wormhole+proxy");
  assert.deepEqual(ddgHtmlNav, {
    kind: "search",
    query: "Wormhole proxy",
    url: "https://html.duckduckgo.com/html/?q=Wormhole+proxy",
    label: "Wormhole proxy — DuckDuckGo",
  });
});

test("Google Accounts keeps OAuth parameters in the fragment and discards rejected flow details", () => {
  const auth = "https://accounts.google.com/o/oauth2/v2/auth?scope=openid+email&state=a%2Fb";
  const shell = new URL(buildProxiedTabUrl(PROXY_BASE, auth));
  assert.equal(shell.search, "?token=tok123");
  assert.equal(shell.hash, "#google=" + Buffer.from(auth).toString("base64url"));
  const rejected = "https://accounts.google.com/v3/signin/rejected?idnf=private&continue=https://other.example";
  assert.equal(resolveOmniboxInput(rejected).url, "https://accounts.google.com/");
  assert.equal(resolveNavigatedUrl(rejected).url, "https://accounts.google.com/");
  assert.doesNotMatch(buildProxiedTabUrl(PROXY_BASE, "https://accounts.google.com.example/signin"), /#google=/);
});

test("buildProxiedTabUrl routes public sites through v2 /frame/ with bridge and keeps fixture.local on v1 /p/", () => {
  assert.equal(
    buildProxiedTabUrl(PROXY_BASE, "https://www.google.com/search?q=wormhole"),
    "https://wormhole-api.example/frame/?token=tok123&url=https%3A%2F%2Fwww.google.com%2Fsearch%3Fq%3Dwormhole&autonav=1&bridge=1",
  );
  assert.equal(
    buildProxiedTabUrl(PROXY_BASE, "https://fixture.local/page"),
    "https://wormhole-api.example/p/tok123/https://fixture.local/page",
  );
});
