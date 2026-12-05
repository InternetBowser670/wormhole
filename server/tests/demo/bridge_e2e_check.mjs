import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const [origin, token, targetUrl] = process.argv.slice(2);
assert.ok(origin && token && targetUrl, "usage: node bridge_e2e_check.mjs <origin> <token> <targetUrl>");

const html = fs.readFileSync(0, "utf8");
const match = html.match(/<script data-wormhole-bridge="1">([\s\S]*?)<\/script>/);
assert.ok(match, "expected injected data-wormhole-bridge script in server HTML");
const bridgeCode = match[1];

const proxyPath = `/p/${token}/`;
const initialHref = `${origin}${proxyPath}${targetUrl}`;

const posted = [];
const replaceStateCalls = [];
const pushStateCalls = [];
const locationReplaceCalls = [];
const locationAssignCalls = [];

function createMockLocation(startHref) {
  let current = new URL(startHref);
  return {
    get href() {
      return current.toString();
    },
    set href(val) {
      current = new URL(String(val), current);
    },
    get origin() {
      return current.origin;
    },
    get pathname() {
      return current.pathname;
    },
    get search() {
      return current.search;
    },
    get hash() {
      return current.hash;
    },
    set hash(val) {
      const s = String(val);
      current.hash = s.startsWith("#") ? s : `#${s}`;
    },
    _setFromHistory(urlStr) {
      current = new URL(String(urlStr), current.origin);
    },
    replace(urlStr) {
      locationReplaceCalls.push(String(urlStr));
      if (String(urlStr).startsWith("#")) {
        current.hash = String(urlStr);
      } else {
        current = new URL(String(urlStr), current);
      }
    },
    assign(urlStr) {
      locationAssignCalls.push(String(urlStr));
      current = new URL(String(urlStr), current);
    },
  };
}

function createEventTarget() {
  const listeners = [];
  return {
    addEventListener(type, fn, opts) {
      const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
      const once = typeof opts === "object" && opts !== null && Boolean(opts.once);
      listeners.push({ type, fn, capture, once });
    },
    dispatch(type, event = {}) {
      const ev = {
        type,
        defaultPrevented: false,
        _stoppedImmediate: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopImmediatePropagation() {
          this._stoppedImmediate = true;
        },
        ...event,
      };
      for (const phaseCapture of [true, false]) {
        const snapshot = listeners.filter((l) => l.type === type && l.capture === phaseCapture);
        for (const item of snapshot) {
          if (ev._stoppedImmediate) break;
          if (item.once) {
            const idx = listeners.indexOf(item);
            if (idx !== -1) listeners.splice(idx, 1);
          }
          item.fn(ev);
        }
      }
      return ev;
    },
  };
}

const winEvents = createEventTarget();
const docEvents = createEventTarget();
const mockLocation = createMockLocation(initialHref);

const mockHistory = {
  state: null,
  replaceState(state, title, url) {
    replaceStateCalls.push({ state, title, url });
    if (url != null && String(url) !== "") {
      mockLocation._setFromHistory(url);
    }
  },
  pushState(state, title, url) {
    pushStateCalls.push({ state, title, url });
    if (url != null && String(url) !== "") {
      mockLocation._setFromHistory(url);
    }
  },
};

let baseHrefElement = null;
const mockDocument = {
  readyState: "loading",
  title: "Proxy server - Wikipedia",
  addEventListener: docEvents.addEventListener,
  querySelector(selector) {
    if (selector === "base[href]") return baseHrefElement;
    return null;
  },
};

const mockWindow = {
  location: mockLocation,
  history: mockHistory,
  document: mockDocument,
  parent: {
    postMessage(msg, targetOrigin) {
      posted.push({ msg, targetOrigin });
    },
  },
  addEventListener: winEvents.addEventListener,
  URL,
  WeakMap,
  Date,
  Math,
  String,
};
mockWindow.window = mockWindow;

vm.runInContext(bridgeCode, vm.createContext(mockWindow));

// 1. DOMContentLoaded emits initial mode="load" with docId.
mockDocument.readyState = "interactive";
docEvents.dispatch("DOMContentLoaded");
assert.equal(posted.length, 1);
assert.equal(posted[0].msg.type, "wormhole:navigated");
assert.equal(posted[0].msg.mode, "load");
assert.equal(posted[0].msg.url, targetUrl);
assert.ok(typeof posted[0].msg.docId === "string" && posted[0].msg.docId.length > 0);
const docId = posted[0].msg.docId;

// 2. Wikipedia mediawiki.action.view.redirect calls history.replaceState(..., "/wiki/Proxy_server#Web_proxy_servers").
mockWindow.history.replaceState(null, "", "/wiki/Proxy_server#Web_proxy_servers");
assert.equal(replaceStateCalls.length, 1);
assert.equal(
  replaceStateCalls[0].url,
  `${proxyPath}http://fixture.test/wiki/Proxy_server#Web_proxy_servers`,
);
assert.equal(
  mockLocation.href,
  `${origin}${proxyPath}http://fixture.test/wiki/Proxy_server#Web_proxy_servers`,
);
assert.equal(posted.length, 2);
assert.equal(posted[1].msg.type, "wormhole:navigated");
assert.equal(posted[1].msg.mode, "replace");
assert.equal(posted[1].msg.docId, docId);
assert.equal(posted[1].msg.url, "http://fixture.test/wiki/Proxy_server#Web_proxy_servers");

// 3. load and non-persisted pageshow emit mode="update" with the canonical replaced URL, never the mangled old URL.
mockDocument.readyState = "complete";
winEvents.dispatch("load");
winEvents.dispatch("pageshow", { persisted: false });
assert.equal(posted.length, 4);
assert.equal(posted[2].msg.mode, "update");
assert.equal(posted[2].msg.docId, docId);
assert.equal(posted[2].msg.url, "http://fixture.test/wiki/Proxy_server#Web_proxy_servers");
assert.equal(posted[3].msg.mode, "update");
assert.equal(posted[3].msg.docId, docId);
assert.equal(posted[3].msg.url, "http://fixture.test/wiki/Proxy_server#Web_proxy_servers");

// 4. SPA history.pushState stays proxied, uses origReplace in-frame (no outer browser history pollution), and emits mode="push".
mockWindow.history.pushState({ p: 2 }, "", "/wiki/Proxy_server/details");
assert.equal(pushStateCalls.length, 0);
assert.equal(replaceStateCalls.length, 2);
assert.equal(
  replaceStateCalls[1].url,
  `${proxyPath}http://fixture.test/wiki/Proxy_server/details`,
);
assert.equal(posted.length, 5);
assert.equal(posted[4].msg.mode, "push");
assert.equal(posted[4].msg.docId, docId);
assert.equal(posted[4].msg.url, "http://fixture.test/wiki/Proxy_server/details");

// 5. Cross-origin replaceState attempt is refused without changing window.location or emitting messages.
const hrefBeforeSpoof = mockLocation.href;
mockWindow.history.replaceState(null, "", "https://evil.example/spoof");
assert.equal(mockLocation.href, hrefBeforeSpoof);
assert.equal(posted.length, 5);

// 6. Same-page hash link click uses location.replace('#Section') and hashchange emits mode="hash".
function makeLink(href, text) {
  const attrs = new Map([["href", href]]);
  return {
    nodeType: 1,
    textContent: text,
    getAttribute(k) {
      return attrs.has(k) ? attrs.get(k) : null;
    },
    closest(sel) {
      return sel.includes("a[href]") ? this : null;
    },
  };
}
const hashLink = makeLink(`${origin}${proxyPath}http://fixture.test/wiki/Proxy_server/details#Section`, "Section");
winEvents.dispatch("click", { button: 0, target: hashLink });
assert.deepEqual(locationReplaceCalls, ["#Section"]);
assert.equal(locationAssignCalls.length, 0);
winEvents.dispatch("hashchange");
assert.equal(posted.length, 6);
assert.equal(posted[5].msg.mode, "hash");
assert.equal(posted[5].msg.url, "http://fixture.test/wiki/Proxy_server/details#Section");

// 6b. SPA click listener that calls preventDefault() is respected and not forced into a full reload.
const spaLink = makeLink(`${origin}${proxyPath}http://fixture.test/spa-route`, "SPA Route");
const prevReplaceLen = locationReplaceCalls.length;
const prevPostedLen = posted.length;
winEvents.dispatch("click", { button: 0, target: spaLink, defaultPrevented: true });
assert.equal(locationReplaceCalls.length, prevReplaceLen);
assert.equal(posted.length, prevPostedLen);

// 6c. <base href> is honored for relative link resolution.
baseHrefElement = {
  getAttribute(k) {
    return k === "href" ? `${origin}${proxyPath}http://fixture.test/sub/dir/` : null;
  },
};
const relUnderBase = makeLink("child.html", "Child");
winEvents.dispatch("click", { button: 0, target: relUnderBase });
assert.equal(
  locationReplaceCalls[locationReplaceCalls.length - 1],
  `${origin}${proxyPath}http://fixture.test/sub/dir/child.html`,
);
const baseLoadingMsg = posted[posted.length - 1].msg;
assert.equal(baseLoadingMsg.type, "wormhole:loading");
assert.equal(baseLoadingMsg.url, "http://fixture.test/sub/dir/child.html");
baseHrefElement = null;

// 7. Cancelled form submit (page calls preventDefault) does NOT emit wormhole:loading.
function makeForm(action) {
  const attrs = new Map([["action", action]]);
  return {
    tagName: "FORM",
    getAttribute(k) {
      return attrs.has(k) ? attrs.get(k) : null;
    },
    hasAttribute(k) {
      return attrs.has(k);
    },
    setAttribute(k, v) {
      attrs.set(k, v);
    },
  };
}
const cancelForm = makeForm("/search");
const beforeCancelLen = posted.length;
winEvents.dispatch("submit", { target: cancelForm, defaultPrevented: true });
assert.equal(cancelForm.getAttribute("action"), `${origin}${proxyPath}http://fixture.test/search`);
assert.equal(posted.length, beforeCancelLen);

// 8. Uncancelled form submit emits wormhole:loading with docId.
const okForm = makeForm("/search");
winEvents.dispatch("submit", { target: okForm });
assert.equal(posted.length, beforeCancelLen + 1);
assert.equal(posted[posted.length - 1].msg.type, "wormhole:loading");
assert.equal(posted[posted.length - 1].msg.url, "http://fixture.test/search");
assert.equal(posted[posted.length - 1].msg.docId, docId);

// 9. Rewritten link click emits wormhole:loading with link title + docId and calls location.replace in-frame.
const nextLink = makeLink(`${origin}${proxyPath}http://fixture.test/wiki/Reverse_proxy`, "Reverse proxy");
winEvents.dispatch("click", { button: 0, target: nextLink });
assert.equal(posted.length, beforeCancelLen + 2);
assert.equal(posted[posted.length - 1].msg.type, "wormhole:loading");
assert.equal(posted[posted.length - 1].msg.url, "http://fixture.test/wiki/Reverse_proxy");
assert.equal(posted[posted.length - 1].msg.title, "Reverse proxy");
assert.equal(posted[posted.length - 1].msg.docId, docId);
assert.equal(
  locationReplaceCalls[locationReplaceCalls.length - 1],
  `${origin}${proxyPath}http://fixture.test/wiki/Reverse_proxy`,
);
assert.equal(locationAssignCalls.length, 0);

// 10. popstate syncs currentDocUrl from proxied window.location and emits mode="popstate".
mockLocation._setFromHistory(`${proxyPath}http://fixture.test/wiki/Proxy_server`);
winEvents.dispatch("popstate");
const lastPosted = posted[posted.length - 1];
assert.equal(lastPosted.msg.mode, "popstate");
assert.equal(lastPosted.msg.url, "http://fixture.test/wiki/Proxy_server");

// 11. On Node 22+, also pipe the live server-emitted bridge messages directly through site/lib/demo.ts.
const major = Number(process.versions.node.split(".")[0]);
if (major >= 22) {
  const demo = await import("../../../site/lib/demo.ts");
  let tab = demo.createHomeTab("tab-1");
  tab = demo.shellNavigateTab(tab, demo.resolveOmniboxInput(targetUrl, "ddg"), `${origin}${proxyPath}`);

  // Replay DOMContentLoaded, Wikipedia replaceState, load, pageshow, pushState, hashchange:
  for (let i = 0; i < 6; i++) {
    const parsed = demo.parseDemoBridgeMessage(posted[i].msg);
    assert.ok(parsed && parsed.type === "wormhole:navigated");
    tab = demo.applyBridgeNavigated(tab, parsed);
  }
  assert.deepEqual(
    tab.history.map((e) => (e.kind === "home" ? "<home>" : e.url)),
    [
      "<home>",
      "http://fixture.test/wiki/Proxy_server#Web_proxy_servers",
      "http://fixture.test/wiki/Proxy_server/details",
      "http://fixture.test/wiki/Proxy_server/details#Section",
    ],
  );
  assert.equal(tab.historyIndex, 3);

  // Replay link click loading (simulating destination returning 413 / no bridge):
  const loadingMsgs = posted.filter((p) => p.msg.type === "wormhole:loading");
  const reverseLoading = loadingMsgs[loadingMsgs.length - 1];
  const clickLoading = demo.parseDemoBridgeMessage(reverseLoading.msg);
  assert.ok(clickLoading && clickLoading.type === "wormhole:loading");
  tab = demo.applyBridgeLoading(tab, clickLoading);
  tab = demo.applyIframeLoad(tab, tab.reloadKey);
  assert.equal(tab.historyIndex, 4);
  assert.equal(demo.entryToOmniboxValue(demo.currentTabEntry(tab)), "http://fixture.test/wiki/Reverse_proxy");

  // Step Back all 4 times — every site must be visited in exact reverse order with none skipped.
  const backUrls = [];
  for (let i = 0; i < 4; i++) {
    tab = demo.stepTabHistory(tab, -1, `${origin}${proxyPath}`);
    const cur = demo.currentTabEntry(tab);
    backUrls.push(cur.kind === "home" ? "<home>" : cur.url);
  }
  assert.deepEqual(backUrls, [
    "http://fixture.test/wiki/Proxy_server/details#Section",
    "http://fixture.test/wiki/Proxy_server/details",
    "http://fixture.test/wiki/Proxy_server#Web_proxy_servers",
    "<home>",
  ]);
}
