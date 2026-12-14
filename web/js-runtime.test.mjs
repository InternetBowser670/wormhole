import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  WormholeLocation,
  createWormholeRuntime,
  installWormholeRuntime,
} from "./js-runtime.js";
import {
  RUNTIME_MODULE_ORDER,
  buildClassicRuntimeBundle,
} from "./runtime-bundle.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PROXY_BASE = "https://wormhole.test";
const TOKEN = "tok_runtime_test";
const DOC_URL = "https://app.example.com:8443/dir/page.html?x=1#top";

function proxyUrl(target, { base = PROXY_BASE, token = TOKEN } = {}) {
  return `${base}/frame/v2/${token}/${target}`;
}

// Lightweight mock JS rewriter matching js-rewriter.js contract for standalone tests.
function mockRewriteJs(code, opts = {}) {
  const rt = opts.runtimeName || "__wh$";
  let out = String(code);
  // Skip rewriting if inside function parameter list `function(location)`
  if (/^\s*\((?:async\s+)?function\*?\s*\(\s*location\b/.test(out)) {
    return out;
  }
  out = out.replace(/\blocation\.href\s*=\s*([^;\n}]+)/g, `${rt}.setLocHref($1)`);
  out = out.replace(/\blocation\s*=\s*([^;\n}]+)/g, `(location === ${rt}.realLoc ? ${rt}.setLocHref($1) : (location = $1))`);
  out = out.replace(/\blocation\.pathname\b/g, `${rt}.checkLoc(location).pathname`);
  return out;
}

function mockRewriteImportMap(jsonText, opts = {}) {
  const obj = JSON.parse(jsonText);
  if (obj.imports) {
    for (const [k, v] of Object.entries(obj.imports)) {
      if (typeof v === "string" && (v.startsWith("./") || v.startsWith("/") || v.startsWith("https://"))) {
        const abs = new URL(v, opts.baseUrl || DOC_URL).href;
        obj.imports[k] = proxyUrl(abs, { base: opts.proxyBase, token: opts.token });
      }
    }
  }
  return JSON.stringify(obj);
}

function createMockStorage() {
  const map = new Map();
  return {
    _map: map,
    get length() {
      return map.size;
    },
    key(index) {
      let i = 0;
      for (const k of map.keys()) {
        if (i === index) return k;
        i += 1;
      }
      return null;
    },
    getItem(k) {
      return map.has(String(k)) ? map.get(String(k)) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    },
  };
}

function createMockDomEnvironment(options = {}) {
  const navCalls = [];
  const fetchCalls = [];
  const xhrCalls = [];
  const beaconCalls = [];
  const workerCalls = [];
  const openCalls = [];
  const historyCalls = [];
  const postMessageCalls = [];
  const swMessages = [];
  const timerCalls = [];
  const writes = [];
  const parseCalls = [];

  class MockLocation {
    constructor(href) {
      this._u = new URL(href);
    }
    get href() {
      return this._u.href;
    }
    set href(v) {
      navCalls.push({ mode: "href", url: String(v) });
      this._u = new URL(String(v), this._u.href);
    }
    get origin() {
      return this._u.origin;
    }
    get pathname() {
      return this._u.pathname;
    }
    assign(v) {
      navCalls.push({ mode: "assign", url: String(v) });
      this._u = new URL(String(v), this._u.href);
    }
    replace(v) {
      navCalls.push({ mode: "replace", url: String(v) });
      this._u = new URL(String(v), this._u.href);
    }
    reload(force) {
      navCalls.push({ mode: "reload", force });
    }
    toString() {
      return this._u.href;
    }
  }

  class MockNode {
    constructor(tagName = "") {
      this.tagName = tagName.toUpperCase();
      this._textContent = "";
    }
    get textContent() {
      return this._textContent;
    }
    set textContent(v) {
      this._textContent = String(v ?? "");
    }
  }

  class MockElement extends MockNode {
    constructor(tagName = "DIV") {
      super(tagName);
      this._attrs = new Map();
      this._innerHTML = "";
      this._outerHTML = "";
      this.adjacentCalls = [];
      this.type = "";
    }
    setAttribute(name, value) {
      this._attrs.set(String(name).toLowerCase(), String(value));
    }
    getAttribute(name) {
      const k = String(name).toLowerCase();
      return this._attrs.has(k) ? this._attrs.get(k) : null;
    }
    removeAttribute(name) {
      this._attrs.delete(String(name).toLowerCase());
    }
    setAttributeNS(_ns, name, value) {
      this.setAttribute(name, value);
    }
    get innerHTML() {
      return this._innerHTML;
    }
    set innerHTML(v) {
      this._innerHTML = String(v ?? "");
    }
    get outerHTML() {
      return this._outerHTML;
    }
    set outerHTML(v) {
      this._outerHTML = String(v ?? "");
    }
    insertAdjacentHTML(pos, html) {
      this.adjacentCalls.push({ pos, html });
    }
    appendChild(node) {
      if (!this.children) this.children = [];
      this.children.push(node);
      if (node && typeof node === "object") node.parentNode = this;
      return node;
    }
    removeChild(node) {
      if (!this.children) return node;
      this.children = this.children.filter((child) => child !== node);
      return node;
    }
    addEventListener() {}
    get isConnected() {
      return true;
    }
  }

  class MockHTMLElement extends MockElement {}
  class MockHTMLAnchorElement extends MockHTMLElement {
    constructor() {
      super("A");
    }
    get href() {
      return this._attrs.get("href") || "";
    }
    set href(v) {
      this.setAttribute("href", v);
    }
  }
  class MockHTMLAreaElement extends MockHTMLElement {
    constructor() {
      super("AREA");
    }
    get href() {
      return this._attrs.get("href") || "";
    }
    set href(v) {
      this.setAttribute("href", v);
    }
  }
  class MockHTMLImageElement extends MockHTMLElement {
    constructor() {
      super("IMG");
    }
  }
  class MockHTMLScriptElement extends MockHTMLElement {
    constructor() {
      super("SCRIPT");
    }
    get text() {
      return this.textContent;
    }
    set text(v) {
      this.textContent = v;
    }
  }
  class MockHTMLLinkElement extends MockHTMLElement {
    constructor() {
      super("LINK");
    }
  }
  class MockHTMLIFrameElement extends MockHTMLElement {
    constructor() {
      super("IFRAME");
      this._cw = null;
      this._cd = null;
    }
    get contentWindow() {
      return this._cw;
    }
    get contentDocument() {
      return this._cd;
    }
  }
  class MockHTMLFormElement extends MockHTMLElement {
    constructor() {
      super("FORM");
    }
  }
  class MockHTMLButtonElement extends MockHTMLElement {
    constructor() {
      super("BUTTON");
    }
  }
  class MockHTMLInputElement extends MockHTMLElement {
    constructor() {
      super("INPUT");
    }
  }
  class MockHTMLMediaElement extends MockHTMLElement {}
  class MockHTMLVideoElement extends MockHTMLMediaElement {
    constructor() {
      super("VIDEO");
    }
  }
  class MockHTMLSourceElement extends MockHTMLElement {
    constructor() {
      super("SOURCE");
    }
  }
  class MockHTMLObjectElement extends MockHTMLElement {
    constructor() {
      super("OBJECT");
    }
  }
  class MockHTMLEmbedElement extends MockHTMLElement {
    constructor() {
      super("EMBED");
    }
  }
  class MockHTMLBaseElement extends MockHTMLElement {
    constructor() {
      super("BASE");
    }
  }

  class MockRange {
    createContextualFragment(html) {
      return { fragmentHtml: html };
    }
  }

  class MockDOMParser {
    parseFromString(str, type) {
      parseCalls.push({ str, type });
      return { parsed: str, type };
    }
  }

  class MockCSSStyleDeclaration {
    constructor() {
      this._props = new Map();
      this._cssText = "";
    }
    setProperty(name, val, prio) {
      this._props.set(name, { val, prio });
    }
    get cssText() {
      return this._cssText;
    }
    set cssText(v) {
      this._cssText = v;
    }
  }

  class MockRequest {
    constructor(input, init = {}) {
      this._url = typeof input === "string" ? input : input.url;
      this.method = init.method || (typeof input === "object" && input.method) || "GET";
      this.headers = init.headers || {};
    }
    get url() {
      return this._url;
    }
  }

  class MockResponse {
    constructor(url) {
      this._url = url;
    }
    get url() {
      return this._url;
    }
  }

  class MockXMLHttpRequest {
    constructor() {
      this._responseURL = "";
    }
    open(method, url, ...rest) {
      xhrCalls.push({ method, url, rest });
      this._responseURL = url;
    }
    get responseURL() {
      return this._responseURL;
    }
  }

  class MockEventSource {
    constructor(url, init) {
      this._url = url;
      this.init = init;
    }
    get url() {
      return this._url;
    }
  }
  MockEventSource.CONNECTING = 0;
  MockEventSource.OPEN = 1;
  MockEventSource.CLOSED = 2;

  class MockWorker {
    constructor(url, opts) {
      workerCalls.push({ kind: "Worker", url, opts });
    }
  }
  class MockSharedWorker {
    constructor(url, opts) {
      workerCalls.push({ kind: "SharedWorker", url, opts });
    }
  }

  class MockMessageEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.data = init.data;
      this._origin = init.origin || "";
      this.source = init.source ?? null;
    }
    get origin() {
      return this._origin;
    }
  }

  class MockDocument {
    constructor() {
      this._referrer = options.rawReferrer || "";
      this._cookie = "";
      this.created = [];
      this.body = new MockElement("BODY");
      this.documentElement = this.body;
    }
    createElement(tag) {
      const upper = String(tag || "DIV").toUpperCase();
      let el;
      if (upper === "IFRAME") {
        el = new MockHTMLIFrameElement();
        const child = new MockWindow();
        child.location = new MockLocation("about:blank");
        child.document = {};
        child.frameElement = el;
        child.closed = false;
        child.focus = () => {};
        child.close = () => {};
        child.window = child;
        child.self = child;
        el._cw = child;
      } else if (upper === "A") {
        el = new MockHTMLAnchorElement();
      } else if (upper === "BUTTON") {
        el = new MockHTMLButtonElement();
      } else {
        el = new MockElement(upper);
      }
      this.created.push(el);
      return el;
    }
    get referrer() {
      return this._referrer;
    }
    get cookie() {
      return this._cookie;
    }
    set cookie(v) {
      this._cookie = v;
    }
    get URL() {
      return "real-doc-url";
    }
    get documentURI() {
      return "real-doc-uri";
    }
    get baseURI() {
      return "real-base-uri";
    }
    get domain() {
      return "wormhole.test";
    }
    set domain(_v) {}
    write(...args) {
      writes.push({ fn: "write", args });
    }
    writeln(...args) {
      writes.push({ fn: "writeln", args });
    }
    querySelector() {
      return options.baseHrefElement || null;
    }
  }

  const realLoc = new MockLocation(
    options.realLocHref || proxyUrl(DOC_URL, { base: options.proxyBase || PROXY_BASE, token: options.token || TOKEN }),
  );

  class MockWindow {
    postMessage(message, targetOrigin, transfer) {
      postMessageCalls.push({ receiver: this, message, targetOrigin, transfer });
    }
  }

  const listeners = new Map();
  const win = new MockWindow();
  Object.assign(win, {
    Window: MockWindow,
    Location: MockLocation,
    location: realLoc,
    document: new MockDocument(),
    Node: MockNode,
    Element: MockElement,
    HTMLElement: MockHTMLElement,
    HTMLAnchorElement: MockHTMLAnchorElement,
    HTMLAreaElement: MockHTMLAreaElement,
    HTMLImageElement: MockHTMLImageElement,
    HTMLScriptElement: MockHTMLScriptElement,
    HTMLLinkElement: MockHTMLLinkElement,
    HTMLIFrameElement: MockHTMLIFrameElement,
    HTMLFormElement: MockHTMLFormElement,
    HTMLButtonElement: MockHTMLButtonElement,
    HTMLInputElement: MockHTMLInputElement,
    HTMLMediaElement: MockHTMLMediaElement,
    HTMLVideoElement: MockHTMLVideoElement,
    HTMLSourceElement: MockHTMLSourceElement,
    HTMLObjectElement: MockHTMLObjectElement,
    HTMLEmbedElement: MockHTMLEmbedElement,
    HTMLBaseElement: MockHTMLBaseElement,
    Range: MockRange,
    DOMParser: MockDOMParser,
    CSSStyleDeclaration: MockCSSStyleDeclaration,
    Request: MockRequest,
    Response: MockResponse,
    XMLHttpRequest: MockXMLHttpRequest,
    EventSource: MockEventSource,
    Worker: MockWorker,
    SharedWorker: MockSharedWorker,
    MessageEvent: MockMessageEvent,
    DOMException: class MockDOMException extends Error {
      constructor(msg, name) {
        super(msg);
        this.name = name;
      }
    },
    fetch: async (input, init) => {
      const url = typeof input === "string" ? input : input._url !== undefined ? input._url : input.url;
      fetchCalls.push({ input, url, init });
      return new MockResponse(url);
    },
    navigator: {
      sendBeacon(url, data) {
        beaconCalls.push({ url, data });
        return true;
      },
      serviceWorker: {
        controller: {
          postMessage(msg) {
            swMessages.push(msg);
          },
        },
        register() {
          return Promise.resolve({ ok: true });
        },
      },
    },
    open(url, target, features) {
      openCalls.push({ url, target, features });
      if (options.openReturnsNull) return null;
      if (url === "about:blank") {
        return { closed: false, location: new MockLocation(url), postMessage() {} };
      }
      return { closed: false };
    },
    history: {
      pushState(state, unused, url) {
        historyCalls.push({ op: "pushState", state, unused, url });
      },
      replaceState(state, unused, url) {
        historyCalls.push({ op: "replaceState", state, unused, url });
      },
    },
    Function: function MockRealFunction(...args) {
      const params = args.slice(0, -1).map(String).join(",");
      const body = String(args.at(-1) ?? "");
      return vm.runInNewContext(`(function(${params}){\n${body}\n})`, {
        __wh$: win.__wh$,
        location: win.location,
        top: win.top,
        parent: win.parent,
      });
    },
    eval: (code) => vm.runInNewContext(code, {
      __wh$: win.__wh$,
      location: win.location,
      top: win.top,
      parent: win.parent,
    }),
    setTimeout(handler, delay, ...rest) {
      timerCalls.push({ fn: "setTimeout", handler, delay, rest });
      return 1;
    },
    setInterval(handler, delay, ...rest) {
      timerCalls.push({ fn: "setInterval", handler, delay, rest });
      return 2;
    },
    localStorage: createMockStorage(),
    sessionStorage: createMockStorage(),
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchMockEvent(type, event) {
      for (const fn of listeners.get(type) || []) fn(event);
    },
  });
  win.window = win;
  win.self = win;
  win.top = options.top || win;
  win.parent = options.parent || win;

  return {
    win,
    realLoc,
    navCalls,
    fetchCalls,
    xhrCalls,
    beaconCalls,
    workerCalls,
    openCalls,
    historyCalls,
    postMessageCalls,
    swMessages,
    timerCalls,
    writes,
    parseCalls,
  };
}

test("WormholeLocation reflects target URL and navigates via proxy URLs", () => {
  const navs = [];
  const realNavs = [];
  const loc = new WormholeLocation({
    targetUrl: DOC_URL,
    proxyBase: PROXY_BASE,
    token: TOKEN,
    onNavigate: (pUrl, tUrl, mode) => navs.push({ pUrl, tUrl, mode }),
  });

  assert.equal(loc.href, DOC_URL);
  assert.equal(loc.origin, "https://app.example.com:8443");
  assert.equal(loc.protocol, "https:");
  assert.equal(loc.host, "app.example.com:8443");
  assert.equal(loc.hostname, "app.example.com");
  assert.equal(loc.port, "8443");
  assert.equal(loc.pathname, "/dir/page.html");
  assert.equal(loc.search, "?x=1");
  assert.equal(loc.hash, "#top");
  assert.equal(loc.ancestorOrigins.length, 0);
  assert.equal(loc.ancestorOrigins.item(0), null);
  assert.equal(loc.ancestorOrigins.contains("https://wormhole.test"), false);
  assert.equal(loc.toString(), DOC_URL);
  assert.equal(loc.valueOf(), loc);
  assert.equal(`${loc}`, DOC_URL);
  assert.equal(String(loc), DOC_URL);
  assert.equal(Number.isNaN(Number(loc)), true);

  loc.assign("next.html?k=2#sec");
  assert.deepEqual(navs[0], {
    pUrl: proxyUrl("https://app.example.com:8443/dir/next.html?k=2#sec"),
    tUrl: "https://app.example.com:8443/dir/next.html?k=2#sec",
    mode: "assign",
  });

  loc.pathname = "/other";
  assert.equal(navs[1].tUrl, "https://app.example.com:8443/other?k=2#sec");
  loc.search = "?z=9";
  assert.equal(navs[2].tUrl, "https://app.example.com:8443/other?z=9#sec");
  loc.hash = "#end";
  assert.equal(navs[3].tUrl, "https://app.example.com:8443/other?z=9#end");

  loc.replace("https://other.example/home");
  assert.deepEqual(navs[4], {
    pUrl: proxyUrl("https://other.example/home"),
    tUrl: "https://other.example/home",
    mode: "replace",
  });

  loc.reload();
  assert.equal(navs[5].mode, "reload");

  // Encoded mode + custom proxyBase path prefix + native realLoc fallback
  const encLoc = new WormholeLocation({
    targetUrl: "https://hidden.example/a",
    proxyBase: "https://embedder.example/portal",
    token: "tok_enc",
    encodeTarget: true,
    realLoc: {
      assign: (u) => realNavs.push({ op: "assign", u }),
      replace: (u) => realNavs.push({ op: "replace", u }),
      reload: () => realNavs.push({ op: "reload" }),
    },
  });
  encLoc.href = "/search?q=1#h";
  assert.equal(realNavs.length, 1);
  assert.equal(realNavs[0].op, "assign");
  assert.ok(realNavs[0].u.startsWith("https://embedder.example/portal/frame/v2/tok_enc/e/"));
  assert.ok(!realNavs[0].u.includes("hidden.example"));
  assert.ok(realNavs[0].u.endsWith("#h"));

  // Already-proxied input is not double-wrapped
  encLoc.replace(realNavs[0].u);
  assert.equal(realNavs[1].op, "replace");
  assert.equal(realNavs[1].u, realNavs[0].u);
});

test("runtime helper traps match js-rewriter contract for location, top, parent, import, meta, eval", () => {
  const outerShell = {
    location: { href: `${PROXY_BASE}/frame/?token=${TOKEN}`, pathname: "/frame/" },
  };
  const crossOriginEmbedder = {
    get location() {
      throw new Error("SecurityError: cross-origin");
    },
  };
  const { win, realLoc, navCalls } = createMockDomEnvironment({
    top: crossOriginEmbedder,
    parent: outerShell,
  });

  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
    rewriteJs: mockRewriteJs,
  });

  assert.equal(win.__wh$, rt);
  assert.equal(win.__wormholeRuntime, rt);
  assert.equal(Object.prototype.propertyIsEnumerable.call(win, "__wh$"), false);
  assert.equal(Object.prototype.propertyIsEnumerable.call(win, "__wormholeRuntime"), false);
  assert.equal(rt.realLoc, realLoc);

  // Location traps
  assert.equal(rt.checkLoc(realLoc), rt.location);
  assert.equal(rt.checkLoc("local-var"), "local-var");
  assert.equal(rt.getLoc(win), rt.location);
  assert.equal(rt.getLoc(win.document), rt.location);
  assert.equal(rt.getLoc({ location: "NYC" }), "NYC");
  assert.equal(rt.getLocOpt(null), undefined);
  assert.equal(rt.getLocOpt(win), rt.location);

  rt.setLoc(win, "/login");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/login"));
  rt.addLoc(win, "#anchor");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/login#anchor"));
  rt.setLocHref(realLoc, "/v2");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/v2"));
  rt.addLocHref("/sub");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/v2/sub"));

  const plainObj = { location: "LA" };
  rt.setLoc(plainObj, "SF");
  assert.equal(plainObj.location, "SF");

  // wrapLoc destructuring
  const { location: destructuredLoc } = rt.wrapLoc(win);
  assert.equal(destructuredLoc, rt.location);
  const { location: plainDestructured } = rt.wrapLoc({ location: "Boston" });
  assert.equal(plainDestructured, "Boston");

  // Frame isolation: outerShell and crossOriginEmbedder are sandboxed to self (win)
  assert.equal(rt.checkTop(crossOriginEmbedder), win);
  assert.equal(rt.checkParent(outerShell), win);
  assert.equal(rt.getTop(win), win);
  assert.equal(rt.getParent(win), win);
  assert.equal(rt.getTopOpt(undefined), undefined);
  assert.equal(rt.getParentOpt(null), undefined);
  assert.equal(rt.getTop({ top: 99 }), 99);
  assert.equal(rt.getParent({ parent: "ok" }), "ok");

  // Nested proxied iframe sees proxied parent & stops top at highest proxied frame
  const proxiedParent = {
    window: null,
    location: { href: proxyUrl("https://app.example.com:8443/shell"), pathname: `/frame/v2/${TOKEN}/https://app.example.com:8443/shell` },
    parent: outerShell,
    __wormholeRuntime: { location: { origin: "https://app.example.com:8443" } },
  };
  proxiedParent.window = proxiedParent;
  win.parent = proxiedParent;
  assert.equal(rt.checkParent(proxiedParent), proxiedParent);
  assert.equal(rt.checkTop(crossOriginEmbedder), proxiedParent);

  // importUrl, metaUrl, metaResolve, rewriteEval
  assert.equal(rt.importUrl("./mod.js"), proxyUrl("https://app.example.com:8443/v2/mod.js"));
  assert.equal(rt.importUrl("data:text/javascript,export default 1"), "data:text/javascript,export default 1");
  assert.equal(rt.importUrl("blob:https://example.com/1"), "blob:https://example.com/1");
  assert.equal(rt.importUrl("react"), "react");

  assert.equal(
    rt.metaUrl(proxyUrl("https://app.example.com:8443/js/app.js")),
    "https://app.example.com:8443/js/app.js",
  );
  const mockMeta = {
    url: proxyUrl("https://app.example.com:8443/js/app.js"),
    resolve: (spec) => proxyUrl(new URL(spec, "https://app.example.com:8443/js/app.js").href),
  };
  assert.equal(rt.metaResolve(mockMeta, "./worker.js"), "https://app.example.com:8443/js/worker.js");
  assert.equal(rt.metaResolve({ url: mockMeta.url }, "../lib.js"), "https://app.example.com:8443/lib.js");

  assert.equal(rt.rewriteEval(123), 123);
  assert.ok(rt.rewriteEval("location.href = '/x'").includes("__wh$.setLocHref('/x')"));
});

test("plain text and styles skip base lookup, relative URLs follow the live document base", () => {
  let scans = 0;
  let base = null;
  const realLoc = { href: proxyUrl(DOC_URL) };
  class Node {
    get baseURI() { return base ? proxyUrl(base.href) : realLoc.href; }
  }
  const document = new Node();
  document.querySelector = () => { scans++; return base; };
  const rt = createWormholeRuntime({
    proxyBase: PROXY_BASE, token: TOKEN, documentUrl: DOC_URL, realLoc, global: { Node, document },
  });
  assert.equal(rt.rewriteUrl("./x"), proxyUrl("https://app.example.com:8443/dir/x"));
  assert.equal(scans, 0);
  base = { href: "https://cdn.example/one/" };
  assert.equal(rt.rewriteCss("padding: 2px"), "padding: 2px");
  assert.equal(rt.rewriteHtml("a &amp; b"), "a &amp; b");
  assert.equal(scans, 0);
  assert.equal(rt.rewriteUrl("x"), proxyUrl("https://cdn.example/one/x"));
  base.href = "https://cdn.example/two/";
  assert.ok(rt.rewriteCss("background:URL(x)").includes(proxyUrl("https://cdn.example/two/x")));
  assert.ok(rt.rewriteHtml('<img src="x">').includes(proxyUrl("https://cdn.example/two/x")));
  assert.ok(rt.rewriteHtml("", { bootstrap: true }).includes("v2-runtime.js"));
  base = null;
  assert.equal(rt.rewriteUrl("x"), proxyUrl("https://app.example.com:8443/dir/x"));
  assert.equal(rt.unwrapUrl(proxyUrl(DOC_URL).replace("/frame/", "/fr\tame/")), DOC_URL);
});

test("cached cookie reads track navigation, re-seeding and the exact expiry boundary", () => {
  let now = 1000;
  const rt = createWormholeRuntime({
    proxyBase: PROXY_BASE, token: TOKEN, documentUrl: DOC_URL, now: () => now,
  });
  rt.setCookieString("scope=dir; Path=/dir; Max-Age=1");
  assert.equal(rt.getCookieString(), "scope=dir");
  assert.equal(rt.getCookieString(), "scope=dir");
  rt._updateTargetUrl("https://app.example.com:8443/other");
  assert.equal(rt.getCookieString(), "");
  rt._updateTargetUrl(DOC_URL);
  assert.equal(rt.getCookieString(), "scope=dir");
  rt._cookieStore.seed("global=fresh", DOC_URL);
  assert.equal(rt.getCookieString(), "scope=dir; global=fresh");
  now = 2000;
  assert.equal(rt.getCookieString(), "global=fresh");
});

test("synchronous document.cookie enforces RFC 6265 subset and syncs updates to SW", () => {
  let nowMs = 1_700_000_000_000;
  const cookieSyncEvents = [];
  const { win, swMessages } = createMockDomEnvironment();

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://sub.example.com/app/home",
    cookies: "seed=initial; theme=dark",
    now: () => nowMs,
    onCookieSet: (evt) => cookieSyncEvents.push(evt),
  });

  assert.equal(win.document.cookie, "seed=initial; theme=dark");

  // Write path-specific cookie + domain cookie + verify longest-path-first sorting
  win.document.cookie = "p=1; Path=/app; Domain=example.com; Secure";
  assert.equal(win.document.cookie, "p=1; seed=initial; theme=dark");
  assert.equal(cookieSyncEvents.length, 1);
  assert.equal(swMessages.length, 1);
  assert.deepEqual(swMessages[0], {
    type: "wormhole:v2-cookie-set",
    proxyBase: PROXY_BASE,
    token: TOKEN,
    url: "https://sub.example.com/app/home",
    cookie: "p=1; Path=/app; Domain=example.com; Secure",
  });

  // HttpOnly cannot be set via document.cookie; public suffix Domain rejected; __Host- rules enforced
  win.document.cookie = "secret=1; HttpOnly";
  win.document.cookie = "bad=1; Domain=com";
  win.document.cookie = "__Host-bad=1; Domain=sub.example.com; Path=/";
  win.document.cookie = "__Host-ok=yes; Path=/; Secure";
  assert.equal(win.document.cookie, "p=1; seed=initial; theme=dark; __Host-ok=yes");

  // Max-Age expiration & deletion
  win.document.cookie = "ephemeral=soon; Max-Age=10; Path=/";
  assert.ok(win.document.cookie.includes("ephemeral=soon"));
  nowMs += 11_000;
  assert.equal(win.document.cookie.includes("ephemeral=soon"), false);

  win.document.cookie = "seed=; Max-Age=0; Path=/";
  assert.equal(win.document.cookie.includes("seed="), false);
  assert.equal(swMessages.at(-1).cookie, "seed=; Max-Age=0; Path=/");
});

test("service-worker cookie sync supersedes the seeded snapshot (rotated CSRF cookie never duplicates)", () => {
  const { win } = createMockDomEnvironment();
  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://app.example.com/home",
    cookies: "ct0=stale; lang=en",
  });
  assert.equal(win.document.cookie, "ct0=stale; lang=en");

  // The upstream rotates ct0 with a Domain attribute; the page must see exactly one ct0.
  rt._cookieStore.set("ct0=fresh; Max-Age=21600; Domain=.app.example.com; Path=/; Secure", "https://app.example.com/i/api/graphql", {
    allowHttpOnly: false,
  });
  assert.equal(win.document.cookie, "lang=en; ct0=fresh");
  assert.equal((win.document.cookie.match(/ct0=/g) || []).length, 1);

  // A second rotation replaces the first in place.
  rt._cookieStore.set("ct0=fresher; Max-Age=21600; Domain=.app.example.com; Path=/; Secure", "https://app.example.com/i/api/graphql", {
    allowHttpOnly: false,
  });
  assert.equal(win.document.cookie, "lang=en; ct0=fresher");

  // Deleting a seeded cookie via Max-Age=0 also removes the placeholder.
  rt._cookieStore.set("lang=; Max-Age=0; Path=/", "https://app.example.com/", { allowHttpOnly: false });
  assert.equal(win.document.cookie, "ct0=fresher");

  // A cookie on a different path is a distinct cookie and does not supersede the seed.
  const { win: win2 } = createMockDomEnvironment();
  const rt2 = installWormholeRuntime(win2, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://app.example.com/app/home",
    cookies: "k=seed",
  });
  rt2._cookieStore.set("k=scoped; Path=/app", "https://app.example.com/app/home", { allowHttpOnly: false });
  assert.equal(win2.document.cookie, "k=scoped; k=seed");
});

test("document, network, history, postMessage, eval/Function, DOM, and storage hooks work end-to-end", async () => {
  const {
    win,
    fetchCalls,
    xhrCalls,
    beaconCalls,
    workerCalls,
    openCalls,
    historyCalls,
    postMessageCalls,
    timerCalls,
    writes,
    parseCalls,
  } = createMockDomEnvironment({
    rawReferrer: proxyUrl("https://ref.example/from#frag"),
  });

  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
    rewriteJs: mockRewriteJs,
    rewriteImportMap: mockRewriteImportMap,
  });

  // Idempotent install updates cookies/targetUrl without double-wrapping
  const rtAgain = installWormholeRuntime(win, { cookies: "extra=yes" });
  assert.equal(rtAgain, rt);
  assert.ok(win.document.cookie.includes("extra=yes"));

  // Document & Window origin / frameElement properties
  assert.equal(win.origin, "https://app.example.com:8443");
  assert.equal(win.document.URL, DOC_URL);
  assert.equal(win.document.documentURI, DOC_URL);
  assert.equal(win.document.baseURI, "https://app.example.com:8443/dir/page.html?x=1");
  assert.equal(win.document.referrer, "https://ref.example/from");
  assert.equal(win.document.domain, "app.example.com");
  win.document.domain = "example.com";
  assert.equal(win.document.domain, "example.com");
  win.document.domain = "evil.org";
  assert.equal(win.document.domain, "example.com");

  // fetch + Request + Response.url + init preservation
  const req = new win.Request("/api/items?a=1#frag", { method: "POST" });
  assert.equal(req.url, "https://app.example.com:8443/api/items?a=1");
  const res1 = await win.fetch(req);
  assert.equal(fetchCalls[0].url, proxyUrl("https://app.example.com:8443/api/items?a=1#frag"));
  assert.equal(res1.url, "https://app.example.com:8443/api/items?a=1");

  const res2 = await win.fetch("sub/data.json", { method: "PUT", headers: { "X-Test": "1" } });
  assert.equal(fetchCalls[1].url, proxyUrl("https://app.example.com:8443/dir/sub/data.json"));
  assert.deepEqual(fetchCalls[1].init, { method: "PUT", headers: { "X-Test": "1" } });
  assert.equal(res2.url, "https://app.example.com:8443/dir/sub/data.json");

  // XHR
  const xhr = new win.XMLHttpRequest();
  xhr.open("GET", "/xhr/endpoint");
  assert.equal(xhrCalls[0].url, proxyUrl("https://app.example.com:8443/xhr/endpoint"));
  assert.equal(xhr.responseURL, "https://app.example.com:8443/xhr/endpoint");

  // sendBeacon & EventSource
  win.navigator.sendBeacon("/beacon", "ping");
  assert.equal(beaconCalls[0].url, proxyUrl("https://app.example.com:8443/beacon"));
  const es = new win.EventSource("/events");
  assert.equal(es.url, "https://app.example.com:8443/events");

  // Worker, SharedWorker, and guarded serviceWorker.register
  new win.Worker("/worker.js", { type: "module" });
  new win.SharedWorker("blob:https://app.example.com/123");
  assert.equal(workerCalls[0].url, proxyUrl("https://app.example.com:8443/worker.js"));
  assert.equal(workerCalls[1].url, "blob:https://app.example.com/123");
  await assert.rejects(() => win.navigator.serviceWorker.register("/evil-sw.js"), {
    name: "SecurityError",
  });

  // window.open
  win.open("/popup", "_top", "width=400");
  assert.equal(openCalls[0].url, proxyUrl("https://app.example.com:8443/popup"));
  assert.equal(openCalls[0].target, "_self");

  // history.pushState / replaceState + cross-origin guard
  win.history.pushState({ page: 2 }, "", "/app/step2?ok=1");
  assert.equal(historyCalls[0].url, proxyUrl("https://app.example.com:8443/app/step2?ok=1"));
  assert.equal(rt.location.pathname, "/app/step2");
  assert.equal(win.document.URL, "https://app.example.com:8443/app/step2?ok=1");
  assert.throws(() => win.history.replaceState({}, "", "https://other.example/bad"), {
    name: "SecurityError",
  });

  // postMessage & MessageEvent.origin
  win.postMessage({ type: "wormhole:v2-cookie-set", data: 1 }, "*");
  assert.equal(postMessageCalls.length, 1);
  win.postMessage("hello", "https://evil.example");
  assert.equal(postMessageCalls.length, 1); // dropped on mismatch
  win.postMessage("hello", "https://app.example.com:8443");
  assert.equal(postMessageCalls.length, 2);
  assert.equal(postMessageCalls[1].targetOrigin, PROXY_BASE);

  const peerSource = { __wormholeRuntime: { location: { origin: "https://peer.example" } } };
  const evPeer = new win.MessageEvent("message", { data: "hi", origin: PROXY_BASE, source: peerSource });
  assert.equal(evPeer.origin, "https://peer.example");
  const evInternal = new win.MessageEvent("message", {
    data: { type: "wormhole:tunnel-data" },
    origin: PROXY_BASE,
    source: peerSource,
  });
  assert.equal(evInternal.origin, PROXY_BASE);

  // Function, eval, setTimeout/setInterval
  const fn1 = new win.Function("return location.pathname");
  assert.equal(fn1(), "/app/step2");
  const fnShadow = win.Function("location", "return location + '!'");
  assert.equal(fnShadow("custom"), "custom!");
  // Intrinsic win.eval stays untouched for direct-eval lexical scope; indirect eval routes via checkEval/callProp
  assert.equal(win.__wh$.callProp(win, "eval", "location.pathname"), "/app/step2");
  assert.equal(win.__wh$.checkEval(win.eval)("location.pathname"), "/app/step2");
  const customEvalObj = { tag: "custom", eval(s) { return `${this.tag}:${s}`; } };
  assert.equal(win.__wh$.callProp(customEvalObj, "eval", "ok"), "custom:ok");
  win.setTimeout("location.href = '/timed'", 10);
  assert.ok(timerCalls[0].handler.includes("__wh$.setLocHref('/timed')"));

  // DOM traps
  const a = new win.HTMLAnchorElement();
  a.href = "/docs#intro";
  assert.equal(a.getAttribute("href"), "https://app.example.com:8443/docs#intro");
  assert.equal(a.href, "https://app.example.com:8443/docs#intro");
  assert.equal(a.origin, "https://app.example.com:8443");
  assert.equal(a.pathname, "/docs");
  assert.equal(a.hash, "#intro");
  a.pathname = "/updated";
  assert.equal(a.href, "https://app.example.com:8443/updated#intro");

  const img = new win.HTMLImageElement();
  img.setAttribute("srcset", "a.png 1x, https://cdn.example/b.png 2x");
  assert.equal(img._attrs.get("srcset"), `${proxyUrl("https://app.example.com:8443/app/a.png")} 1x, ${proxyUrl("https://cdn.example/b.png")} 2x`);
  assert.equal(img.getAttribute("srcset"), "https://app.example.com:8443/app/a.png 1x, https://cdn.example/b.png 2x");

  const s = new win.HTMLScriptElement();
  s.setAttribute("integrity", "sha256-deadbeef");
  assert.equal(s.getAttribute("integrity"), null);
  s.integrity = "sha384-abc";
  assert.equal(s.integrity, "");
  s.text = "location.href = '/dyn'";
  assert.ok(s.text.includes("__wh$.setLocHref('/dyn')"));

  const jsonScript = new win.HTMLScriptElement();
  jsonScript.type = "application/json";
  jsonScript.text = '{"location":"/raw"}';
  assert.equal(jsonScript.text, '{"location":"/raw"}');

  const link = new win.HTMLLinkElement();
  link.href = "/styles/site.css";
  link.imageSrcset = "icon1.png 1x, icon2.png 2x";
  link.integrity = "sha256-ignored";
  assert.equal(link.href, "https://app.example.com:8443/styles/site.css");
  assert.equal(link.imageSrcset, "https://app.example.com:8443/app/icon1.png 1x, https://app.example.com:8443/app/icon2.png 2x");
  assert.equal(link.integrity, "");

  const iframe = new win.HTMLIFrameElement();
  iframe.src = "/embed";
  iframe.srcdoc = '<a href="/inside">in</a>';
  assert.equal(iframe.src, "https://app.example.com:8443/embed");
  assert.ok(iframe.srcdoc.includes('<script data-wormhole-config="1">window.__wormholeConfig='));
  assert.ok(iframe.srcdoc.includes('<script data-wormhole-runtime="1" src="https://wormhole.test/frame/v2-runtime.js"></script>'));
  assert.ok(iframe.srcdoc.includes(`<a href="${proxyUrl("https://app.example.com:8443/inside")}">in</a>`));

  const attrIframe = new win.HTMLIFrameElement();
  attrIframe.setAttribute("srcdoc", '<a href="/attr-inside">in</a>');
  assert.ok(attrIframe._attrs.get("srcdoc").includes('<script data-wormhole-config="1">'));
  assert.ok(attrIframe._attrs.get("srcdoc").includes(`<a href="${proxyUrl("https://app.example.com:8443/attr-inside")}">in</a>`));

  const form = new win.HTMLFormElement();
  form.action = "/submit";
  assert.equal(form.action, "https://app.example.com:8443/submit");
  const btn = new win.HTMLButtonElement();
  btn.formAction = "/alt-submit";
  assert.equal(btn.formAction, "https://app.example.com:8443/alt-submit");
  const objEl = new win.HTMLObjectElement();
  objEl.setAttribute("data", "/movie.swf");
  assert.equal(objEl._attrs.get("data"), proxyUrl("https://app.example.com:8443/movie.swf"));
  assert.equal(objEl.data, "https://app.example.com:8443/movie.swf");

  const div = new win.HTMLElement("DIV");
  div.setAttribute("onclick", "location.href='/clicked'");
  assert.ok(div.getAttribute("onclick").includes("__wh$.setLocHref('/clicked')"));
  div.setAttribute("style", "background: url(bg.png)");
  assert.equal(div.getAttribute("style"), `background: url(${proxyUrl("https://app.example.com:8443/app/bg.png")})`);
  div.innerHTML = '<a href="/frag">go</a>';
  assert.equal(div.innerHTML, `<a href="${proxyUrl("https://app.example.com:8443/frag")}">go</a>`);
  div.insertAdjacentHTML("beforeend", '<img src="/pic.png">');
  assert.equal(div.adjacentCalls[0].html, `<img src="${proxyUrl("https://app.example.com:8443/pic.png")}">`);

  const range = new win.Range();
  assert.equal(
    range.createContextualFragment('<a href="/r">x</a>').fragmentHtml,
    `<a href="${proxyUrl("https://app.example.com:8443/r")}">x</a>`,
  );
  new win.DOMParser().parseFromString('<img src="/dp.png">', "text/html");
  assert.equal(parseCalls[0].str, `<img src="${proxyUrl("https://app.example.com:8443/dp.png")}">`);
  win.document.write('<a href="/dw">w</a>');
  assert.equal(writes[0].args[0], `<a href="${proxyUrl("https://app.example.com:8443/dw")}">w</a>`);

  const cssDecl = new win.CSSStyleDeclaration();
  cssDecl.setProperty("background-image", "url(hero.png)");
  assert.equal(
    cssDecl._props.get("background-image").val,
    `url(${proxyUrl("https://app.example.com:8443/app/hero.png")})`,
  );
  cssDecl.cssText = "background: url('/css.png')";
  assert.equal(cssDecl.cssText, `background: url('${proxyUrl("https://app.example.com:8443/css.png")}')`);

  // Target-origin-scoped localStorage / sessionStorage
  win.localStorage.setItem("token", "secret123");
  win.localStorage.customProp = "propVal";
  assert.equal(win.localStorage.getItem("token"), "secret123");
  assert.equal(win.localStorage.customProp, "propVal");
  assert.equal(win.localStorage.length, 2);
  assert.equal(win.localStorage.key(0), "token");

  // Check underlying storage keys have wh_v2:<origin>: prefix and foreign keys survive .clear()
  const rawLocalGetter = Object.getOwnPropertyDescriptor(win, "localStorage").get;
  assert.equal(rawLocalGetter(), win.localStorage);
  win.sessionStorage.setItem("s1", "v1");
  assert.equal(win.sessionStorage.getItem("s1"), "v1");
  // Inject a foreign key directly on underlying mock storage via another origin runtime
  const foreignStorage = createMockStorage();
  foreignStorage.setItem("wormhole:frame:state", "keep-me");
  foreignStorage.setItem("wh_v2:https://other.example:k", "keep-other");
  const scopedForeignTest = { localStorage: foreignStorage, location: { href: proxyUrl("https://one.example/") } };
  installWormholeRuntime(scopedForeignTest, { proxyBase: PROXY_BASE, token: TOKEN, documentUrl: "https://one.example/" });
  scopedForeignTest.localStorage.setItem("a", "1");
  assert.equal(scopedForeignTest.localStorage.length, 1);
  scopedForeignTest.localStorage.clear();
  assert.equal(scopedForeignTest.localStorage.length, 0);
  assert.equal(foreignStorage.getItem("wormhole:frame:state"), "keep-me");
  assert.equal(foreignStorage.getItem("wh_v2:https://other.example:k"), "keep-other");
});

test("installWormholeRuntime works cleanly in Worker-like global without document/DOM", () => {
  const imported = [];
  const workerGlobal = {
    importScripts(...urls) {
      imported.push(...urls);
    },
    fetch: async (u) => ({ url: u }),
    location: { href: proxyUrl("https://worker.example/app/worker.js") },
  };
  workerGlobal.self = workerGlobal;

  const rt = installWormholeRuntime(workerGlobal, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://worker.example/app/worker.js",
  });
  assert.equal(rt.location.origin, "https://worker.example");
  workerGlobal.importScripts("./helper.js", "data:text/javascript,1");
  assert.deepEqual(imported, [
    proxyUrl("https://worker.example/app/helper.js"),
    "data:text/javascript,1",
  ]);
});

test("buildClassicRuntimeBundle links real web/ modules and executes in node:vm", async () => {
  assert.deepEqual(RUNTIME_MODULE_ORDER, [
    "rewriter-wasm.js",
    "url.js",
    "rewriter.js",
    "js-rewriter.js",
    "js-runtime.js",
  ]);

  assert.throws(() => buildClassicRuntimeBundle({ "url.js": "export const x = 1;" }), {
    message: /Missing required Wormhole runtime module source/,
  });

  const rewriterWasmSrc = fs.readFileSync(path.join(__dirname, "rewriter-wasm.js"), "utf8");
  const urlSrc = fs.readFileSync(path.join(__dirname, "url.js"), "utf8");
  const rewriterSrc = fs.readFileSync(path.join(__dirname, "rewriter.js"), "utf8");
  const jsRuntimeSrc = fs.readFileSync(path.join(__dirname, "js-runtime.js"), "utf8");
  const realJsRewriterPath = path.join(__dirname, "js-rewriter.js");
  const jsRewriterSrc = fs.existsSync(realJsRewriterPath)
    ? fs.readFileSync(realJsRewriterPath, "utf8")
    : `
      import { formatProxyUrl, resolveReference } from "./rewriter.js";
      export const DEFAULT_RUNTIME_NAME = "__wh$";
      export function rewriteJs(code, opts = {}) {
        const rt = opts.runtimeName || "__wh$";
        if (/^\\s*\\((?:async\\s+)?function\\*?\\s*\\(\\s*location\\b/.test(code)) return code;
        return String(code)
          .replace(/\\blocation\\.href\\s*=\\s*([^;\\n}]+)/g, rt + ".setLocHref($1)")
          .replace(/\\blocation\\.pathname\\b/g, rt + ".checkLoc(location).pathname");
      }
      export function rewriteImportMap(jsonText, opts = {}) {
        const obj = JSON.parse(jsonText);
        if (obj.imports) {
          for (const [k, v] of Object.entries(obj.imports)) {
            const abs = resolveReference(v, opts.baseUrl);
            if (abs) obj.imports[k] = formatProxyUrl(opts.proxyBase, opts.proxyPrefix, opts.token, abs, opts.encodeTarget);
          }
        }
        return JSON.stringify(obj);
      }
    `;

  const bundleSources = {
    "rewriter-wasm.js": rewriterWasmSrc,
    "url.js": urlSrc,
    "rewriter.js": rewriterSrc,
    "js-rewriter.js": jsRewriterSrc,
    "js-runtime.js": jsRuntimeSrc,
  };
  const bundleCode = buildClassicRuntimeBundle(bundleSources);

  // Bundle must be deterministic and classic-script valid (no top-level import/export syntax)
  const bundleCode2 = buildClassicRuntimeBundle(bundleSources);
  assert.equal(bundleCode, bundleCode2);

  const { win, navCalls, swMessages } = createMockDomEnvironment();
  delete win.Function;
  delete win.eval;
  const wasmRequests = [];
  win.fetch = async url => {
    wasmRequests.push(String(url));
    return new Response(null, { status: 503 });
  };
  Object.assign(win, {
    URL: globalThis.URL,
    TextEncoder: globalThis.TextEncoder,
    TextDecoder: globalThis.TextDecoder,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
  });
  win.__wormholeConfig = {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
    cookies: "vm_cookie=ok",
  };
  win.globalThis = win;
  const ctx = vm.createContext(win);

  const shipped = fs.readFileSync(path.join(__dirname, "frame/v2-runtime.js"), "utf8");
  assert.ok(shipped.length < bundleCode.length);
  const sourceModules = vm.runInNewContext(bundleCode, { TextEncoder, TextDecoder, URL });
  assert.equal(typeof sourceModules["js-runtime.js"].installWormholeRuntime, "function");
  const linkedModules = vm.runInContext(shipped, ctx);
  assert.ok(linkedModules["url.js"].buildV2ProxyUrl);
  assert.ok(linkedModules["rewriter.js"].rewriteHtml);
  assert.ok(linkedModules["js-rewriter.js"].rewriteJs);
  assert.ok(linkedModules["js-runtime.js"].installWormholeRuntime);

  assert.ok(ctx.__wh$);
  assert.equal(ctx.__wh$.location.href, DOC_URL);
  assert.equal(ctx.__wh$.rewriteUrl("./small-link"), proxyUrl("https://app.example.com:8443/dir/small-link"));
  assert.deepEqual(wasmRequests, []);
  assert.equal(
    ctx.__wh$.rewriteCss("a{background:url(./img.png)}"),
    `a{background:url(${proxyUrl("https://app.example.com:8443/dir/img.png")})}`,
  );
  assert.deepEqual(wasmRequests, [PROXY_BASE + "/rewriter-wasm.wasm"]);
  assert.equal(ctx.document.cookie, "vm_cookie=ok");
  ctx.document.cookie = "from_vm=1; Path=/";
  assert.equal(swMessages.length, 1);

  // Bundled js-rewriter.js automatically powers Function / AsyncFunction / GeneratorFunction / eval
  const fn = new ctx.Function("location.href = '/from-vm'");
  fn();
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/from-vm"));

  const afn = vm.runInContext(
    "Object.getPrototypeOf(async function(){}).constructor('return location.pathname')",
    ctx,
  );
  assert.equal(await afn(), "/from-vm");

  const gfn = vm.runInContext(
    "Object.getPrototypeOf(function*(){}).constructor('yield location.pathname')",
    ctx,
  );
  assert.equal(gfn().next().value, "/from-vm");

  // Direct eval preserves local lexical scope while still rewriting location; indirect eval also rewrites
  const directEvalCode = ctx.__wh$.rewriteJs(
    "(function(){ const secret = 'local-ok'; return eval('secret + \":\" + location.pathname'); })()",
  );
  assert.equal(vm.runInContext(directEvalCode, ctx), "local-ok:/from-vm");
  const indirectEvalCode = ctx.__wh$.rewriteJs(
    "[(0, eval)('location.pathname'), window.eval('location.pathname'), window['eval']('location.pathname')]",
  );
  assert.deepEqual(JSON.parse(JSON.stringify(vm.runInContext(indirectEvalCode, ctx))), [
    "/from-vm",
    "/from-vm",
    "/from-vm",
  ]);
  assert.equal(wasmRequests.length, 1);
});

test("buildClassicRuntimeBundle handles ESM syntax edge cases (ASI, multiline, re-exports, regex/templates)", () => {
  const bundle = buildClassicRuntimeBundle({
    "rewriter-wasm.js": "export function wasmRewriteJs() { return null; }\n",
    "url.js": [
      "const re = /import\\s+x/g",
      'const tpl = `export const fake = ${"1"}`',
      "export const A = 10",
      "export default function defFn(v) { return v + A }",
    ].join("\n"),
    "rewriter.js": [
      "import defFn, {",
      "  A as valA",
      "} from './url.js'",
      "export * as urlNs from './url.js'",
      "export { A as reExportedA } from './url.js'",
      "export function compute(x) { return defFn(x) + valA }",
    ].join("\n"),
    "js-rewriter.js": [
      "import * as rw from './rewriter.js';",
      "export const rewriteJs = (c) => c + '/*rw:' + rw.compute(1) + '*/';",
    ].join("\n"),
    "js-runtime.js": [
      "import { rewriteJs } from './js-rewriter.js';",
      "export function installWormholeRuntime(g, cfg) { g.__testOut = rewriteJs(cfg.in); }",
    ].join("\n"),
  });

  const sandbox = { __wormholeConfig: { in: "ok" } };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  const mods = vm.runInContext(bundle, ctx);
  assert.equal(mods["rewriter.js"].reExportedA, 10);
  assert.equal(mods["rewriter.js"].urlNs.A, 10);
  assert.equal(ctx.__testOut, "ok/*rw:21*/");
});

test("window.origin, window.frameElement, ancestorOrigins, and about:blank child iframes virtualize nested framing", () => {
  const outerHost = {
    location: { href: `${PROXY_BASE}/frame/?token=${TOKEN}`, pathname: "/frame/" },
  };
  const outerRealFrameEl = { id: "outer-wormhole-iframe" };

  // Top-level proxied window (e.g. google.com/sorry/index inside outer <WormholeFrame>)
  const topEnv = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
  });
  Object.defineProperty(topEnv.win, "frameElement", {
    get: () => outerRealFrameEl,
    configurable: true,
  });
  Object.defineProperty(topEnv.win, "origin", {
    get: () => PROXY_BASE,
    configurable: true,
  });

  const topRt = installWormholeRuntime(topEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/sorry/index",
    rewriteJs: mockRewriteJs,
  });

  assert.equal(topEnv.win.origin, "https://www.google.com");
  assert.equal(topEnv.win.frameElement, null);
  assert.equal(topRt.location.ancestorOrigins.length, 0);

  // Nested proxied iframe (e.g. recaptcha/api2/anchor inside google.com/sorry/index)
  const childRealFrameEl = { id: "recaptcha-anchor-iframe" };
  const childEnv = createMockDomEnvironment({
    parent: topEnv.win,
    top: outerHost,
    realLocHref: proxyUrl("https://www.google.com/recaptcha/api2/anchor?k=test"),
  });
  Object.defineProperty(childEnv.win, "frameElement", {
    get: () => childRealFrameEl,
    configurable: true,
  });
  Object.defineProperty(childEnv.win, "origin", {
    get: () => PROXY_BASE,
    configurable: true,
  });

  const childRt = installWormholeRuntime(childEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/recaptcha/api2/anchor?k=test",
    rewriteJs: mockRewriteJs,
  });

  assert.equal(childEnv.win.origin, "https://www.google.com");
  assert.equal(childEnv.win.frameElement, childRealFrameEl);
  const resolvedTop = childRt.checkTop(outerHost);
  assert.equal(resolvedTop.__wormholeRuntime, topRt);
  assert.equal(resolvedTop, childRt.checkParent(topEnv.win));
  assert.equal(childRt.location.ancestorOrigins.length, 1);
  assert.equal(childRt.location.ancestorOrigins[0], "https://www.google.com");
  assert.equal(childRt.location.ancestorOrigins.item(0), "https://www.google.com");
  assert.equal(childRt.location.ancestorOrigins.contains("https://www.google.com"), true);
  assert.equal(childRt.location.ancestorOrigins.contains(PROXY_BASE), false);

  // about:blank child iframe lazily installs Wormhole runtime on contentWindow/contentDocument access
  const blankEnv = createMockDomEnvironment({
    realLocHref: "about:blank",
  });
  const blankIframe = new topEnv.win.HTMLIFrameElement();
  blankIframe._cw = blankEnv.win;
  blankIframe._cd = blankEnv.win.document;

  const cw = blankIframe.contentWindow;
  assert.ok(cw.__wormholeRuntime);
  assert.equal(cw.origin, "https://www.google.com");
  assert.equal(cw.__wh$.location.href, "https://www.google.com/sorry/index");
  assert.equal(blankIframe.contentDocument.URL, "https://www.google.com/sorry/index");
  assert.equal(blankIframe.contentDocument.referrer, "https://www.google.com/sorry/index");
});

test("demo bridge mode emits wormhole:navigated, wormhole:loading, and wormhole:open-tab while keeping window.parent trapped", () => {
  const outerPosted = [];
  const outerShell = {
    location: { href: "https://wormhole.example/demo" },
    postMessage(msg, targetOrigin) {
      outerPosted.push({ msg, targetOrigin });
    },
  };
  const { win, openCalls } = createMockDomEnvironment({
    parent: outerShell,
    top: outerShell,
  });
  win.document.title = "Google";
  win.document.readyState = "complete";

  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/search?q=wormhole",
    bridge: true,
    bridgeOrigin: "https://wormhole.example",
  });

  // Target scripts still see window.parent trapped to self
  assert.equal(rt.checkParent(outerShell), win);

  // Initial load notification emitted to outer shell
  assert.equal(outerPosted.length, 1);
  assert.equal(outerPosted[0].targetOrigin, "https://wormhole.example");
  assert.equal(outerPosted[0].msg.type, "wormhole:navigated");
  assert.equal(outerPosted[0].msg.url, "https://www.google.com/search?q=wormhole");
  assert.equal(outerPosted[0].msg.title, "Google");
  assert.equal(outerPosted[0].msg.mode, "load");

  // history.pushState emits wormhole:navigated with mode=push
  win.history.pushState(null, "", "/search?q=wormhole+v2");
  assert.equal(outerPosted.at(-1).msg.type, "wormhole:navigated");
  assert.equal(outerPosted.at(-1).msg.url, "https://www.google.com/search?q=wormhole+v2");
  assert.equal(outerPosted.at(-1).msg.mode, "push");

  // window.open emits wormhole:open-tab
  const popup = win.open("https://example.com/result", "_blank");
  assert.equal(popup, null);
  assert.equal(outerPosted.at(-1).msg.type, "wormhole:open-tab");
  assert.equal(outerPosted.at(-1).msg.url, "https://example.com/result");

  // The Google popup contains only the local handoff, with no parent notification.
  const beforeOpens = openCalls.length;
  const beforePosted = outerPosted.length;
  const authPopup = win.open(
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc",
    "gsi_popup",
    "width=500,height=600",
  );
  assert.ok(authPopup);
  assert.equal(authPopup.closed, false);
  assert.equal(authPopup.opener, win);
  assert.equal(authPopup.top, authPopup);
  assert.equal(authPopup.parent, authPopup);
  assert.equal(openCalls.length, beforeOpens);
  const authFrame = win.document.created.find((el) => el.tagName === "IFRAME");
  assert.ok(authFrame);
  const encoded = Buffer.from("https://accounts.google.com/o/oauth2/v2/auth?client_id=abc").toString("base64url");
  assert.equal(authFrame._attrs.get("src"), `${PROXY_BASE}/frame/?token=${TOKEN}#google=${encoded}`);
  assert.equal(outerPosted.length, beforePosted);
  authPopup.close();
  assert.equal(authPopup.closed, true);

  // location navigation emits wormhole:loading
  rt.setLocHref(win.location, "https://example.com/next");
  assert.equal(outerPosted.at(-1).msg.type, "wormhole:loading");
  assert.equal(outerPosted.at(-1).msg.url, "https://example.com/next");
});

test("in-proxy OAuth popup preserves postMessage origin after close, supports form target, StorageEvent, BroadcastChannel, and storage access", async () => {
  const outerHost = {
    location: { href: "https://embedder.example/app" },
    postMessage() {},
  };
  const { win, openCalls, postMessageCalls } = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
    realLocHref: proxyUrl("https://app.example.com/login"),
  });
  win.document.hasStorageAccess = () => Promise.resolve(false);
  win.document.requestStorageAccess = () => Promise.reject(new Error("blocked"));
  const channelsCreated = [];
  class FakeBroadcastChannel {
    constructor(name) {
      this._rawName = name;
      channelsCreated.push(name);
    }
    get name() {
      return this._rawName;
    }
  }
  win.BroadcastChannel = FakeBroadcastChannel;

  class FakeStorageEvent {
    constructor({ key, url, storageArea }) {
      this._key = key;
      this._url = url;
      this._storageArea = storageArea;
    }
    get key() {
      return this._key;
    }
    get url() {
      return this._url;
    }
    get storageArea() {
      return this._storageArea;
    }
  }
  win.StorageEvent = FakeStorageEvent;
  const rawLocalStorage = win.localStorage;

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://app.example.com/login",
    bridge: false,
  });

  // 1. Storage access API resolves cleanly inside Wormhole
  assert.equal(await win.document.hasStorageAccess(), true);
  await win.document.requestStorageAccess();

  // 2. BroadcastChannel is origin-scoped while preserving unprefixed .name
  const bc = new win.BroadcastChannel("oauth-sync");
  assert.equal(bc.name, "oauth-sync");
  assert.equal(channelsCreated.at(-1), "wh_v2:https://app.example.com:oauth-sync");

  // 3. StorageEvent unprefixes matching origin keys, unwraps URLs, maps storageArea, and drops foreign origins
  const receivedStorage = [];
  win.addEventListener("storage", (ev) => {
    receivedStorage.push({ key: ev.key, url: ev.url, sameArea: ev.storageArea === win.localStorage });
  });
  win.dispatchMockEvent(
    "storage",
    new FakeStorageEvent({
      key: "wh_v2:https://accounts.google.com:relay_token",
      url: proxyUrl("https://accounts.google.com/o/oauth2/iframe"),
      storageArea: rawLocalStorage,
    }),
  );
  assert.equal(receivedStorage.length, 0);
  win.dispatchMockEvent(
    "storage",
    new FakeStorageEvent({
      key: "wh_v2:https://app.example.com:oauth_done",
      url: proxyUrl("https://app.example.com/oauth/callback"),
      storageArea: rawLocalStorage,
    }),
  );
  assert.deepEqual(receivedStorage, [
    { key: "oauth_done", url: "https://app.example.com/oauth/callback", sameArea: true },
  ]);

  // 4. Embedded OAuth popup opens in-frame (never calling outer window.open) and form target gets /popup/
  const popup = win.open("about:blank", "google_oauth", "width=500,height=650");
  assert.ok(popup);
  assert.equal(openCalls.length, 0);
  assert.equal(popup.opener, win);

  const form = win.document.createElement("form");
  form.setAttribute("target", "google_oauth");
  form.setAttribute("action", "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc");
  win.dispatchMockEvent("submit", { target: form });
  assert.match(
    String(form._attrs.get("action")),
    /\/frame\/v2\/tok_runtime_test\/popup\/https:\/\/accounts\.google\.com\/o\/oauth2\/v2\/auth\?client_id=abc$/,
  );

  // 5. Popup postMessage -> immediate window.close() preserves popup's virtual origin
  const popupEnv = createMockDomEnvironment({
    realLocHref: `${PROXY_BASE}/frame/v2/${TOKEN}/popup/https://accounts.google.com/gsi/select`,
  });
  const popupFrame = win.document.created.find((el) => el.tagName === "IFRAME");
  const popupWin = popupEnv.win;
  popupWin.frameElement = popupFrame;
  popupWin.opener = null;
  popupWin.close = () => {};
  popupFrame._cw = popupWin;
  installWormholeRuntime(popupWin, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://accounts.google.com/gsi/select",
    realLocHref: `${PROXY_BASE}/frame/v2/${TOKEN}/popup/https://accounts.google.com/gsi/select`,
  });
  const beforePostCount = popupEnv.postMessageCalls.length;
  popupWin.opener.postMessage({ credential: "jwt-123" }, "https://app.example.com");
  popupWin.close();
  assert.equal(popup.closed, true);
  assert.equal(popupEnv.postMessageCalls.length, beforePostCount + 1);
  assert.equal(popupEnv.postMessageCalls.at(-1).targetOrigin, PROXY_BASE);

  // Simulate async MessageEvent delivery on opener after popup has closed (source === null)
  const asyncEv = new win.MessageEvent("message", {
    data: { credential: "jwt-123" },
    origin: PROXY_BASE,
    source: null,
  });
  assert.equal(asyncEv.origin, "https://accounts.google.com");
});

test("blocked OAuth window.open falls back to an in-page popup", () => {
  const outerShell = {
    location: { href: "https://wormhole.example/demo" },
    postMessage() {},
  };
  const { win } = createMockDomEnvironment({
    parent: outerShell,
    top: outerShell,
    openReturnsNull: true,
  });
  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://x.com/",
    bridge: true,
    bridgeOrigin: "https://wormhole.example",
  });
  const popup = win.open(
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc",
    "gsi_popup",
    "width=500,height=600",
  );
  assert.ok(popup);
  assert.equal(popup.closed, false);
  assert.equal(popup.opener, win);
  const popupFrame = win.document.created.find((el) => el.tagName === "IFRAME");
  assert.ok(popupFrame);
  assert.match(popupFrame._attrs.get("src"), /\/frame\/\?token=tok_runtime_test#google=/);
  popup.close();
  assert.equal(popup.closed, true);
});

test("an intent to navigate a blank popup stays inside the opener's browse session", () => {
  for (const openReturnsNull of [false, true]) {
    const { win, navCalls } = createMockDomEnvironment({ openReturnsNull });
    installWormholeRuntime(win, {
      proxyBase: PROXY_BASE,
      token: TOKEN,
      documentUrl: "https://app.example.com/start",
    });
    const popup = win.open("", "login", "popup");
    assert.equal(popup.location.href, "about:blank");
    popup.location.replace("/authorize?state=state%2Bvalue#fragment");
    const prefix = openReturnsNull ? "popup/" : "";
    assert.deepEqual(navCalls.at(-1), {
      mode: "replace",
      url: `${PROXY_BASE}/frame/v2/${TOKEN}/${prefix}https://app.example.com/authorize?state=state%2Bvalue#fragment`,
    });
  }
});

test("a null result from a noopener open does not trigger a virtual popup", () => {
  const { win, openCalls } = createMockDomEnvironment({ openReturnsNull: true });
  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://app.example.com/start",
  });
  assert.equal(win.open("/authorize", "login", "popup,noopener"), null);
  assert.equal(openCalls.length, 1);
  assert.equal(win.document.created.some((el) => el.tagName === "IFRAME"), false);
});

test("installWormholeRuntime hooks WebSocket across Window, Worker, and SW handshake sync", async () => {
  const { win, swMessages } = createMockDomEnvironment();
  win.document.cookie = "page_c=1; Path=/";

  const seenConnects = [];
  class FakeInnerWs {
    constructor(url, protocols, opts) {
      this.url = url;
      this.protocols = protocols;
      this.opts = opts;
      this.binaryType = "blob";
      this.bufferedAmount = 0;
      this.protocol = protocols[0] || "";
      this.extensions = "";
      this.sent = [];
      this._listeners = new Map();
      seenConnects.push(this);
      queueMicrotask(() => {
        if (typeof opts.onSetCookies === "function") {
          opts.onSetCookies(url, [
            "ws_vis=ok; Path=/",
            "ws_http=hidden; Path=/; HttpOnly; Secure",
          ]);
        }
        this._emit("open", { type: "open" });
        this._emit("message", { type: "message", data: "hello-from-ws", origin: new URL(url).origin });
      });
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    _emit(type, ev) {
      for (const fn of this._listeners.get(type) || []) fn(ev);
    }
    send(data) {
      this.sent.push(data);
    }
    close(code = 1000, reason = "") {
      this._emit("close", { type: "close", code, reason, wasClean: true });
    }
  }

  class MockOrigWs {}
  win.WebSocket = MockOrigWs;
  win.MessageChannel = globalThis.MessageChannel;

  // Mock SW controller replying to wormhole:v2-ws-handshake-init with HttpOnly cookie + custom CA.
  const swHandshakeRequests = [];
  win.navigator.serviceWorker.controller = {
    postMessage(msg, ports = []) {
      swMessages.push(msg);
      if (msg && msg.type === "wormhole:v2-ws-handshake-init" && ports[0]) {
        swHandshakeRequests.push(msg);
        ports[0].postMessage({
          type: "wormhole:v2-ws-handshake-ready",
          ok: true,
          cookies: "page_c=1; sw_http=secret_42",
          trustedCerts: "MOCK-PEM",
          rejectUnauthorized: true,
          userAgent: "MockUA/1.0",
          encodeTarget: true,
        });
      }
    },
  };

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
    WebSocketClient: FakeInnerWs,
    rewriteJs: mockRewriteJs,
  });

  // Synchronous WHATWG URL & protocol validation
  assert.throws(() => new win.WebSocket("wss://app.example.com/ws#frag"), /fragment/i);
  assert.throws(() => new win.WebSocket("ftp://app.example.com/ws"), /Unsupported/i);
  assert.throws(() => new win.WebSocket("/ws", ["chat", "chat"]), /duplicated/i);
  assert.throws(() => new win.WebSocket("/ws", ["bad proto"]), /invalid/i);

  const ws = new win.WebSocket("/socket?room=9", ["chat", "v2"]);
  assert.equal(ws.url, "wss://app.example.com:8443/socket?room=9");
  assert.equal(ws.readyState, win.WebSocket.CONNECTING);
  assert.throws(() => ws.send("early"), /CONNECTING/);
  assert.throws(() => ws.close(1005), /close code/i);

  const received = [];
  await new Promise((resolve) => {
    ws.addEventListener("message", (ev) => {
      received.push({ data: ev.data, origin: ev.origin });
      resolve();
    });
  });

  assert.equal(ws.readyState, win.WebSocket.OPEN);
  assert.equal(ws.protocol, "chat");
  assert.deepEqual(received, [{ data: "hello-from-ws", origin: "wss://app.example.com:8443" }]);
  assert.equal(swHandshakeRequests[0].url, "wss://app.example.com:8443/socket?room=9");
  assert.equal(seenConnects[0].opts.origin, "https://app.example.com:8443");
  assert.equal(seenConnects[0].opts.cookieHeader, "page_c=1; sw_http=secret_42");
  assert.equal(seenConnects[0].opts.trustedCerts, "MOCK-PEM");
  assert.equal(seenConnects[0].opts.encodeTarget, true);
  assert.equal(seenConnects[0].opts.WebSocketImpl, MockOrigWs);

  // Set-Cookie from 101 syncs non-HttpOnly to document.cookie and all cookies to SW.
  assert.match(win.document.cookie, /ws_vis=ok/);
  assert.equal(win.document.cookie.includes("ws_http"), false);
  assert.ok(swMessages.some((m) => m.type === "wormhole:v2-cookie-set" && m.cookie.includes("ws_http=hidden")));

  ws.send("ping-upstream");
  assert.deepEqual(seenConnects[0].sent, ["ping-upstream"]);

  const closeEv = await new Promise((resolve) => {
    ws.onclose = (ev) => resolve(ev);
    ws.close(1000, "done");
  });
  assert.equal(ws.readyState, win.WebSocket.CLOSED);
  assert.equal(closeEv.code, 1000);
  assert.equal(closeEv.wasClean, true);

  // Worker global (no DOM, no ServiceWorker) still hooks WebSocket and maps http:// -> ws://
  const workerGlobal = {
    location: { href: proxyUrl("http://worker.example:8080/app/w.js") },
    WebSocket: MockOrigWs,
  };
  workerGlobal.self = workerGlobal;
  installWormholeRuntime(workerGlobal, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "http://worker.example:8080/app/w.js",
    WebSocketClient: FakeInnerWs,
  });
  const wSock = new workerGlobal.WebSocket("/live");
  assert.equal(wSock.url, "ws://worker.example:8080/live");
  wSock.close(1000);
});

test("cross-origin iframe virtualization: frameElement isolation, contentDocument.location, wrapLoc method binding, postMessage '/', and SW cookie sync", () => {
  const outerHost = {
    location: { href: "https://outer.host.test/" },
    postMessage() {},
  };
  outerHost.self = outerHost;
  outerHost.window = outerHost;
  outerHost.top = outerHost;
  outerHost.parent = outerHost;

  // Publisher parent window at https://publisher.example
  const pubEnv = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
    realLocHref: proxyUrl("https://publisher.example/article"),
  });
  pubEnv.win.Object = Object;
  pubEnv.win.pingSelf = {
    pingSelf() {
      return this === pubEnv.win;
    },
  }.pingSelf;
  installWormholeRuntime(pubEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://publisher.example/article",
    rewriteJs: mockRewriteJs,
  });

  // Cross-origin nested iframe at https://www.google.com/recaptcha/api2/anchor
  const recaptchaIframeEl = { id: "rc-anchor" };
  const anchorEnv = createMockDomEnvironment({
    parent: pubEnv.win,
    top: outerHost,
    realLocHref: proxyUrl("https://www.google.com/recaptcha/api2/anchor?k=sitekey"),
  });
  Object.defineProperty(anchorEnv.win, "frameElement", {
    get: () => recaptchaIframeEl,
    configurable: true,
  });
  anchorEnv.win.document.defaultView = anchorEnv.win;

  const anchorSwListeners = new Map();
  anchorEnv.win.navigator.serviceWorker.addEventListener = (ev, fn) => {
    anchorSwListeners.set(ev, fn);
  };

  const anchorRt = installWormholeRuntime(anchorEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/recaptcha/api2/anchor?k=sitekey",
    rewriteJs: mockRewriteJs,
  });

  // 1. Cross-origin iframe window.frameElement MUST return null
  assert.equal(anchorEnv.win.frameElement, null);

  // 2. contentDocument.location resolves to child's virtual location
  assert.equal(pubEnv.win.__wh$.getLoc(anchorEnv.win.document).href, "https://www.google.com/recaptcha/api2/anchor?k=sitekey");

  // 3. wrapLoc binds Window methods without breaking constructors or throwing Illegal invocation
  const wrappedParent = anchorRt.wrapLoc(pubEnv.win);
  assert.equal(typeof wrappedParent.Object.keys, "function");
  assert.equal(wrappedParent.pingSelf(), true);

  // 4. postMessage("/", ...) checks SENDER origin; cross-origin "/" drops while matching origin forwards
  anchorEnv.win.postMessage.call(pubEnv.win, "hello-slash", "/");
  assert.equal(anchorEnv.postMessageCalls.length, 0);
  anchorEnv.win.postMessage.call(anchorEnv.win, "self-slash", "/");
  assert.equal(anchorEnv.postMessageCalls.length, 1);
  assert.equal(anchorEnv.postMessageCalls[0].targetOrigin, PROXY_BASE);

  // "null" targetOrigin is NOT resolved against runtime.targetUrl
  anchorEnv.win.postMessage.call(pubEnv.win, "opaque-null", "null");
  assert.equal(anchorEnv.postMessageCalls.length, 2);
  assert.equal(anchorEnv.postMessageCalls[1].targetOrigin, "null");

  // MessageEvent.origin fallback resolves target origin via parseV2ProxyUrl if __wormholeRuntime is absent
  const unbootstrappedSrc = {
    location: { href: proxyUrl("https://www.gstatic.com/recaptcha/bframe") },
  };
  const evFallback = new pubEnv.win.MessageEvent("message", {
    data: "ping",
    origin: PROXY_BASE,
    source: unbootstrappedSrc,
  });
  assert.equal(evFallback.origin, "https://www.gstatic.com");

  // 5. SW cookie sync updates document.cookie for non-HttpOnly cookies and ignores mismatched token/HttpOnly
  const onSwMsg = anchorSwListeners.get("message");
  assert.equal(typeof onSwMsg, "function");
  onSwMsg({
    data: {
      type: "wormhole:v2-cookie-sync",
      proxyBase: PROXY_BASE,
      token: TOKEN,
      url: "https://www.google.com/recaptcha/api2/reload",
      cookies: ["rc_vis=visible_ok; Path=/", "rc_http=secret_no; Path=/; HttpOnly"],
    },
  });
  assert.match(anchorEnv.win.document.cookie, /rc_vis=visible_ok/);
  assert.equal(anchorEnv.win.document.cookie.includes("rc_http"), false);

  onSwMsg({
    data: {
      type: "wormhole:v2-cookie-sync",
      proxyBase: PROXY_BASE,
      token: "wrong_token",
      url: "https://www.google.com/recaptcha/api2/reload",
      cookies: ["rc_bad=should_ignore; Path=/"],
    },
  });
  assert.equal(anchorEnv.win.document.cookie.includes("rc_bad"), false);
});

test("cross-window postMessage preserves sender realm and MessageEvent.source identity across parent, top, and iframe.contentWindow", () => {
  const outerHost = {
    location: { href: "https://outer.host.test/" },
    postMessage() {},
  };
  outerHost.self = outerHost;
  outerHost.window = outerHost;
  outerHost.top = outerHost;
  outerHost.parent = outerHost;

  const dispatched = [];
  class TopWin {
    postMessage(msg, targetOrigin, transfer) {
      dispatched.push({ calledOnRealm: "top-native", receiver: this, msg, targetOrigin, transfer });
    }
  }
  class ChildWin {
    postMessage(msg, targetOrigin, transfer) {
      dispatched.push({ calledOnRealm: "child-native", receiver: this, msg, targetOrigin, transfer });
    }
  }

  class TopMessageEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.data = init.data;
      this._origin = init.origin || "";
      this._source = init.source ?? null;
    }
    get origin() {
      return this._origin;
    }
    get source() {
      return this._source;
    }
  }
  class ChildMessageEvent extends TopMessageEvent {}

  const topEnv = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
    realLocHref: proxyUrl("https://www.google.com/sorry/index"),
  });
  Object.setPrototypeOf(topEnv.win, TopWin.prototype);
  topEnv.win.Window = TopWin;
  topEnv.win.MessageEvent = TopMessageEvent;

  const topRt = installWormholeRuntime(topEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/sorry/index",
    rewriteJs: mockRewriteJs,
  });

  const childEnv = createMockDomEnvironment({
    parent: topEnv.win,
    top: outerHost,
    realLocHref: proxyUrl("https://www.google.com/recaptcha/enterprise/anchor"),
  });
  Object.setPrototypeOf(childEnv.win, ChildWin.prototype);
  childEnv.win.Window = ChildWin;
  childEnv.win.MessageEvent = ChildMessageEvent;

  const childRt = installWormholeRuntime(childEnv.win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://www.google.com/recaptcha/enterprise/anchor",
    rewriteJs: mockRewriteJs,
  });

  // Child calls parent["postMessage"](...) (Closure compiled style) -> must invoke ChildWin.prototype native origPostMessage!
  const wrappedParent = childRt.checkParent(childEnv.win.parent);
  assert.equal(wrappedParent, childRt.checkTop(outerHost));
  assert.equal(wrappedParent.window, wrappedParent);
  wrappedParent["postMessage"]("recaptcha-setup", "https://www.google.com", ["port2"]);

  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].calledOnRealm, "child-native");
  assert.equal(dispatched[0].receiver, topEnv.win);
  assert.equal(dispatched[0].targetOrigin, PROXY_BASE);
  assert.deepEqual(dispatched[0].transfer, ["port2"]);

  // Top reads iframe.contentWindow and checks MessageEvent.source === iframe.contentWindow
  const anchorIframe = new topEnv.win.HTMLIFrameElement();
  anchorIframe._cw = childEnv.win;
  anchorIframe._cd = childEnv.win.document;
  const cwProxy = anchorIframe.contentWindow;
  const evFromChild = new topEnv.win.MessageEvent("message", {
    data: "recaptcha-setup",
    origin: PROXY_BASE,
    source: childEnv.win,
  });
  assert.equal(evFromChild.source, cwProxy);
  assert.equal(evFromChild.origin, "https://www.google.com");

  // Top calls iframe.contentWindow.postMessage(...) -> must invoke TopWin.prototype native origPostMessage!
  cwProxy["postMessage"]("challenge-ack", "https://www.google.com");
  assert.equal(dispatched.length, 2);
  assert.equal(dispatched[1].calledOnRealm, "top-native");
  assert.equal(dispatched[1].receiver, childEnv.win);
  assert.equal(dispatched[1].targetOrigin, PROXY_BASE);

  // Child checks MessageEvent.source === window.parent (and checkParent)
  const evFromTop = new childEnv.win.MessageEvent("message", {
    data: "challenge-ack",
    origin: PROXY_BASE,
    source: topEnv.win,
  });
  assert.equal(evFromTop.source, wrappedParent);
  assert.equal(evFromTop.origin, "https://www.google.com");
});

test("v2 runtime keeps the native view transition method outside affected Chromium versions", () => {
  const outer = {};
  const { win } = createMockDomEnvironment({ parent: outer, top: outer });
  win.navigator.userAgent = "Mozilla/5.0 Chrome/161.0.0.0";
  const nativeTransition = () => ({});
  win.document.startViewTransition = nativeTransition;
  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/",
    rewriteJs: mockRewriteJs,
  });
  assert.equal(win.document.startViewTransition, nativeTransition);
});

test("framed Chromium transitions keep native animation and restore the viewport scrollbar", async () => {
  const outer = {};
  const { win } = createMockDomEnvironment({ parent: outer, top: outer });
  win.navigator.userAgent = "Mozilla/5.0 Chrome/159.0.0.0";
  win.innerWidth = 800;
  win.innerHeight = 600;
  const doc = win.document;
  let width = "thin";
  let priority = "";
  Object.assign(doc.documentElement, {
    clientWidth: 790,
    clientHeight: 600,
    style: {
      getPropertyValue() { return width; },
      getPropertyPriority() { return priority; },
      setProperty(name, value, important) {
        assert.equal(name, "scrollbar-width");
        width = value;
        priority = important;
      },
    },
  });
  doc.getAnimations = () => assert.fail("No existing animation should be touched");
  const a = Promise.withResolvers();
  const b = Promise.withResolvers();
  const first = { finished: a.promise };
  const second = { finished: b.promise };
  const transitions = [first, second];
  const scope = new win.Element("div");
  scope.ownerDocument = doc;
  doc.startViewTransition = win.Element.prototype.startViewTransition = function (callback) {
    assert.equal(width, "none");
    assert.equal(priority, "important");
    assert.ok(this === doc || this === scope);
    callback();
    return transitions.shift();
  };

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/",
    rewriteJs: mockRewriteJs,
  });
  let updates = 0;
  const update = () => { updates++; };
  assert.equal(doc.startViewTransition(update), first);
  assert.equal(scope.startViewTransition(update), second);
  assert.equal(updates, 2);
  a.resolve();
  await a.promise;
  assert.equal(width, "none");
  b.reject(new Error("transition aborted"));
  await b.promise.catch(() => {});
  assert.equal(width, "thin");
  assert.equal(priority, "");
  assert.throws(() => doc.startViewTransition(() => { throw new Error("update failed"); }), /update failed/);
  assert.equal(width, "thin");
});

test("embedded frames contain overscroll, scrollIntoView, focus, and fragment navigation inside the embedded browser", () => {
  const hostScrollCalls = [];
  const hostMessages = [];
  const outerHost = {
    location: { href: "https://outer.host.test/demo" },
    postMessage(message, targetOrigin) {
      hostMessages.push({ message, targetOrigin });
    },
    scrollTo(opts) {
      hostScrollCalls.push(opts);
    },
  };
  outerHost.self = outerHost;
  outerHost.window = outerHost;
  outerHost.top = outerHost;
  outerHost.parent = outerHost;

  const env = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
    realLocHref: proxyUrl("https://example.com/article"),
  });
  const { win, navCalls, historyCalls } = env;
  const doc = win.document;

  const viewportScrolls = [];
  win.scrollX = 0;
  win.scrollY = 0;
  win.innerWidth = 800;
  win.innerHeight = 600;
  win.scrollTo = (opts, y) => {
    const next = typeof opts === "object" ? opts : { left: opts, top: y };
    viewportScrolls.push(next);
    if (typeof next.left === "number") win.scrollX = next.left;
    if (typeof next.top === "number") win.scrollY = next.top;
  };
  win.CSSStyleSheet = class MockCSSStyleSheet {
    replaceSync(text) {
      this.cssText = text;
    }
  };
  doc.adoptedStyleSheets = [];

  const rootScroller = new win.Element("HTML");
  rootScroller.clientWidth = 800;
  rootScroller.clientHeight = 600;
  rootScroller.scrollWidth = 800;
  rootScroller.scrollHeight = 2400;
  doc.documentElement = rootScroller;
  doc.scrollingElement = rootScroller;

  const nativeScrollIntoViewCalls = [];
  win.Element.prototype.scrollIntoView = function (arg) {
    nativeScrollIntoViewCalls.push({ el: this, arg });
  };
  win.Element.prototype.scrollIntoViewIfNeeded = function (center) {
    nativeScrollIntoViewCalls.push({ el: this, center });
  };

  const nativeFocusCalls = [];
  win.HTMLElement.prototype.focus = function (opts) {
    nativeFocusCalls.push({ el: this, opts });
    doc.activeElement = this;
  };

  const innerScroller = new win.Element("DIV");
  innerScroller.ownerDocument = doc;
  innerScroller.parentElement = doc.body;
  doc.body.parentElement = rootScroller;
  innerScroller.scrollLeft = 0;
  innerScroller.scrollTop = 0;
  innerScroller.clientWidth = 400;
  innerScroller.clientHeight = 200;
  innerScroller.scrollWidth = 400;
  innerScroller.scrollHeight = 800;
  innerScroller.getBoundingClientRect = () => ({ left: 20, top: 100, right: 420, bottom: 300, width: 400, height: 200 });
  innerScroller.scrollTo = (opts) => {
    innerScroller.scrollLeft = opts.left;
    innerScroller.scrollTop = opts.top;
  };

  const targetEl = new win.HTMLElement("DIV");
  targetEl.ownerDocument = doc;
  targetEl.parentElement = innerScroller;
  targetEl.getBoundingClientRect = () => ({
    left: 40,
    top: 720 - innerScroller.scrollTop - win.scrollY,
    right: 240,
    bottom: 760 - innerScroller.scrollTop - win.scrollY,
    width: 200,
    height: 40,
  });

  const sectionEl = new win.HTMLElement("SECTION");
  sectionEl.ownerDocument = doc;
  sectionEl.parentElement = doc.body;
  sectionEl.getBoundingClientRect = () => ({
    left: 0,
    top: 1100 - win.scrollY,
    right: 800,
    bottom: 1200 - win.scrollY,
    width: 800,
    height: 100,
  });

  const inputEl = new win.HTMLElement("INPUT");
  inputEl.ownerDocument = doc;
  inputEl.parentElement = doc.body;
  inputEl.getBoundingClientRect = () => ({
    left: 20,
    top: 1400 - win.scrollY,
    right: 220,
    bottom: 1440 - win.scrollY,
    width: 200,
    height: 40,
  });

  win.getComputedStyle = (el) => {
    if (el === innerScroller) return { overflowX: "visible", overflowY: "auto" };
    return { overflowX: "visible", overflowY: "visible" };
  };
  doc.getElementById = (id) => (id === "details" ? sectionEl : null);

  const listeners = new Map();
  win.addEventListener = (type, fn) => {
    if (!listeners.has(type)) listeners.set(type, []);
    listeners.get(type).push(fn);
  };
  const hashEvents = [];
  win.Event = class MockEvent {
    constructor(type) {
      this.type = type;
    }
  };
  win.dispatchEvent = (ev) => {
    hashEvents.push(ev);
  };

  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/article",
    bridge: true,
    bridgeOrigin: "https://outer.host.test",
    rewriteJs: mockRewriteJs,
  });

  // 1. Overscroll containment stylesheet was installed via adoptedStyleSheets
  assert.equal(doc.adoptedStyleSheets.length, 1);
  assert.match(doc.adoptedStyleSheets[0].cssText, /overscroll-behavior:\s*contain/);

  // 2. scrollIntoView scrolls inner container & embedded viewport, never native or host
  targetEl.scrollIntoView({ block: "nearest" });
  assert.equal(nativeScrollIntoViewCalls.length, 0);
  assert.equal(hostScrollCalls.length, 0);
  assert.equal(innerScroller.scrollTop, 460);
  assert.equal(win.scrollY, 0);

  // Aligning block: "start" aligns inside inner scroller (clamped to 600) and embedded viewport (120px down), never host
  targetEl.scrollIntoView({ block: "start", behavior: "smooth" });
  assert.equal(innerScroller.scrollTop, 600);
  assert.equal(win.scrollY, 120);
  assert.equal(hostScrollCalls.length, 0);
  win.scrollY = 0;

  // If element is still below embedded viewport after inner scroller hits bottom, scroll embedded viewport
  const deepEl = new win.HTMLElement("DIV");
  deepEl.ownerDocument = doc;
  deepEl.parentElement = doc.body;
  deepEl.getBoundingClientRect = () => ({
    left: 0,
    top: 900 - win.scrollY,
    right: 200,
    bottom: 950 - win.scrollY,
    width: 200,
    height: 50,
  });
  deepEl.scrollIntoView({ block: "start" });
  assert.equal(win.scrollY, 900);
  assert.equal(hostScrollCalls.length, 0);

  // scrollIntoViewIfNeeded skips when already in viewport and centers when outside
  win.scrollY = 0;
  const visibleEl = new win.HTMLElement("DIV");
  visibleEl.ownerDocument = doc;
  visibleEl.parentElement = doc.body;
  visibleEl.getBoundingClientRect = () => ({ left: 10, top: 100, right: 110, bottom: 140, width: 100, height: 40 });
  visibleEl.scrollIntoViewIfNeeded(true);
  assert.equal(win.scrollY, 0);
  deepEl.scrollIntoViewIfNeeded(true);
  assert.equal(win.scrollY, 625);

  // 3. focus() passes preventScroll: true to native focus and scrolls embedded viewport only
  win.scrollY = 0;
  inputEl.focus();
  assert.equal(nativeFocusCalls.at(-1).opts.preventScroll, true);
  assert.equal(win.scrollY, 840);
  assert.equal(hostScrollCalls.length, 0);

  // focus({ preventScroll: true }) respects caller opt-out and does not scroll
  win.scrollY = 0;
  inputEl.focus({ preventScroll: true });
  assert.equal(win.scrollY, 0);

  // 4. Same-document fragment click and location.hash scroll embedded browser without realLoc.assign
  win.scrollY = 0;
  const navBefore = navCalls.length;
  const link = doc.createElement("a");
  link.nodeType = 1;
  link.setAttribute("href", "#details");
  link.closest = () => link;
  let prevented = false;
  for (const fn of listeners.get("click") || []) {
    fn({
      button: 0,
      defaultPrevented: false,
      target: link,
      preventDefault() {
        prevented = true;
      },
    });
  }
  assert.equal(prevented, true);
  assert.equal(navCalls.length, navBefore);
  assert.equal(win.scrollY, 1100);
  assert.equal(rt.location.hash, "#details");
  assert.equal(historyCalls.at(-1).op, "pushState");
  assert.equal(hashEvents.length, 1);
  assert.equal(hostMessages.at(-1).message.mode, "hash");

  win.scrollY = 0;
  rt.location.hash = "#top";
  assert.equal(navCalls.length, navBefore);
  assert.equal(win.scrollY, 0);
  assert.equal(rt.location.hash, "#top");
  assert.equal(hostScrollCalls.length, 0);
});

test("embedded frames fall back to style injection without adoptedStyleSheets and contain nested iframe scrollIntoView", () => {
  const hostScrollCalls = [];
  const outerHost = {
    location: { href: "https://outer.host.test/demo" },
    postMessage() {},
    scrollTo(opts) {
      hostScrollCalls.push(opts);
    },
  };
  outerHost.self = outerHost;
  outerHost.window = outerHost;
  outerHost.top = outerHost;
  outerHost.parent = outerHost;

  const parentEnv = createMockDomEnvironment({
    parent: outerHost,
    top: outerHost,
    realLocHref: proxyUrl("https://example.com/parent"),
  });
  const pWin = parentEnv.win;
  const pDoc = pWin.document;
  pWin.scrollX = 0;
  pWin.scrollY = 0;
  pWin.innerWidth = 800;
  pWin.innerHeight = 600;
  pWin.scrollTo = (opts, y) => {
    const next = typeof opts === "object" ? opts : { left: opts, top: y };
    if (typeof next.left === "number") pWin.scrollX = next.left;
    if (typeof next.top === "number") pWin.scrollY = next.top;
  };
  const pRoot = new pWin.Element("HTML");
  pRoot.clientWidth = 800;
  pRoot.clientHeight = 600;
  pRoot.scrollWidth = 800;
  pRoot.scrollHeight = 2000;
  pDoc.documentElement = pRoot;
  pDoc.scrollingElement = pRoot;
  pDoc.body.parentElement = pRoot;
  pDoc.defaultView = pWin;

  installWormholeRuntime(pWin, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/parent",
    rewriteJs: mockRewriteJs,
  });

  // Fallback <style data-wormhole-scroll="1"> was mounted on documentElement when adoptedStyleSheets is absent
  const injectedStyle = pDoc.documentElement.children.find(
    (el) => el.tagName === "STYLE" && el.getAttribute("data-wormhole-scroll") === "1",
  );
  assert.ok(injectedStyle);
  assert.match(injectedStyle.textContent, /overscroll-behavior:\s*contain/);

  // Nested proxied iframe inside parentEnv scrolls itself + parentEnv, stopping at parentEnv (never outerHost)
  const iframeEl = new pWin.HTMLIFrameElement();
  iframeEl.ownerDocument = pDoc;
  iframeEl.parentElement = pDoc.body;
  iframeEl.clientWidth = 400;
  iframeEl.clientHeight = 200;
  iframeEl.getBoundingClientRect = () => ({
    left: 20,
    top: 700 - pWin.scrollY,
    right: 420,
    bottom: 900 - pWin.scrollY,
    width: 400,
    height: 200,
  });

  const childEnv = createMockDomEnvironment({
    parent: pWin,
    top: outerHost,
    realLocHref: proxyUrl("https://example.com/child"),
  });
  const cWin = childEnv.win;
  const cDoc = cWin.document;
  Object.defineProperty(cWin, "frameElement", { get: () => iframeEl, configurable: true });
  cWin.scrollX = 0;
  cWin.scrollY = 0;
  cWin.innerWidth = 400;
  cWin.innerHeight = 200;
  cWin.scrollTo = (opts, y) => {
    const next = typeof opts === "object" ? opts : { left: opts, top: y };
    if (typeof next.left === "number") cWin.scrollX = next.left;
    if (typeof next.top === "number") cWin.scrollY = next.top;
  };
  const cRoot = new cWin.Element("HTML");
  cRoot.clientWidth = 400;
  cRoot.clientHeight = 200;
  cRoot.scrollWidth = 400;
  cRoot.scrollHeight = 900;
  cDoc.documentElement = cRoot;
  cDoc.scrollingElement = cRoot;
  cDoc.body.parentElement = cRoot;
  cDoc.defaultView = cWin;
  cWin.Element.prototype.scrollIntoView = () => {};

  installWormholeRuntime(cWin, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/child",
    rewriteJs: mockRewriteJs,
  });

  const childEl = new cWin.HTMLElement("DIV");
  childEl.ownerDocument = cDoc;
  childEl.parentElement = cDoc.body;
  childEl.getBoundingClientRect = () => ({
    left: 10,
    top: 500 - cWin.scrollY,
    right: 110,
    bottom: 540 - cWin.scrollY,
    width: 100,
    height: 40,
  });

  childEl.scrollIntoView({ block: "start" });
  assert.equal(cWin.scrollY, 500);
  assert.equal(pWin.scrollY, 700);
  assert.equal(hostScrollCalls.length, 0);
});

test("top-level standalone tabs keep native scrollIntoView, focus, and overscroll behavior untouched", () => {
  const env = createMockDomEnvironment({
    realLocHref: proxyUrl("https://example.com/standalone"),
  });
  const { win } = env;
  const doc = win.document;
  doc.adoptedStyleSheets = [];
  const origScrollIntoView = function () {};
  const origFocus = function () {};
  win.Element.prototype.scrollIntoView = origScrollIntoView;
  win.HTMLElement.prototype.focus = origFocus;

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://example.com/standalone",
    rewriteJs: mockRewriteJs,
  });

  assert.equal(doc.adoptedStyleSheets.length, 0);
  assert.equal(win.Element.prototype.scrollIntoView, origScrollIntoView);
  assert.equal(win.HTMLElement.prototype.focus, origFocus);
});

test("dynamic computed member traps (getProp/getPropOpt/setProp/addProp/callProp*) preserve this, symbols, and ToPropertyKey order", () => {
  const outerHost = {
    location: { href: `${PROXY_BASE}/frame/?token=${TOKEN}`, pathname: "/frame/" },
  };
  const { win, navCalls } = createMockDomEnvironment({
    top: outerHost,
    parent: outerHost,
  });

  const rt = installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
    rewriteJs: mockRewriteJs,
  });

  // Dynamic runtime keys for location/top/parent on Window and Document
  const locKey = "loc" + "ation";
  const topKey = "to" + "p";
  const parentKey = "par" + "ent";
  assert.equal(rt.getProp(win, locKey), rt.location);
  assert.equal(rt.getProp(win.document, locKey), rt.location);
  assert.equal(rt.getProp(win, topKey), win);
  assert.equal(rt.getProp(win, parentKey), win);
  assert.equal(rt.getPropOpt(null, locKey), undefined);
  assert.equal(rt.getPropOpt(undefined, topKey), undefined);
  assert.equal(rt.getPropOpt(win, locKey), rt.location);
  assert.throws(() => rt.getProp(null, "location"), TypeError);

  // ToPropertyKey called once for object keys (including Symbol.toPrimitive)
  let primCalls = 0;
  const objKey = {
    [Symbol.toPrimitive]() {
      primCalls += 1;
      return "location";
    },
  };
  assert.equal(rt.getProp(win, objKey), rt.location);
  assert.equal(primCalls, 1);

  // Normal objects, arrays, and Symbol keys pass through with zero interference
  const sym = Symbol("k");
  const bag = {
    x: 10,
    location: "NYC",
    top: 42,
    parent: "ok",
    [sym]: "sym-val",
    0: "zero",
    add(delta) {
      return this.x + delta;
    },
  };
  assert.equal(rt.getProp(bag, "location"), "NYC");
  assert.equal(rt.getProp(bag, "top"), 42);
  assert.equal(rt.getProp(bag, "parent"), "ok");
  assert.equal(rt.getProp(bag, sym), "sym-val");
  assert.equal(rt.getProp(bag, 0), "zero");

  // setProp / addProp on Window vs plain objects
  assert.equal(rt.setProp(win, locKey, "/dynamic-nav"), "/dynamic-nav");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/dynamic-nav"));
  assert.equal(rt.addProp(win, locKey, "#dyn"), "https://app.example.com:8443/dynamic-nav#dyn");
  assert.equal(navCalls.at(-1).url, proxyUrl("https://app.example.com:8443/dynamic-nav#dyn"));

  assert.equal(rt.setProp(bag, "location", "LA"), "LA");
  assert.equal(bag.location, "LA");
  assert.equal(rt.addProp(bag, "x", 5), 15);
  assert.equal(bag.x, 15);

  // callProp* preserves `this` binding and optional-chaining semantics
  assert.equal(rt.callProp(bag, "add", 7), 22);
  assert.equal(rt.callPropOpt(null, "add", 7), undefined);
  assert.equal(rt.callPropOpt(bag, "add", 3), 18);
  assert.throws(() => rt.callPropOpt(bag, "missing"), TypeError);
  assert.equal(rt.callPropMaybe(bag, "missing", 1), undefined);
  assert.throws(() => rt.callPropMaybe(null, "add", 1), TypeError);
  assert.equal(rt.callPropOptMaybe(null, "missing", 1), undefined);
  assert.equal(rt.callPropOptMaybe(bag, "missing", 1), undefined);
  assert.equal(rt.callPropOptMaybe(bag, "add", 5), 20);

  // Curried short-circuiting optional helpers (optGet / optCall / callPropMaybeFn / optCallMaybe)
  let shortHits = 0;
  assert.equal(rt.optGet(null)?.((shortHits++, "x")), undefined);
  assert.equal(rt.optGet(undefined)?.((shortHits++, "x")), undefined);
  assert.equal(rt.optGet(win)?.(locKey), rt.location);
  assert.equal(rt.optGet(bag)?.("x"), 15);
  assert.equal(rt.optCall(null)?.((shortHits++, "add"), (shortHits++, 1)), undefined);
  assert.equal(rt.optCall(bag)?.("add", 4), 19);
  assert.throws(() => rt.optCall(bag)?.("missing"), TypeError);
  assert.equal(rt.callPropMaybeFn(bag, "missing")?.((shortHits++, 1)), undefined);
  assert.equal(rt.callPropMaybeFn(bag, "add")?.(6), 21);
  assert.throws(() => rt.callPropMaybeFn(null, "add")?.(1), TypeError);
  assert.equal(rt.optCallMaybe(null)?.((shortHits++, "missing"))?.((shortHits++, 1)), undefined);
  assert.equal(rt.optCallMaybe(bag)?.("missing")?.((shortHits++, 1)), undefined);
  assert.equal(rt.optCallMaybe(bag)?.("add")?.(2), 17);
  assert.equal(shortHits, 0);

  // callProp(win, "eval", ...) hits wrappedEval and rewrites location
  assert.equal(rt.callProp(win, "eval", "location.pathname"), "/dynamic-nav");

  // checkTop / checkParent do not coerce non-window values (e.g., inside `with (obj)`)
  assert.equal(rt.checkTop(99), 99);
  assert.equal(rt.checkTop("local-top"), "local-top");
  assert.equal(rt.checkTop(null), null);
  const pObj = { parent: 1 };
  assert.equal(rt.checkParent(pObj), pObj);
  const plainObj = { a: 1 };
  assert.equal(rt.checkParent(plainObj), plainObj);
  assert.equal(rt.checkTop(outerHost), win);
  assert.equal(rt.checkParent(outerHost), win);
});

test("Function.prototype.toString masking and prototype descriptor hygiene in a real VM realm", () => {
  const ctx = vm.createContext({
    URL,
    TextEncoder,
    TextDecoder,
    Promise,
  });

  vm.runInContext(
    `
    globalThis.window = globalThis;
    globalThis.self = globalThis;
    globalThis.top = { location: { href: "${PROXY_BASE}/frame/?token=${TOKEN}" } };
    globalThis.parent = globalThis.top;
    globalThis.location = {
      href: "${proxyUrl(DOC_URL)}",
      origin: "${PROXY_BASE}",
      pathname: "/frame/v2/${TOKEN}/${DOC_URL}",
      hash: "#top",
      assign() {},
      replace() {},
      reload() {},
    };

    class EventTarget {}
    Object.defineProperty(EventTarget.prototype, "addEventListener", {
      value: function addEventListener(t, l, o) {},
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(EventTarget.prototype, "removeEventListener", {
      value: function removeEventListener(t, l, o) {},
      writable: true, enumerable: true, configurable: true,
    });
    class Window extends EventTarget {}
    Object.defineProperty(Window.prototype, "fetch", {
      value: function fetch(input, init) { return Promise.resolve({ url: String(input) }); },
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "open", {
      value: function open() { return null; },
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "close", {
      value: function close() {},
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "setTimeout", {
      value: function setTimeout(h) { return 1; },
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "setInterval", {
      value: function setInterval(h) { return 2; },
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "postMessage", {
      value: function postMessage(m, o, t) {},
      writable: true, enumerable: true, configurable: true,
    });
    Object.defineProperty(Window.prototype, "localStorage", {
      get: function () { return backingStorage; },
      enumerable: true, configurable: true,
    });
    const backingStorage = {
      _m: new Map(),
      get length() { return this._m.size; },
      key(i) { return Array.from(this._m.keys())[i] ?? null; },
      getItem(k) { return this._m.has(String(k)) ? this._m.get(String(k)) : null; },
      setItem(k, v) { this._m.set(String(k), String(v)); },
      removeItem(k) { this._m.delete(String(k)); },
    };
    Object.setPrototypeOf(globalThis, Window.prototype);
    globalThis.Window = Window;
    globalThis.EventTarget = EventTarget;

    globalThis.Node = class Node {};
    Object.defineProperty(Node.prototype, "baseURI", {
      get: function () { return "${proxyUrl(DOC_URL)}"; },
      enumerable: true, configurable: true,
    });
    globalThis.Document = class Document extends Node {};
    for (const [k, getter] of [
      ["cookie", () => ""],
      ["URL", () => "${proxyUrl(DOC_URL)}"],
      ["documentURI", () => "${proxyUrl(DOC_URL)}"],
      ["referrer", () => ""],
      ["domain", () => "wormhole.test"],
    ]) {
      Object.defineProperty(Document.prototype, k, {
        get: getter,
        set: k === "cookie" || k === "domain" ? function () {} : undefined,
        enumerable: true,
        configurable: true,
      });
    }
    Document.prototype.write = function write(s) {};
    Document.prototype.writeln = function writeln(s) {};
    globalThis.Element = class Element extends Node {};
    Element.prototype.setAttribute = function setAttribute(k, v) {};
    Element.prototype.getAttribute = function getAttribute(k) { return null; };
    Object.defineProperty(Element.prototype, "innerHTML", {
      get() { return ""; },
      set(v) {},
      enumerable: true,
      configurable: true,
    });
    globalThis.StorageEvent = class StorageEvent {
      get key() { return ""; }
      get url() { return ""; }
      get storageArea() { return null; }
    };
    globalThis.Request = class Request { constructor(u) { this._u = u; } get url() { return this._u; } };
    globalThis.Response = class Response { constructor(u) { this._u = u; } get url() { return this._u; } };
    globalThis.XMLHttpRequest = class XMLHttpRequest { open() {} get responseURL() { return ""; } };
    globalThis.History = class History { pushState(s, u, url) {} replaceState(s, u, url) {} };
    globalThis.history = new History();
    globalThis.BroadcastChannel = class BroadcastChannel { constructor(n) { this._n = n; } get name() { return this._n; } };
    globalThis.document = new Document();
    globalThis.document.head = new Element();
    globalThis.document.head.children = [];
    globalThis.document.querySelector = () => null;
    globalThis.navigator = { sendBeacon: function sendBeacon(u, d) { return true; } };
    globalThis.userHelper = function userHelper(x) { return x + 1; };
    `,
    ctx,
  );

  const wasmStubSrc = [
    "export function markBuiltinJsRewriter(fn) { return fn; }",
    "export function markBuiltinImportMapRewriter(fn) { return fn; }",
    "export function wasmRewriteJs() { return null; }",
    "export function wasmRewriteImportMap() { return null; }",
  ].join("\n");
  const bundle = buildClassicRuntimeBundle(
    {
      "rewriter-wasm.js": wasmStubSrc,
      "url.js": fs.readFileSync(path.join(__dirname, "url.js"), "utf8"),
      "rewriter.js": fs.readFileSync(path.join(__dirname, "rewriter.js"), "utf8"),
      "js-rewriter.js": fs.readFileSync(path.join(__dirname, "js-rewriter.js"), "utf8"),
      "js-runtime.js": fs.readFileSync(path.join(__dirname, "js-runtime.js"), "utf8"),
    },
    { autoInstall: false },
  );
  const mods = vm.runInContext(bundle, ctx);
  ctx.__whMods = mods;
  vm.runInContext(
    `
    __whMods["js-runtime.js"].installWormholeRuntime(globalThis, {
      proxyBase: "${PROXY_BASE}",
      token: "${TOKEN}",
      documentUrl: "${DOC_URL}",
    });
    delete globalThis.__whMods;
    `,
    ctx,
  );

  const checks = vm.runInContext(
    `
    const fnToString = Function.prototype.toString;
    const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    const baseDesc = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI");
    const lsDesc = Object.getOwnPropertyDescriptor(Window.prototype, "localStorage");
    const innerHtmlDesc = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
    const asyncCtor = Object.getPrototypeOf(async function(){}).constructor;
    const genCtor = Object.getPrototypeOf(function*(){}).constructor;
    const prepDesc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
    let nonFnThrows = false;
    try { fnToString.call(123); } catch (e) { nonFnThrows = e instanceof TypeError; }

    ({
      toStringSelf: fnToString.toString(),
      toStringName: Function.prototype.toString.name,
      toStringLength: Function.prototype.toString.length,
      nonFnThrows,
      userFn: userHelper.toString(),
      fetchStr: fetch.toString(),
      fetchName: fetch.name,
      evalStr: eval.toString(),
      evalName: eval.name,
      funcStr: Function.toString(),
      funcName: Function.name,
      asyncCtorStr: asyncCtor.toString(),
      genCtorStr: genCtor.toString(),
      openStr: open.toString(),
      closeStr: close.toString(),
      setTimeoutStr: setTimeout.toString(),
      postMessageStr: postMessage.toString(),
      reqStr: Request.toString(),
      xhrOpenStr: XMLHttpRequest.prototype.open.toString(),
      histPushStr: History.prototype.pushState.toString(),
      bcStr: BroadcastChannel.toString(),
      addEvtStr: addEventListener.toString(),
      docWriteStr: document.write.toString(),
      setAttrStr: Element.prototype.setAttribute.toString(),
      cookieGetStr: cookieDesc.get.toString(),
      cookieSetStr: cookieDesc.set.toString(),
      baseGetStr: baseDesc.get.toString(),
      lsGetStr: lsDesc.get.toString(),
      innerGetStr: innerHtmlDesc.get.toString(),
      innerSetStr: innerHtmlDesc.set.toString(),
      prepGetStr: prepDesc.get.toString(),
      prepSetStr: prepDesc.set.toString(),
      prepFnStr: Error.prepareStackTrace.toString(),
      ownDocCookie: Object.getOwnPropertyDescriptor(document, "cookie"),
      ownDocBase: Object.getOwnPropertyDescriptor(document, "baseURI"),
      ownWinLs: Object.getOwnPropertyDescriptor(window, "localStorage"),
      ownWinAddEvt: Object.getOwnPropertyDescriptor(window, "addEventListener"),
    });
    `,
    ctx,
  );

  assert.equal(checks.toStringSelf, "function toString() { [native code] }");
  assert.equal(checks.toStringName, "toString");
  assert.equal(checks.toStringLength, 0);
  assert.equal(checks.nonFnThrows, true);
  assert.match(checks.userFn, /return x \+ 1/);
  assert.equal(checks.fetchStr, "function fetch() { [native code] }");
  assert.equal(checks.fetchName, "fetch");
  assert.equal(checks.evalStr, "function eval() { [native code] }");
  assert.equal(checks.evalName, "eval");
  assert.equal(checks.funcStr, "function Function() { [native code] }");
  assert.equal(checks.funcName, "Function");
  assert.equal(checks.asyncCtorStr, "function AsyncFunction() { [native code] }");
  assert.equal(checks.genCtorStr, "function GeneratorFunction() { [native code] }");
  assert.equal(checks.openStr, "function open() { [native code] }");
  assert.equal(checks.closeStr, "function close() { [native code] }");
  assert.equal(checks.setTimeoutStr, "function setTimeout() { [native code] }");
  assert.equal(checks.postMessageStr, "function postMessage() { [native code] }");
  assert.equal(checks.reqStr, "function Request() { [native code] }");
  assert.equal(checks.xhrOpenStr, "function open() { [native code] }");
  assert.equal(checks.histPushStr, "function pushState() { [native code] }");
  assert.equal(checks.bcStr, "function BroadcastChannel() { [native code] }");
  assert.equal(checks.addEvtStr, "function addEventListener() { [native code] }");
  assert.equal(checks.docWriteStr, "function write() { [native code] }");
  assert.equal(checks.setAttrStr, "function setAttribute() { [native code] }");
  assert.equal(checks.cookieGetStr, "function get cookie() { [native code] }");
  assert.equal(checks.cookieSetStr, "function set cookie() { [native code] }");
  assert.equal(checks.baseGetStr, "function get baseURI() { [native code] }");
  assert.equal(checks.lsGetStr, "function get localStorage() { [native code] }");
  assert.equal(checks.innerSetStr, "function set innerHTML() { [native code] }");
  assert.equal(checks.prepGetStr, "function get prepareStackTrace() { [native code] }");
  assert.equal(checks.prepSetStr, "function set prepareStackTrace() { [native code] }");
  assert.equal(checks.prepFnStr, "function prepareStackTrace() { [native code] }");
  assert.equal(checks.ownDocCookie, undefined);
  assert.equal(checks.ownDocBase, undefined);
  assert.equal(checks.ownWinLs, undefined);
  assert.equal(checks.ownWinAddEvt, undefined);
});

test("PerformanceEntry.prototype.name and performance.getEntries* unwrap proxy URLs and filter Wormhole engine assets", () => {
  const { win } = createMockDomEnvironment();
  const encodedTarget =
    `${PROXY_BASE}/frame/v2/${TOKEN}/e/` +
    Buffer.from("https://accounts.google.com/v3/signin/_/js/main.js").toString("base64url");

  class MockPerformanceEntry {
    constructor(name, entryType) {
      this._name = name;
      this.entryType = entryType;
    }
    get name() {
      return this._name;
    }
    toJSON() {
      return { name: this.name, entryType: this.entryType };
    }
  }
  const rawEntries = [
    new MockPerformanceEntry(`${PROXY_BASE}/frame/v2/${TOKEN}/https://accounts.google.com/v3/signin/identifier`, "navigation"),
    new MockPerformanceEntry(`${PROXY_BASE}/frame/v2-runtime.js`, "resource"),
    new MockPerformanceEntry(`${PROXY_BASE}/rewriter-wasm.wasm`, "resource"),
    new MockPerformanceEntry(`${PROXY_BASE}/frame/sw.js`, "resource"),
    new MockPerformanceEntry(`${PROXY_BASE}/frame/v2/${TOKEN}/https://accounts.google.com/bg.wasm`, "resource"),
    new MockPerformanceEntry(encodedTarget, "resource"),
    new MockPerformanceEntry("custom.wasm", "mark"),
  ];
  class MockPerformance {
    getEntries() {
      return rawEntries.slice();
    }
    getEntriesByType(t) {
      return rawEntries.filter((e) => e.entryType === t);
    }
    getEntriesByName(n, t) {
      return rawEntries.filter((e) => e.name === n && (!t || e.entryType === t));
    }
  }
  class MockPerfObserverEntryList {
    constructor(entries = rawEntries) {
      this._entries = entries;
    }
    getEntries() {
      return this._entries.slice();
    }
    getEntriesByType(t) {
      return this._entries.filter((e) => e.entryType === t);
    }
    getEntriesByName(n, t) {
      return this._entries.filter((e) => e.name === n && (!t || e.entryType === t));
    }
  }
  let lastObsArgs = null;
  class MockPerformanceObserver {
    constructor(cb) {
      this._cb = cb;
    }
    observe() {}
    takeRecords() {
      return rawEntries.slice();
    }
    _trigger(list) {
      lastObsArgs = [];
      this._cb(list, this);
    }
  }

  win.PerformanceEntry = MockPerformanceEntry;
  win.Performance = MockPerformance;
  win.performance = new MockPerformance();
  win.PerformanceObserverEntryList = MockPerfObserverEntryList;
  win.PerformanceObserver = MockPerformanceObserver;

  installWormholeRuntime(win, {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: "https://accounts.google.com/v3/signin/identifier",
  });

  const all = win.performance.getEntries();
  assert.deepEqual(
    all.map((e) => e.name),
    [
      "https://accounts.google.com/v3/signin/identifier",
      "https://accounts.google.com/bg.wasm",
      "https://accounts.google.com/v3/signin/_/js/main.js",
      "custom.wasm",
    ],
  );
  assert.equal(all[2].toJSON().name, "https://accounts.google.com/v3/signin/_/js/main.js");

  assert.deepEqual(
    win.performance.getEntriesByType("resource").map((e) => e.name),
    [
      "https://accounts.google.com/bg.wasm",
      "https://accounts.google.com/v3/signin/_/js/main.js",
    ],
  );

  // Lookup by unwrapped target URL finds both cleartext and encoded entries; engine assets return []
  assert.equal(
    win.performance.getEntriesByName("https://accounts.google.com/v3/signin/_/js/main.js", "resource").length,
    1,
  );
  assert.equal(win.performance.getEntriesByName(`${PROXY_BASE}/frame/v2-runtime.js`).length, 0);
  assert.equal(win.performance.getEntriesByName(`${PROXY_BASE}/rewriter-wasm.wasm`).length, 0);
  assert.equal(win.performance.getEntriesByName("custom.wasm", "mark").length, 1);

  // PerformanceObserver skips firing if batch only had Wormhole engine assets, and takeRecords filters
  let cbCount = 0;
  const obs = new win.PerformanceObserver(() => {
    cbCount += 1;
  });
  assert.equal(obs.takeRecords().length, 4);
  const engineOnlyList = new MockPerfObserverEntryList([
    new MockPerformanceEntry(`${PROXY_BASE}/frame/v2-runtime.js`, "resource"),
  ]);
  obs._trigger(engineOnlyList);
  assert.equal(cbCount, 0);
  assert.ok(lastObsArgs !== null);
});

test("Error.prepareStackTrace and Error.prototype.stack scrub proxy URLs and v2-runtime.js frames", () => {
  const ctx = vm.createContext({ URL, TextEncoder, TextDecoder });
  vm.runInContext(
    `
    globalThis.window = globalThis;
    globalThis.self = globalThis;
    globalThis.top = globalThis;
    globalThis.parent = globalThis;
    globalThis.location = { href: "${proxyUrl(DOC_URL)}", origin: "${PROXY_BASE}", pathname: "/" };
    `,
    ctx,
  );

  const wasmStubSrc = [
    "export function markBuiltinJsRewriter(fn) { return fn; }",
    "export function markBuiltinImportMapRewriter(fn) { return fn; }",
    "export function wasmRewriteJs() { return null; }",
    "export function wasmRewriteImportMap() { return null; }",
  ].join("\n");
  const bundle = buildClassicRuntimeBundle(
    {
      "rewriter-wasm.js": wasmStubSrc,
      "url.js": fs.readFileSync(path.join(__dirname, "url.js"), "utf8"),
      "rewriter.js": fs.readFileSync(path.join(__dirname, "rewriter.js"), "utf8"),
      "js-rewriter.js": fs.readFileSync(path.join(__dirname, "js-rewriter.js"), "utf8"),
      "js-runtime.js": fs.readFileSync(path.join(__dirname, "js-runtime.js"), "utf8"),
    },
    { autoInstall: false },
  );
  const mods = vm.runInContext(bundle, ctx);
  ctx.__whMods = mods;
  vm.runInContext(
    `
    __whMods["js-runtime.js"].installWormholeRuntime(globalThis, {
      proxyBase: "${PROXY_BASE}",
      token: "${TOKEN}",
      documentUrl: "${DOC_URL}",
    });
    delete globalThis.__whMods;
    `,
    ctx,
  );

  // Execute scripts with V8 filenames matching v2-runtime.js and proxied target URLs (cleartext & encoded)
  const encodedScriptUrl =
    `${PROXY_BASE}/frame/v2/${TOKEN}/e/` +
    Buffer.from("https://accounts.google.com/botguard.js").toString("base64url");

  vm.runInContext(
    `function runRuntimeWrapper(fn) { return fn(); }`,
    ctx,
    { filename: `${PROXY_BASE}/frame/v2-runtime.js` },
  );
  vm.runInContext(
    `function targetCaller() { return new Error("boom"); }`,
    ctx,
    { filename: encodedScriptUrl },
  );
  const defaultStack = vm.runInContext(`runRuntimeWrapper(targetCaller).stack`, ctx, {
    filename: `${PROXY_BASE}/frame/v2/${TOKEN}/https://accounts.google.com/main.js`,
  });

  assert.ok(defaultStack.startsWith("Error: boom"));
  assert.ok(!defaultStack.includes("v2-runtime.js"));
  assert.ok(!defaultStack.includes(TOKEN));
  assert.ok(defaultStack.includes("https://accounts.google.com/botguard.js:"));
  assert.ok(defaultStack.includes("https://accounts.google.com/main.js:"));

  // Custom Error.prepareStackTrace receives filtered & scrubbed CallSite objects
  const customFrames = vm.runInContext(
    `
    let seenFiles = null;
    Error.prepareStackTrace = function (err, frames) {
      seenFiles = frames.map((f) => ({
        file: f.getFileName(),
        script: f.getScriptNameOrSourceURL(),
        str: String(f),
      }));
      return seenFiles.map((x) => x.str).join("\\n");
    };
    const s = runRuntimeWrapper(targetCaller).stack;
    Error.prepareStackTrace = undefined;
    const afterReset = runRuntimeWrapper(targetCaller).stack;
    ({ seenFiles, s, afterReset });
    `,
    ctx,
    { filename: `${PROXY_BASE}/frame/v2/${TOKEN}/https://accounts.google.com/main.js` },
  );

  assert.equal(customFrames.seenFiles.some((f) => f.file.includes("v2-runtime.js")), false);
  assert.equal(customFrames.seenFiles[0].file, "https://accounts.google.com/botguard.js");
  assert.equal(customFrames.seenFiles[0].script, "https://accounts.google.com/botguard.js");
  assert.ok(!customFrames.s.includes(TOKEN));
  assert.ok(!customFrames.afterReset.includes("v2-runtime.js"));
  assert.ok(!customFrames.afterReset.includes(TOKEN));

  // Non-V8 / mock Error.prototype.stack accessor scrubbing
  const { win } = createMockDomEnvironment();
  class MockErr {
    constructor(stack) {
      this._s = stack;
    }
    get stack() {
      return this._s;
    }
  }
  win.Error = MockErr;
  installWormholeRuntime(win, { proxyBase: PROXY_BASE, token: TOKEN, documentUrl: DOC_URL });
  const mockErr = new MockErr(
    [
      "Error: fail",
      `    at wrapped (${PROXY_BASE}/frame/v2-runtime.js:12:3)`,
      `    at bg (${encodedScriptUrl}:44:9)`,
    ].join("\n"),
  );
  assert.equal(
    mockErr.stack,
    "Error: fail\n    at bg (https://accounts.google.com/botguard.js:44:9)",
  );
});

test("DOM & global bootstrap cleanup removes wormhole script tags and __wormholeConfig, and eval handles TrustedScript", () => {
  const { win } = createMockDomEnvironment();
  const doc = win.document;

  const headEl = doc.createElement("HEAD");
  const cfgScript = doc.createElement("SCRIPT");
  cfgScript.setAttribute("data-wormhole-config", "1");
  const rtScript = doc.createElement("SCRIPT");
  rtScript.setAttribute("data-wormhole-runtime", "1");
  const appScript = doc.createElement("SCRIPT");
  appScript.setAttribute("src", "https://accounts.google.com/app.js");

  headEl.appendChild(cfgScript);
  headEl.appendChild(rtScript);
  headEl.appendChild(appScript);
  doc.head = headEl;
  doc.querySelectorAll = (sel) => {
    if (sel.includes("data-wormhole-config")) {
      return headEl.children.filter(
        (el) => el.getAttribute("data-wormhole-config") !== null || el.getAttribute("data-wormhole-runtime") !== null,
      );
    }
    return [];
  };

  class MockTrustedScript {
    constructor(s) {
      this._s = s;
    }
    toString() {
      return this._s;
    }
  }
  win.TrustedScript = MockTrustedScript;
  win.trustedTypes = {
    isScript(v) {
      return v instanceof MockTrustedScript;
    },
    defaultPolicy: {
      createScript(s) {
        return new MockTrustedScript(s);
      },
    },
  };

  win.__wormholeConfig = {
    proxyBase: PROXY_BASE,
    token: TOKEN,
    documentUrl: DOC_URL,
  };

  const evalSeen = [];
  const origEval = win.eval;
  win.eval = (code) => {
    evalSeen.push({ isTrusted: code instanceof MockTrustedScript, text: String(code) });
    return origEval(String(code));
  };

  const rt = installWormholeRuntime(win, {
    ...win.__wormholeConfig,
    rewriteJs: mockRewriteJs,
  });

  // Bootstrap DOM tags and global config are completely removed
  assert.equal(headEl.children.length, 1);
  assert.equal(headEl.children[0], appScript);
  assert.equal("__wormholeConfig" in win, false);
  assert.equal(win.__wormholeConfig, undefined);
  assert.equal(Object.keys(win).some((k) => k.toLowerCase().includes("wormhole") || k === "__wh$"), false);

  // TrustedScript passed to indirect eval (via callProp/checkEval), rewriteEval, and setTimeout gets rewritten
  const ts = new MockTrustedScript("location.pathname");
  const pathname = rt.callProp(win, "eval", ts);
  assert.equal(pathname, "/dir/page.html");
  assert.equal(evalSeen[0].isTrusted, true);
  assert.ok(evalSeen[0].text.includes("__wh$.checkLoc(location).pathname"));

  const rwTs = rt.rewriteEval(new MockTrustedScript("location.href = '/next'"));
  assert.ok(rwTs instanceof MockTrustedScript);
  assert.ok(String(rwTs).includes("__wh$.setLocHref('/next')"));
});

test("cross-realm indirect eval routes through the target realm runtime", () => {
  const parentCtx = vm.createContext({ URL, TextEncoder, TextDecoder });
  const childCtx = vm.createContext({ URL, TextEncoder, TextDecoder });
  for (const [ctx, url] of [
    [parentCtx, "https://app.example.com/parent"],
    [childCtx, "https://app.example.com/child"],
  ]) {
    vm.runInContext(
      `
      globalThis.window = globalThis;
      globalThis.self = globalThis;
      globalThis.top = globalThis;
      globalThis.parent = globalThis;
      globalThis.location = { href: "${proxyUrl(url)}", origin: "${PROXY_BASE}", pathname: "/" };
      `,
      ctx,
    );
  }
  childCtx.parent = parentCtx;
  childCtx.top = parentCtx;

  const wasmStubSrc = [
    "export function markBuiltinJsRewriter(fn) { return fn; }",
    "export function markBuiltinImportMapRewriter(fn) { return fn; }",
    "export function wasmRewriteJs() { return null; }",
    "export function wasmRewriteImportMap() { return null; }",
  ].join("\n");
  const bundle = buildClassicRuntimeBundle(
    {
      "rewriter-wasm.js": wasmStubSrc,
      "url.js": fs.readFileSync(path.join(__dirname, "url.js"), "utf8"),
      "rewriter.js": fs.readFileSync(path.join(__dirname, "rewriter.js"), "utf8"),
      "js-rewriter.js": fs.readFileSync(path.join(__dirname, "js-rewriter.js"), "utf8"),
      "js-runtime.js": fs.readFileSync(path.join(__dirname, "js-runtime.js"), "utf8"),
    },
    { autoInstall: false },
  );
  for (const [ctx, url] of [
    [parentCtx, "https://app.example.com/parent"],
    [childCtx, "https://app.example.com/child"],
  ]) {
    ctx.__whMods = vm.runInContext(bundle, ctx);
    vm.runInContext(
      `
      __whMods["js-runtime.js"].installWormholeRuntime(globalThis, {
        proxyBase: "${PROXY_BASE}",
        token: "${TOKEN}",
        documentUrl: "${url}",
      });
      delete globalThis.__whMods;
      `,
      ctx,
    );
  }
  const parentWin = vm.runInContext("globalThis", parentCtx);
  const childWin = vm.runInContext("globalThis", childCtx);
  childWin.parent = parentWin;
  childWin.top = parentWin;
  parentWin.childWin = childWin;
  const code = parentCtx.__wh$.rewriteJs('childWin.eval("location.pathname")');
  assert.equal(vm.runInContext(code, parentCtx), "/child");
});
