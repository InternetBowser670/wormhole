import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";
import { DEFAULT_RUNTIME_NAME, rewriteImportMap, rewriteJs } from "./js-rewriter.js";
import { rewriteDocument } from "./rewriter.js";
import { isRewriterWasmReady } from "./rewriter-wasm.js";

const BASE_OPTS = {
  documentUrl: "https://example.com/dir/page.html",
  baseUrl: "https://example.com/dir/page.html",
  proxyBase: "https://wormhole.test",
  proxyPrefix: "/frame/v2",
  token: "tok123",
};

function proxied(absUrl, enc = false) {
  if (!enc) return `https://wormhole.test/frame/v2/tok123/${absUrl}`;
  const b64 = Buffer.from(absUrl, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `https://wormhole.test/frame/v2/tok123/e/${b64}`;
}

test("exports DEFAULT_RUNTIME_NAME and supports custom runtimeName", () => {
  assert.equal(DEFAULT_RUNTIME_NAME, "__wh$");
  assert.equal(rewriteJs("", BASE_OPTS), "");
  assert.equal(rewriteJs("const x = 1 + 2;", BASE_OPTS), "const x = 1 + 2;");
  assert.equal(
    rewriteJs("location.href", { ...BASE_OPTS, runtimeName: "__custom$" }),
    "__custom$.checkLoc(location).href",
  );
});

test("rewriteImportMap rewrites URL values in imports and scopes and preserves bare entries and invalid JSON", () => {
  const input = JSON.stringify({
    imports: {
      react: "/vendor/react.js",
      utils: "./utils.js",
      parentLib: "../shared/lib.js",
      protoRel: "//cdn.example.com/p.js",
      absHttp: "http://cdn.example.com/a.js",
      absHttps: "https://cdn.example.com/b.js",
      dataMod: "data:text/javascript,export default 1",
      blobMod: "blob:https://example.com/1234",
      bareVal: "some-bare-package",
    },
    scopes: {
      "/app/": {
        react: "/app/react.js",
        bareScopeVal: "bare-pkg",
      },
    },
  });

  const rewritten = rewriteImportMap(input, BASE_OPTS);
  const parsed = JSON.parse(rewritten);
  assert.equal(parsed.imports.react, proxied("https://example.com/vendor/react.js"));
  assert.equal(parsed.imports.utils, proxied("https://example.com/dir/utils.js"));
  assert.equal(parsed.imports.parentLib, proxied("https://example.com/shared/lib.js"));
  assert.equal(parsed.imports.protoRel, proxied("https://cdn.example.com/p.js"));
  assert.equal(parsed.imports.absHttp, proxied("http://cdn.example.com/a.js"));
  assert.equal(parsed.imports.absHttps, proxied("https://cdn.example.com/b.js"));
  assert.equal(parsed.imports.dataMod, "data:text/javascript,export default 1");
  assert.equal(parsed.imports.blobMod, "blob:https://example.com/1234");
  assert.equal(parsed.imports.bareVal, "some-bare-package");
  assert.equal(parsed.scopes["/app/"].react, proxied("https://example.com/app/react.js"));
  assert.equal(parsed.scopes["/app/"].bareScopeVal, "bare-pkg");

  // encodeTarget support
  const encParsed = JSON.parse(rewriteImportMap(input, { ...BASE_OPTS, encodeTarget: true }));
  assert.equal(encParsed.imports.utils, proxied("https://example.com/dir/utils.js", true));

  // Invalid JSON or non-object returns input unchanged
  assert.equal(rewriteImportMap("{ invalid json", BASE_OPTS), "{ invalid json");
  assert.equal(rewriteImportMap("[1, 2, 3]", BASE_OPTS), "[1, 2, 3]");
  assert.equal(rewriteImportMap('"string"', BASE_OPTS), '"string"');
});

test("tokenizer preserves strings, comments, hashbangs, nested template literals, regexes, division, private fields, numeric separators, and bigints", () => {
  const code = [
    "#!/usr/bin/env node",
    "// location = '/ignored-line-comment';",
    "/* top = 1; location.href = 'x'; */",
    'const s1 = "location.href";',
    "const s2 = 'top.location';",
    "const tpl = `a ${cond ? `b ${location.pathname}` : 'location'} c`;",
    "const re1 = /location[/]top/gi;",
    "if (ok) /parent/.test(str);",
    "{ const z = 1; } /location/.test(str);",
    "const div = 1_000_000n / 2n;",
    "let x = 10; x /= 2;",
    "const obj = { return: 4 }; const d2 = obj.return / 2;",
    "const opt = a?.1:2;",
    "class C { #location = 1; m() { return this.#location + location.port; } }",
  ].join("\n");

  const out = rewriteJs(code, BASE_OPTS);
  assert.ok(out.startsWith("#!/usr/bin/env node\n"));
  assert.ok(out.includes("// location = '/ignored-line-comment';"));
  assert.ok(out.includes("/* top = 1; location.href = 'x'; */"));
  assert.ok(out.includes('const s1 = "location.href";'));
  assert.ok(out.includes("const s2 = 'top.location';"));
  assert.ok(out.includes("const tpl = `a ${cond ? `b ${__wh$.checkLoc(location).pathname}` : 'location'} c`;"));
  assert.ok(out.includes("const re1 = /location[/]top/gi;"));
  assert.ok(out.includes("if (ok) /parent/.test(str);"));
  assert.ok(out.includes("{ const z = 1; } /location/.test(str);"));
  assert.ok(out.includes("const div = 1_000_000n / 2n;"));
  assert.ok(out.includes("let x = 10; x /= 2;"));
  assert.ok(out.includes("const d2 = obj.return / 2;"));
  assert.ok(out.includes("const opt = a?.1:2;"));
  assert.ok(out.includes("this.#location + __wh$.checkLoc(location).port"));
});

test("static ES module import and export ... from specifiers are rewritten cleanly", () => {
  const code = [
    'import "./side-effect.js";',
    'import def from "./a.js";',
    'import * as ns from "../b.js";',
    "import { x, y as z } from '/c.js';",
    'import d, { e } from "//cdn.example.com/d.js" with { type: "json" };',
    'import f from "https://cdn.example.com/f.js" assert { type: "json" };',
    'import "data:text/javascript,export default 1";',
    'import "blob:https://example.com/abc";',
    'import pkg from "bare-pkg";',
    'export * from "../exp.js";',
    'export * as expNs from "http://example.com/ns.js";',
    "export { foo, bar as baz } from '/reexp.js';",
    "export { location };",
  ].join("\n");

  const out = rewriteJs(code, { ...BASE_OPTS, isModule: true });
  assert.ok(out.includes(`import "${proxied("https://example.com/dir/side-effect.js")}";`));
  assert.ok(out.includes(`import def from "${proxied("https://example.com/dir/a.js")}";`));
  assert.ok(out.includes(`import * as ns from "${proxied("https://example.com/b.js")}";`));
  assert.ok(out.includes(`import { x, y as z } from '${proxied("https://example.com/c.js")}';`));
  assert.ok(out.includes(`import d, { e } from "${proxied("https://cdn.example.com/d.js")}" with { type: "json" };`));
  assert.ok(out.includes(`import f from "${proxied("https://cdn.example.com/f.js")}" assert { type: "json" };`));
  assert.ok(out.includes('import "data:text/javascript,export default 1";'));
  assert.ok(out.includes('import "blob:https://example.com/abc";'));
  assert.ok(out.includes('import pkg from "bare-pkg";'));
  assert.ok(out.includes(`export * from "${proxied("https://example.com/exp.js")}";`));
  assert.ok(out.includes(`export * as expNs from "${proxied("http://example.com/ns.js")}";`));
  assert.ok(out.includes(`export { foo, bar as baz } from '${proxied("https://example.com/reexp.js")}';`));
  assert.ok(out.includes("export { location };"));

  const encOut = rewriteJs('import a from "./a.js";', { ...BASE_OPTS, encodeTarget: true, isModule: true });
  assert.equal(encOut, `import a from "${proxied("https://example.com/dir/a.js", true)}";`);
});

test("dynamic import(), import.meta.url, and import.meta.resolve() are rewritten", () => {
  const code = [
    'const m1 = import("./mod.js");',
    'const m2 = import(pick(1, 2) ? "./a.js" : location.origin + "/b.js", { with: { type: "json" } });',
    "const u = import.meta.url;",
    'const r = import.meta.resolve("./worker.js");',
    'const nonDyn = obj.import("./x.js");',
  ].join("\n");

  const out = rewriteJs(code, { ...BASE_OPTS, isModule: true });
  assert.equal(
    out,
    [
      'const m1 = import(__wh$.importUrl("./mod.js", "https://example.com/dir/page.html"));',
      'const m2 = import(__wh$.importUrl(pick(1, 2) ? "./a.js" : __wh$.checkLoc(location).origin + "/b.js", "https://example.com/dir/page.html"), { with: { type: "json" } });',
      "const u = __wh$.metaUrl(import.meta.url);",
      'const r = __wh$.metaResolve(import.meta, "./worker.js", "https://example.com/dir/page.html");',
      'const nonDyn = obj.import("./x.js");',
    ].join("\n"),
  );
});

test("direct eval() preserves direct call syntax and passes baseUrl and isModule", () => {
  const classic = rewriteJs('eval("location.href", extra); (0, eval)("x"); window.eval("y"); eval?.("z"); obj.eval("w");', BASE_OPTS);
  assert.equal(
    classic,
    'eval(__wh$.rewriteEval("location.href", "https://example.com/dir/page.html", false), extra); (0, eval)("x"); window.eval("y"); eval?.("z"); obj.eval("w");',
  );

  const mod = rewriteJs("eval(code);", { ...BASE_OPTS, isModule: true });
  assert.equal(
    mod,
    'eval(__wh$.rewriteEval(code, "https://example.com/dir/page.html", true));',
  );
});

test("location member accesses, bare reads, assignments, destructuring, and exclusions", () => {
  const code = [
    "const a = window.location;",
    "const b = window?.location;",
    'const c = document["location"];',
    "const d = self['location'];",
    'const e = obj?.["location"];',
    'obj.location = "/next";',
    'obj.location += "#hash";',
    'obj["location"] = "/brack";',
    "const f = location.href;",
    'location = "/go";',
    'location += "#top";',
    "const { location: myLoc } = window;",
    "({ location } = window);",
    "const { a: b1, location: l2 } = getWin();",
  ].join("\n");

  const out = rewriteJs(code, BASE_OPTS);
  assert.equal(
    out,
    [
      "const a = __wh$.getLoc(window);",
      "const b = __wh$.getLocOpt(window);",
      'const c = __wh$.getLoc(document);',
      "const d = __wh$.getLoc(self);",
      'const e = __wh$.getLocOpt(obj);',
      '__wh$.setLoc(obj, "/next");',
      '__wh$.addLoc(obj, "#hash");',
      '__wh$.setLoc(obj, "/brack");',
      "const f = __wh$.checkLoc(location).href;",
      '(location === __wh$.realLoc ? __wh$.setLocHref("/go") : (location = "/go"));',
      '(location === __wh$.realLoc ? __wh$.addLocHref("#top") : (location += "#top"));',
      "const { location: myLoc } = __wh$.wrapLoc(window);",
      "({ location } = __wh$.wrapLoc(window));",
      "const { a: b1, location: l2 } = __wh$.wrapLoc(getWin());",
    ].join("\n"),
  );
  assert.equal(
    rewriteJs('location = "/after-js"', BASE_OPTS),
    '(location === __wh$.realLoc ? __wh$.setLocHref("/after-js") : (location = "/after-js"))',
  );
  assert.equal(
    rewriteJs("for (const { location } of list) { console.log(location); }", BASE_OPTS),
    "for (const { location } of list) { console.log(location); }",
  );
  assert.equal(
    rewriteJs("for (obj.top of list) { console.log(obj.top); }", BASE_OPTS),
    "for (obj.top of list) { console.log(__wh$.getTop(obj)); }",
  );
  assert.equal(
    rewriteJs("const a1 = async (location) => location.href;", BASE_OPTS),
    "const a1 = async (location) => location.href;",
  );
  assert.equal(
    rewriteJs("const a2 = async location => location.href;", BASE_OPTS),
    "const a2 = async location => location.href;",
  );
  assert.equal(
    rewriteJs("const nt = new top();", BASE_OPTS),
    "const nt = new (__wh$.checkTop(top))();",
  );
  assert.equal(
    rewriteJs("function f() { return\n/location/g.test(s); }", BASE_OPTS),
    "function f() { return\n/location/g.test(s); }",
  );
});

test("scope exclusions: declarations, property names, object keys/methods, labels, hoisted vars, and shorthand properties", () => {
  const code = [
    "function f1(location, top, parent) { return location + top + parent; }",
    "const f2 = (location) => location.href;",
    "const f3 = ({ location }) => location;",
    "function f4() { console.log(location); var location = 'hoisted'; }",
    "try { x(); } catch (location) { console.log(location); }",
    "class Cls { location = 1; top() { return 2; } get parent() { return 3; } }",
    "const obj = { location: 1, top: 2, parent() { return 3; } };",
    "const shorthand = { location, top, parent };",
    "location: while (true) { break location; continue location; }",
    "const prop = obj.other.foo;",
    "for (let location = 0; location < 2; location++) { console.log(location); }",
  ].join("\n");

  const out = rewriteJs(code, BASE_OPTS);
  assert.ok(out.includes("function f1(location, top, parent) { return location + top + parent; }"));
  assert.ok(out.includes("const f2 = (location) => location.href;"));
  assert.ok(out.includes("const f3 = ({ location }) => location;"));
  assert.ok(out.includes("function f4() { console.log(location); var location = 'hoisted'; }"));
  assert.ok(out.includes("try { x(); } catch (location) { console.log(location); }"));
  assert.ok(out.includes("class Cls { location = 1; top() { return 2; } get parent() { return 3; } }"));
  assert.ok(out.includes("const obj = { location: 1, top: 2, parent() { return 3; } };"));
  assert.ok(
    out.includes(
      "const shorthand = { location: __wh$.checkLoc(location), top: __wh$.checkTop(top), parent: __wh$.checkParent(parent) };",
    ),
  );
  assert.ok(out.includes("location: while (true) { break location; continue location; }"));
  assert.ok(out.includes("const prop = obj.other.foo;"));
  assert.ok(out.includes("for (let location = 0; location < 2; location++) { console.log(location); }"));
});

test("top and parent isolation, chaining, and write/new exclusions", () => {
  const code = [
    "const t1 = top;",
    "const t2 = window.top;",
    "const t3 = window?.top;",
    'const t4 = self["top"];',
    "const p1 = parent;",
    "const p2 = window.parent;",
    "const p3 = window?.parent;",
    'const p4 = self["parent"];',
    "const chain = window.parent.top.location.href;",
    'window.top.location = "/x";',
    "box.top = 10;",
    "box.top += 5;",
    "box.top++;",
    "delete box.top;",
    "node.parent = root;",
    "const w = new window.top.Worker('./w.js');",
  ].join("\n");

  const out = rewriteJs(code, BASE_OPTS);
  assert.equal(
    out,
    [
      "const t1 = __wh$.checkTop(top);",
      "const t2 = __wh$.getTop(window);",
      "const t3 = __wh$.getTopOpt(window);",
      'const t4 = __wh$.getTop(self);',
      "const p1 = __wh$.checkParent(parent);",
      "const p2 = __wh$.getParent(window);",
      "const p3 = __wh$.getParentOpt(window);",
      'const p4 = __wh$.getParent(self);',
      "const chain = __wh$.getLoc(__wh$.getTop(__wh$.getParent(window))).href;",
      '__wh$.setLoc(__wh$.getTop(window), "/x");',
      "box.top = 10;",
      "box.top += 5;",
      "box.top++;",
      "delete box.top;",
      "node.parent = root;",
      "const w = new (__wh$.getTop(window).Worker)('./w.js');",
    ].join("\n"),
  );
});

test("ASI hazard guard, inlineEvent top-level return, unicode escapes, and malformed JS resilience", () => {
  const asi = rewriteJs('const x = fn\nlocation = "/next"', BASE_OPTS);
  assert.equal(asi, 'const x = fn\n;(location === __wh$.realLoc ? __wh$.setLocHref("/next") : (location = "/next"))');

  const inline = rewriteJs('if (!valid) return false; location.href = "/go";', {
    ...BASE_OPTS,
    inlineEvent: true,
  });
  assert.equal(inline, 'if (!valid) return false; __wh$.checkLoc(location).href = "/go";');

  const esc = rewriteJs('obj["loc\\x61tion"]; loc\\u0061tion.href;', BASE_OPTS);
  assert.equal(esc, "__wh$.getLoc(obj); __wh$.checkLoc(loc\\u0061tion).href;");

  // Weird / malformed inputs must never throw
  assert.doesNotThrow(() => rewriteJs("const s = 'unterminated", BASE_OPTS));
  assert.doesNotThrow(() => rewriteJs("const r = /unterminated", BASE_OPTS));
  assert.doesNotThrow(() => rewriteJs("((({{{ location", BASE_OPTS));
  assert.doesNotThrow(() => rewriteJs("import { from", BASE_OPTS));
  assert.doesNotThrow(() => rewriteJs("export * from", BASE_OPTS));
});

test("rewritten code executes accurately in node:vm against a mock __wh$ runtime", () => {
  const calls = [];
  const realLoc = { href: "https://wormhole.test/frame/v2/tok123/https://example.com/" };
  const virtLoc = {
    href: "https://example.com/dir/page.html",
    pathname: "/dir/page.html",
  };
  const win = { location: realLoc, top: {}, parent: {} };
  win.window = win;

  const rt = {
    realLoc,
    checkLoc: (v) => (v === realLoc ? virtLoc : v),
    getLoc: (o) => (o === win ? virtLoc : o.location),
    getLocOpt: (o) => (o == null ? undefined : o === win ? virtLoc : o.location),
    setLoc: (o, rhs) => {
      if (o === win) calls.push(["setLoc", rhs]);
      else o.location = rhs;
      return rhs;
    },
    addLoc: (o, rhs) => {
      if (o === win) calls.push(["addLoc", rhs]);
      else o.location += rhs;
      return rhs;
    },
    setLocHref: (rhs) => {
      calls.push(["setLocHref", rhs]);
      return rhs;
    },
    addLocHref: (rhs) => {
      calls.push(["addLocHref", rhs]);
      return rhs;
    },
    wrapLoc: (o) => (o === win ? { ...o, location: virtLoc } : o),
    checkTop: (v) => (v === win.top ? win : v),
    getTop: (o) => (o === win ? win : o.top),
    getTopOpt: (o) => (o == null ? undefined : o === win ? win : o.top),
    checkParent: (v) => (v === win.parent ? win : v),
    getParent: (o) => (o === win ? win : o.parent),
    getParentOpt: (o) => (o == null ? undefined : o === win ? win : o.parent),
    importUrl: (spec, base) => {
      calls.push(["importUrl", spec, base]);
      return spec;
    },
    metaUrl: (u) => `wrapped:${u}`,
    metaResolve: (_m, s, b) => `resolved:${s}@${b}`,
    rewriteEval: (arg, base, isMod) => {
      calls.push(["rewriteEval", arg, base, isMod]);
      return rewriteJs(arg, { ...BASE_OPTS, baseUrl: base, isModule: isMod });
    },
  };

  const script = [
    "const seenPath = location.pathname;",
    "const seenWinLoc = window.location.pathname;",
    "const { location: dLoc } = window;",
    "const isSelfTop = top === window;",
    "const isSelfParent = window.parent === window;",
    "const fnShadow = ((location) => location.custom)({ custom: 42 });",
    "const plain = { location: 'kept', top: 7 };",
    "plain.location = 'updated';",
    "plain.top += 3;",
    "location = 'https://other.example/';",
    "window.location = 'https://third.example/';",
    "let evalRes;",
    "function localScope() { const secret = 'ok'; evalRes = eval('secret + \":\" + location.pathname'); }",
    "localScope();",
    "result = { seenPath, seenWinLoc, dLocPath: dLoc.pathname, isSelfTop, isSelfParent, fnShadow, plain, evalRes };",
  ].join("\n");

  const rewritten = rewriteJs(script, BASE_OPTS);
  const sandbox = {
    __wh$: rt,
    location: realLoc,
    window: win,
    top: win.top,
    parent: win.parent,
    result: null,
  };
  vm.runInNewContext(rewritten, sandbox);

  assert.deepEqual(JSON.parse(JSON.stringify(sandbox.result)), {
    seenPath: "/dir/page.html",
    seenWinLoc: "/dir/page.html",
    dLocPath: "/dir/page.html",
    isSelfTop: true,
    isSelfParent: true,
    fnShadow: 42,
    plain: { location: "updated", top: 10 },
    evalRes: "ok:/dir/page.html",
  });
  assert.deepEqual(calls, [
    ["setLocHref", "https://other.example/"],
    ["setLoc", "https://third.example/"],
    ["rewriteEval", 'secret + ":" + location.pathname', "https://example.com/dir/page.html", false],
  ]);
});

test("rewriteJs and WASM rewriteDocument handle deeply chained ternaries, assignments, and parens without overflowing stack", () => {
  assert.equal(isRewriterWasmReady(), true);
  const ternaryChain = "var x = " + "a ? 1 : ".repeat(600) + "location.href;";
  const assignChain = "a = ".repeat(600) + "location.href;";
  const deepParens = "(".repeat(2000) + "location.href" + ")".repeat(2000) + ";";

  const jsTernary = rewriteJs(ternaryChain, BASE_OPTS);
  assert.ok(jsTernary.includes("__wh$.checkLoc(location).href"));
  const jsAssign = rewriteJs(assignChain, BASE_OPTS);
  assert.ok(jsAssign.includes("__wh$.checkLoc(location).href"));

  const docTernary = rewriteDocument({
    body: ternaryChain,
    contentType: "application/javascript",
    documentUrl: BASE_OPTS.documentUrl,
    proxyBase: BASE_OPTS.proxyBase,
    proxyPrefix: BASE_OPTS.proxyPrefix,
    token: BASE_OPTS.token,
    rewriteScript: rewriteJs,
  });
  assert.equal(docTernary.passthrough, false);
  assert.ok(docTernary.body.includes("__wh$.checkLoc(location).href"));

  const docAssign = rewriteDocument({
    body: assignChain,
    contentType: "application/javascript",
    documentUrl: BASE_OPTS.documentUrl,
    proxyBase: BASE_OPTS.proxyBase,
    proxyPrefix: BASE_OPTS.proxyPrefix,
    token: BASE_OPTS.token,
    rewriteScript: rewriteJs,
  });
  assert.equal(docAssign.passthrough, false);
  assert.ok(docAssign.body.includes("__wh$.checkLoc(location).href"));

  // Excessively nested parens exceed kMaxParseDepth and fail safely without crashing WASM.
  const docParens = rewriteDocument({
    body: deepParens,
    contentType: "application/javascript",
    documentUrl: BASE_OPTS.documentUrl,
    proxyBase: BASE_OPTS.proxyBase,
    proxyPrefix: BASE_OPTS.proxyPrefix,
    token: BASE_OPTS.token,
    rewriteScript: rewriteJs,
  });
  assert.equal(docParens.passthrough, false);
  assert.equal(typeof docParens.body, "string");
});
