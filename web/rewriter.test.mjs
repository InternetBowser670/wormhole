import assert from "node:assert/strict";
import test from "node:test";
import {
  formatProxyUrl,
  parseContentType,
  resolveReference,
  rewriteCss,
  rewriteDocument,
  rewriteHtml,
  rewriteUrl,
} from "./rewriter.js";
import { buildV2ProxyUrl, encodeTargetUrl, parseV2ProxyUrl } from "./url.js";

const proxyBase = "https://wormhole.test";
const token = "tok";
const docUrl = "https://example.com/dir/page.html";

function v2Proxy(absUrl, base = proxyBase, tok = token) {
  return `${base}/frame/v2/${tok}/${absUrl}`;
}

test("buildV2ProxyUrl and parseV2ProxyUrl handle cleartext, encoded, prefixes, GET query merge, and fragments", () => {
  const built = buildV2ProxyUrl(proxyBase, token, "https://example.com/path?a=1#frag");
  assert.deepEqual(built, {
    ok: true,
    url: `${proxyBase}/frame/v2/${token}/https://example.com/path?a=1#frag`,
    target: "https://example.com/path?a=1#frag",
  });
  const parsed = parseV2ProxyUrl(built.url, proxyBase);
  assert.deepEqual(parsed, {
    ok: true,
    proxyBase,
    token,
    encodeTarget: false,
    popupNav: false,
    target: "https://example.com/path?a=1#frag",
    targetWithoutFragment: "https://example.com/path?a=1",
    fragment: "#frag",
  });
  const popupUrl = `${proxyBase}/frame/v2/${token}/popup/https://accounts.google.com/o/oauth2/v2/auth?client_id=abc#z`;
  const parsedPopup = parseV2ProxyUrl(popupUrl, proxyBase);
  assert.equal(parsedPopup.ok, true);
  assert.equal(parsedPopup.popupNav, true);
  assert.equal(parsedPopup.targetWithoutFragment, "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc");
  assert.equal(parsedPopup.fragment, "#z");
  const popupEnc = `${proxyBase}/frame/v2/${token}/popup/e/${encodeTargetUrl("https://accounts.google.com/signin")}?hl=en`;
  const parsedPopupEnc = parseV2ProxyUrl(popupEnc, proxyBase);
  assert.equal(parsedPopupEnc.ok, true);
  assert.equal(parsedPopupEnc.popupNav, true);
  assert.equal(parsedPopupEnc.encodeTarget, true);
  assert.equal(parsedPopupEnc.targetWithoutFragment, "https://accounts.google.com/signin?hl=en");

  const customBase = "https://embedder.example/portal";
  const builtEnc = buildV2ProxyUrl(customBase, "tok_1", "https://hidden.example/search?lang=en#top", {
    encodeTarget: true,
  });
  assert.equal(builtEnc.ok, true);
  assert.equal(builtEnc.url.includes("hidden.example"), false);
  assert.ok(builtEnc.url.endsWith("#top"));
  const parsedEnc = parseV2ProxyUrl(builtEnc.url, customBase);
  assert.equal(parsedEnc.ok, true);
  assert.equal(parsedEnc.encodeTarget, true);
  assert.equal(parsedEnc.target, "https://hidden.example/search?lang=en#top");

  // Extra GET form query appended after /e/<base64url> merges cleanly onto decoded URL.
  const formUrl = `${customBase}/frame/v2/tok_1/e/${encodeTargetUrl("https://hidden.example/search?lang=en")}?q=wormhole`;
  const parsedForm = parseV2ProxyUrl(formUrl, customBase);
  assert.equal(parsedForm.ok, true);
  assert.equal(parsedForm.targetWithoutFragment, "https://hidden.example/search?lang=en&q=wormhole");

  // Collapsed scheme slash recovery in cleartext mode.
  const collapsed = parseV2ProxyUrl(`${proxyBase}/frame/v2/${token}/https:/example.com/x`, proxyBase);
  assert.equal(collapsed.ok, true);
  assert.equal(collapsed.targetWithoutFragment, "https://example.com/x");

  // Non-v2 paths are rejected cleanly.
  assert.equal(parseV2ProxyUrl(`${proxyBase}/p/${token}/https://example.com/`, proxyBase).ok, false);
  assert.equal(parseV2ProxyUrl(`${proxyBase}/frame/index.html`, proxyBase).ok, false);
});

test("browser rewriter resolves relative, protocol-relative, dot-segment, and left-alone URLs", () => {
  const html =
    '<a href="sub/page.html"></a>' +
    '<img src="/root.png">' +
    '<img src="../up.png">' +
    '<img src="./c.png">' +
    '<a href="a/../../b.png"></a>' +
    '<a href="?x=1"></a>' +
    '<a href=""></a>' +
    '<a href="page.html#section"></a>' +
    '<a href="https://cdn.example/%2e%2e/a"></a>' +
    '<a href="https:foo?x=1#f"></a>' +
    '<script src="//cdn.example/app.js"></script>';

  const out = rewriteHtml(html, docUrl, { proxyBase, token });
  const want =
    `<a href="${v2Proxy("https://example.com/dir/sub/page.html")}"></a>` +
    `<img src="${v2Proxy("https://example.com/root.png")}">` +
    `<img src="${v2Proxy("https://example.com/up.png")}">` +
    `<img src="${v2Proxy("https://example.com/dir/c.png")}">` +
    `<a href="${v2Proxy("https://example.com/b.png")}"></a>` +
    `<a href="${v2Proxy("https://example.com/dir/page.html?x=1")}"></a>` +
    `<a href="${v2Proxy("https://example.com/dir/page.html")}"></a>` +
    `<a href="${v2Proxy("https://example.com/dir/page.html")}#section"></a>` +
    `<a href="${v2Proxy("https://cdn.example/a")}"></a>` +
    `<a href="${v2Proxy("https://example.com/dir/foo?x=1")}#f"></a>` +
    `<script src="${v2Proxy("https://cdn.example/app.js")}"></script>`;
  assert.equal(out, want);

  const unchanged =
    '<a href="#section">s</a>' +
    '<a href=" mailto:a@b.c">m</a>' +
    '<a href="javascript:alert(1)">j</a>' +
    '<a href="JavaScript:void(0)">j</a>' +
    '<a href="data:text/plain,hi">d</a>' +
    '<a href="blob:https://example.com/uuid">b</a>' +
    '<a href="ftp://example.com/a">f</a>' +
    '<a href="ws://example.com/s">w</a>';
  assert.equal(rewriteHtml(unchanged, docUrl, { proxyBase, token }), unchanged);

  const once = v2Proxy("https://cdn.example/a.png");
  assert.equal(
    rewriteHtml(`<img src="${once}">`, docUrl, { proxyBase, token }),
    `<img src="${once}">`,
  );
  assert.equal(
    rewriteHtml('<img src="https://wormhole.test/logo.png">', docUrl, { proxyBase, token }),
    '<img src="https://wormhole.test/logo.png">',
  );
  assert.equal(formatProxyUrl(proxyBase, "/frame/v2", token, once), once);
  assert.equal(resolveReference("#id", docUrl), null);
  assert.equal(rewriteUrl("data:text/plain,hi", docUrl, { proxyBase, token }), "data:text/plain,hi");
});

test("browser rewriter handles URL attributes, srcset, <base href>, meta refresh, and inline style", () => {
  const attrsHtml =
    '<link rel="stylesheet" href="site.css">' +
    '<link rel="preload" imagesrcset="icon.png 1x, icon2.png 2x">' +
    '<img src="fallback.png" srcset="small.png 480w, https://cdn.example/x.png#f 1200w">' +
    '<img srcset="data:image/gif;base64,AAAA 1x, pic.png 2x">' +
    '<form action="submit.html"><button formaction="go.html"></button></form>' +
    '<video poster="poster.png" src="movie.mp4"></video>' +
    '<audio src="sound.mp3"></audio>' +
    '<iframe src="frame.html"></iframe>' +
    '<embed src="plugin.swf">' +
    '<object data="file.swf"></object>' +
    '<area href="area.html">' +
    '<body background="bg.png">' +
    '<blockquote cite="quote.html"></blockquote>' +
    '<img xlink:href="svg-href.png">';
  const rewrittenAttrs = rewriteHtml(attrsHtml, docUrl, { proxyBase, token });
  assert.equal(
    rewrittenAttrs,
    `<link rel="stylesheet" href="${v2Proxy("https://example.com/dir/site.css")}">` +
      `<link rel="preload" imagesrcset="${v2Proxy("https://example.com/dir/icon.png")} 1x, ${v2Proxy("https://example.com/dir/icon2.png")} 2x">` +
      `<img src="${v2Proxy("https://example.com/dir/fallback.png")}" srcset="${v2Proxy("https://example.com/dir/small.png")} 480w, ${v2Proxy("https://cdn.example/x.png")}#f 1200w">` +
      `<img srcset="data:image/gif;base64,AAAA 1x, ${v2Proxy("https://example.com/dir/pic.png")} 2x">` +
      `<form action="${v2Proxy("https://example.com/dir/submit.html")}"><button formaction="${v2Proxy("https://example.com/dir/go.html")}"></button></form>` +
      `<video poster="${v2Proxy("https://example.com/dir/poster.png")}" src="${v2Proxy("https://example.com/dir/movie.mp4")}"></video>` +
      `<audio src="${v2Proxy("https://example.com/dir/sound.mp3")}"></audio>` +
      `<iframe src="${v2Proxy("https://example.com/dir/frame.html")}"></iframe>` +
      `<embed src="${v2Proxy("https://example.com/dir/plugin.swf")}">` +
      `<object data="${v2Proxy("https://example.com/dir/file.swf")}"></object>` +
      `<area href="${v2Proxy("https://example.com/dir/area.html")}">` +
      `<body background="${v2Proxy("https://example.com/dir/bg.png")}">` +
      `<blockquote cite="${v2Proxy("https://example.com/dir/quote.html")}"></blockquote>` +
      `<img xlink:href="${v2Proxy("https://example.com/dir/svg-href.png")}">`,
  );

  // <base href> applies only to subsequent elements, and only the first <base href> changes base.
  const baseHtml =
    '<img src="before.png">' +
    '<base href="https://cdn.example/assets/">' +
    '<img src="logo.png">' +
    '<base href="https://other.example/ignored/">' +
    '<img src="after-second.png">';
  assert.equal(
    rewriteHtml(baseHtml, docUrl, { proxyBase, token }),
    `<img src="${v2Proxy("https://example.com/dir/before.png")}">` +
      `<base href="${v2Proxy("https://cdn.example/assets/")}">` +
      `<img src="${v2Proxy("https://cdn.example/assets/logo.png")}">` +
      `<base href="${v2Proxy("https://other.example/ignored/")}">` +
      `<img src="${v2Proxy("https://cdn.example/assets/after-second.png")}">`,
  );

  // meta refresh
  const metaHtml =
    '<meta http-equiv="refresh" content="0; url=https://example.com/next#f">' +
    `<meta http-equiv="Refresh" content="5;URL='rel.html'">` +
    '<meta content="3" http-equiv="refresh">' +
    '<meta http-equiv="refresh" content="0; url=https://example.com/a?b=1&amp;c=2">';
  assert.equal(
    rewriteHtml(metaHtml, docUrl, { proxyBase, token }),
    `<meta http-equiv="refresh" content="0; url=${v2Proxy("https://example.com/next")}#f">` +
      `<meta http-equiv="Refresh" content="5;URL='${v2Proxy("https://example.com/dir/rel.html")}'">` +
      '<meta content="3" http-equiv="refresh">' +
      `<meta http-equiv="refresh" content="0; url=${v2Proxy("https://example.com/a?b=1&amp;c=2")}">`,
  );
});

test("browser rewriter rewrites CSS url(), @import, <style>, and inline style while leaving comments/strings alone", () => {
  const html =
    "<style>\n" +
    '@import "theme.css";\n' +
    '@import url("other.css") print;\n' +
    "@import 'data:text/css,body{}';\n" +
    "/* url(secret.png) */\n" +
    'body { background: url("bg.png"); }\n' +
    "div { background: url( 'bg2.png' ); }\n" +
    "p { background: url( icon.png ); }\n" +
    'i { background: url("https://cdn.example/x.png#f"); }\n' +
    "b { background: url(data:image/png;base64,AAAA); }\n" +
    "q { background: url(//cdn.example/y.png); }\n" +
    's { content: "url(a.png)"; background: url(b.png); }\n' +
    "</style>" +
    '<div style="background: url(inline.png)"></div>';

  const out = rewriteHtml(html, docUrl, { proxyBase, token });
  const want =
    "<style>\n" +
    `@import "${v2Proxy("https://example.com/dir/theme.css")}";\n` +
    `@import url("${v2Proxy("https://example.com/dir/other.css")}") print;\n` +
    "@import 'data:text/css,body{}';\n" +
    "/* url(secret.png) */\n" +
    `body { background: url("${v2Proxy("https://example.com/dir/bg.png")}"); }\n` +
    `div { background: url( '${v2Proxy("https://example.com/dir/bg2.png")}' ); }\n` +
    `p { background: url( ${v2Proxy("https://example.com/dir/icon.png")} ); }\n` +
    `i { background: url("${v2Proxy("https://cdn.example/x.png")}#f"); }\n` +
    "b { background: url(data:image/png;base64,AAAA); }\n" +
    `q { background: url(${v2Proxy("https://cdn.example/y.png")}); }\n` +
    `s { content: "url(a.png)"; background: url(${v2Proxy("https://example.com/dir/b.png")}); }\n` +
    "</style>" +
    `<div style="background: url(${v2Proxy("https://example.com/dir/inline.png")})"></div>`;
  assert.equal(out, want);

  const extCss = rewriteCss('@import "sub/font.css";\nbody{background:url("/img/hero.png#hash")}', "https://example.com/static/app.css", {
    proxyBase: "https://embedder.example/portal",
    token,
    encodeTarget: true,
  });
  assert.equal(extCss.includes("example.com"), false);
  const wantHero = formatProxyUrl("https://embedder.example/portal", "/frame/v2", token, "https://example.com/img/hero.png#hash", true);
  assert.ok(extCss.includes(wantHero));
});

test("browser rewriter leaves script text and event handlers unchanged and exposes rewriteScript seam", () => {
  const html =
    '<script src="app.js">var x = "https://example.com/nope.js";</script>' +
    `<script>var s = "<a href='https://example.com/nope'>";</script>` +
    `<a href="next.html" onclick="go('https://example.com/click')">go</a>` +
    `<body onload="location='https://example.com/load'">`;

  const outDefault = rewriteHtml(html, docUrl, { proxyBase, token });
  assert.equal(
    outDefault,
    `<script src="${v2Proxy("https://example.com/dir/app.js")}">var x = "https://example.com/nope.js";</script>` +
      `<script>var s = "<a href='https://example.com/nope'>";</script>` +
      `<a href="${v2Proxy("https://example.com/dir/next.html")}" onclick="go('https://example.com/click')">go</a>` +
      `<body onload="location='https://example.com/load'">`,
  );

  // Script instrumentation seam works for inline <script>, inline on* handlers, and standalone JS documents.
  const calls = [];
  const outHooked = rewriteDocument({
    body: html,
    contentType: "text/html",
    documentUrl: docUrl,
    proxyBase,
    token,
    rewriteScript: (code, meta) => {
      calls.push({ inline: meta.inline, inlineEvent: Boolean(meta.inlineEvent), baseUrl: meta.baseUrl });
      return `/*instrumented*/${code}`;
    },
  });
  assert.equal(outHooked.passthrough, false);
  assert.equal(calls.length, 4);
  assert.equal(calls.filter((c) => !c.inlineEvent).length, 2);
  assert.equal(calls.filter((c) => c.inlineEvent).length, 2);
  assert.ok(outHooked.body.includes('/*instrumented*/var x = "https://example.com/nope.js";'));
  assert.ok(outHooked.body.includes(`onclick="/*instrumented*/go('https://example.com/click')"`));

  const jsPassthrough = rewriteDocument({
    body: 'fetch("/api");',
    contentType: "application/javascript",
    documentUrl: docUrl,
    proxyBase,
    token,
  });
  assert.equal(jsPassthrough.passthrough, true);

  const jsHooked = rewriteDocument({
    body: 'fetch("/api");',
    contentType: "application/javascript; charset=utf-8",
    documentUrl: docUrl,
    proxyBase,
    token,
    rewriteScript: (code) => `/*sw-hook*/${code}`,
  });
  assert.equal(jsHooked.passthrough, false);
  assert.equal(jsHooked.body, '/*sw-hook*/fetch("/api");');
});

test("browser rewriter filters <script> by MIME type, rewrites importmap, strips SRI, neutralizes meta CSP, rewrites on* & javascript: URLs, and injects bootstrapHtml", () => {
  const html =
    "<!DOCTYPE html><html><head>" +
    '<meta http-equiv="Content-Security-Policy" content="script-src \'self\'">' +
    '<meta http-equiv="Content-Security-Policy-Report-Only" content="default-src \'none\'">' +
    '<meta name="referrer" content="origin">' +
    '<link rel="stylesheet" href="app.css" integrity="sha384-abc">' +
    '<script src="app.js" integrity="sha256-xyz"></script>' +
    '<script type="application/json">{"url":"https://example.com/data"}</script>' +
    '<script type="application/ld+json">{"@id":"https://example.com/ld"}</script>' +
    '<script type="text/template"><div>https://example.com/tpl</div></script>' +
    '<script type="text/javascript; charset=utf-8">a();</script>' +
    '<script type="module">import "./m.js";</script>' +
    '<script type="importmap">{"imports":{"lib":"/vendor/lib.js","bare":"bare-pkg"},"scopes":{"/sub/":{"x":"./x.js"}}}</script>' +
    "</head><body>" +
    '<button onclick="location=\'/clicked\'">Click</button>' +
    '<a href="javascript:location=\'/nav\'">Go</a>' +
    '<a href="JavaScript:void(0)">Noop</a>' +
    "</body></html>";

  const scriptCalls = [];
  const out = rewriteDocument({
    body: html,
    contentType: "text/html; charset=utf-8",
    documentUrl: docUrl,
    proxyBase,
    token,
    bootstrapHtml: '<script data-wormhole-config="1">/*boot*/</script>',
    rewriteScript: (code, ctx) => {
      scriptCalls.push({
        code,
        isModule: Boolean(ctx.isModule),
        inlineEvent: Boolean(ctx.inlineEvent),
      });
      return `RW(${code})`;
    },
    rewriteImportMap: (jsonText, ctx) => {
      const parsed = JSON.parse(jsonText);
      parsed.imports.lib = formatProxyUrl(ctx.proxyBase, ctx.proxyPrefix, ctx.token, "https://example.com/vendor/lib.js", ctx.encodeTarget);
      return JSON.stringify(parsed);
    },
  });

  assert.equal(out.passthrough, false);
  // bootstrapHtml injected right after <head>
  assert.ok(out.body.includes('<head><script data-wormhole-config="1">/*boot*/</script>'));
  // meta CSP & meta referrer neutralized when rewriteScript is active
  assert.equal(out.body.includes('http-equiv="Content-Security-Policy"'), false);
  assert.equal(out.body.includes('http-equiv="Content-Security-Policy-Report-Only"'), false);
  assert.equal(out.body.includes('name="referrer"'), false);
  assert.ok(out.body.includes('data-wormhole-csp-disabled="Content-Security-Policy"'));
  assert.ok(out.body.includes('data-wormhole-csp-disabled="Content-Security-Policy-Report-Only"'));
  assert.ok(out.body.includes('data-wormhole-referrer-disabled="referrer"'));
  // SRI integrity stripped from <link> and <script>
  assert.equal(out.body.includes("integrity="), false);
  assert.ok(out.body.includes(`<link rel="stylesheet" href="${v2Proxy("https://example.com/dir/app.css")}">`));
  assert.ok(out.body.includes(`<script src="${v2Proxy("https://example.com/dir/app.js")}"></script>`));
  // Non-JS script types left untouched
  assert.ok(out.body.includes('<script type="application/json">{"url":"https://example.com/data"}</script>'));
  assert.ok(out.body.includes('<script type="application/ld+json">{"@id":"https://example.com/ld"}</script>'));
  assert.ok(out.body.includes('<script type="text/template"><div>https://example.com/tpl</div></script>'));
  // JS MIME types and module rewritten with proper flags
  assert.ok(out.body.includes('<script type="text/javascript; charset=utf-8">RW(a();)</script>'));
  assert.ok(out.body.includes('<script type="module">RW(import "./m.js";)</script>'));
  // importmap rewritten via rewriteImportMap
  assert.ok(out.body.includes(v2Proxy("https://example.com/vendor/lib.js")));
  assert.ok(out.body.includes('"bare":"bare-pkg"'));
  // Inline on* handler and non-trivial javascript: URL rewritten with inlineEvent: true
  assert.ok(out.body.includes(`onclick="RW(location='/clicked')"`));
  assert.ok(out.body.includes(`href="javascript:RW(location='/nav')"`));
  // Trivial JavaScript:void(0) untouched
  assert.ok(out.body.includes('<a href="JavaScript:void(0)">Noop</a>'));

  assert.deepEqual(
    scriptCalls.map((c) => ({ isModule: c.isModule, inlineEvent: c.inlineEvent, code: c.code })),
    [
      { isModule: false, inlineEvent: false, code: "a();" },
      { isModule: true, inlineEvent: false, code: 'import "./m.js";' },
      { isModule: false, inlineEvent: true, code: "location='/clicked'" },
      { isModule: false, inlineEvent: true, code: "location='/nav'" },
    ],
  );

  // bootstrapHtml fallback insertion order when <head> is absent: <html> -> <!DOCTYPE> -> start of doc
  const noHead = rewriteHtml("<!DOCTYPE html><html><body>hi</body></html>", docUrl, {
    proxyBase,
    token,
    bootstrapHtml: "<script>boot()</script>",
  });
  assert.equal(noHead, "<!DOCTYPE html><html><script>boot()</script><body>hi</body></html>");

  const onlyDoctype = rewriteHtml("<!DOCTYPE html><p>hi</p>", docUrl, {
    proxyBase,
    token,
    bootstrapHtml: "<script>boot()</script>",
  });
  assert.equal(onlyDoctype, "<!DOCTYPE html><script>boot()</script><p>hi</p>");

  const fragment = rewriteHtml("<div>hi</div>", docUrl, {
    proxyBase,
    token,
    bootstrapHtml: "<script>boot()</script>",
  });
  assert.equal(fragment, "<script>boot()</script><div>hi</div>");
});

test("rewriteDocument handles charsets, passthrough types, XHTML CDATA, and invalid UTF-8", () => {
  assert.deepEqual(parseContentType('text/html; charset="UTF-8"'), {
    mediaType: "text/html",
    charset: "utf-8",
  });

  // Non-HTML/CSS passes through untouched.
  assert.equal(rewriteDocument({ body: new Uint8Array([0xff, 0x00]), contentType: "image/png", documentUrl: docUrl, proxyBase, token }).passthrough, true);
  assert.equal(rewriteDocument({ body: "hello", contentType: "text/plain", documentUrl: docUrl, proxyBase, token }).passthrough, true);

  // Invalid UTF-8 passes through untouched.
  assert.equal(
    rewriteDocument({
      body: new Uint8Array([0x68, 0x69, 0xff, 0x3c]),
      contentType: "text/html; charset=utf-8",
      documentUrl: docUrl,
      proxyBase,
      token,
    }).passthrough,
    true,
  );

  // Windows-1252 round-trips non-ASCII bytes.
  const win1252 = new Uint8Array([
    ...Buffer.from("<p>caf", "ascii"),
    0xe9,
    ...Buffer.from('</p><a href="a.html">x</a>', "ascii"),
  ]);
  const res1252 = rewriteDocument({
    body: win1252,
    contentType: "text/html; charset=iso-8859-1",
    documentUrl: docUrl,
    proxyBase,
    token,
  });
  assert.equal(res1252.passthrough, false);
  assert.equal(res1252.bodyBytes[6], 0xe9);
  assert.ok(Buffer.from(res1252.bodyBytes).toString("latin1").includes(v2Proxy("https://example.com/dir/a.html")));

  // UTF-16LE round-trips cleanly.
  const utf16 = Buffer.from('<a href="b.html">z</a>', "utf16le");
  const res16 = rewriteDocument({
    body: utf16,
    contentType: "text/html; charset=utf-16le",
    documentUrl: docUrl,
    proxyBase,
    token,
  });
  assert.equal(res16.passthrough, false);
  assert.equal(
    Buffer.from(res16.bodyBytes).toString("utf16le"),
    `<a href="${v2Proxy("https://example.com/dir/b.html")}">z</a>`,
  );

  // XHTML CDATA stays untouched while tags are rewritten.
  const xhtml = '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><script><![CDATA[<a href="no.html"></a>]]></script><a href="yes.html">y</a></html>';
  const resXhtml = rewriteDocument({
    body: xhtml,
    contentType: "application/xhtml+xml",
    documentUrl: docUrl,
    proxyBase,
    token,
  });
  assert.equal(resXhtml.passthrough, false);
  assert.ok(resXhtml.body.includes('<![CDATA[<a href="no.html"></a>]]>'));
  assert.ok(resXhtml.body.includes(`<a href="${v2Proxy("https://example.com/dir/yes.html")}">y</a>`));
});
