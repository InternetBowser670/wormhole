#include "rewriter.hpp"
#include "url.hpp"

#include <cstdio>
#include <string>
#include <string_view>

namespace {

int g_passed = 0;
int g_failed = 0;
std::string g_first;

void fail(const std::string& message) {
  ++g_failed;
  if (g_first.empty()) g_first = message;
  std::fputs(message.c_str(), stderr);
  std::fputc('\n', stderr);
}

void expect(bool cond, const char* expr, int line) {
  if (cond) {
    ++g_passed;
    return;
  }
  fail(std::string("line ") + std::to_string(line) + ": " + expr);
}

void expect_eq(std::string_view got, std::string_view want, int line) {
  if (got == want) {
    ++g_passed;
    return;
  }
  std::string message = "line " + std::to_string(line) + "\n  got:  " + std::string(got) +
                        "\n  want: " + std::string(want);
  const std::size_t n = got.size() < want.size() ? got.size() : want.size();
  std::size_t i = 0;
  while (i < n && got[i] == want[i]) ++i;
  message += "\n  diff at " + std::to_string(i);
  fail(message);
}

wormhole::rewriter::Input doc(std::string_view body, std::string_view type = "text/html") {
  wormhole::rewriter::Input in;
  in.body = body;
  in.content_type = type;
  in.charset = "";
  in.browse_token = "tok";
  in.public_origin = "https://wormhole.test";
  in.document_url = "https://example.com/dir/page.html";
  return in;
}

std::string proxy(std::string_view absolute) {
  return std::string("https://wormhole.test/p/tok/") + std::string(absolute);
}

}  // namespace

#define EXPECT(cond) expect(static_cast<bool>(cond), #cond, __LINE__)
#define EXPECT_EQ(got, want) expect_eq((got), (want), __LINE__)

int main() {
  using wormhole::rewriter::rewrite;

  // Brief example: fragment sits on the proxy URL, not inside the target.
  {
    const auto in = doc("<a href=\"https://cdn.example/x.png#f\">x</a>");
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    EXPECT_EQ(out.body, "<a href=\"" + proxy("https://cdn.example/x.png") + "#f\">x</a>");
  }

  // Relative, root-relative, parent, dot, query, and same-document empty URL.
  {
    const auto in = doc(
        "<a href=\"sub/page.html\"></a>"
        "<img src=\"/root.png\">"
        "<img src=\"../up.png\">"
        "<img src=\"./c.png\">"
        "<a href=\"a/../../b.png\"></a>"
        "<a href=\"?x=1\"></a>"
        "<a href=\"\"></a>"
        "<a href=\"page.html#section\"></a>");
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    const std::string want =
        "<a href=\"" + proxy("https://example.com/dir/sub/page.html") + "\"></a>"
        "<img src=\"" + proxy("https://example.com/root.png") + "\">"
        "<img src=\"" + proxy("https://example.com/up.png") + "\">"
        "<img src=\"" + proxy("https://example.com/dir/c.png") + "\">"
        "<a href=\"" + proxy("https://example.com/b.png") + "\"></a>"
        "<a href=\"" + proxy("https://example.com/dir/page.html?x=1") + "\"></a>"
        "<a href=\"" + proxy("https://example.com/dir/page.html") + "\"></a>"
        "<a href=\"" + proxy("https://example.com/dir/page.html") + "#section\"></a>";
    EXPECT_EQ(out.body, want);
  }

  // Protocol-relative takes the document scheme. http document keeps http.
  {
    const auto in = doc("<script src=\"//cdn.example/app.js\"></script>");
    const auto out = rewrite(in);
    EXPECT_EQ(out.body, "<script src=\"" + proxy("https://cdn.example/app.js") + "\"></script>");
  }
  {
    auto in = doc("<img src=\"//CDN.Example/A.png#F\">");
    in.document_url = "http://example.com/dir/page.html";
    const auto out = rewrite(in);
    EXPECT_EQ(out.body, "<img src=\"" + proxy("http://cdn.example/A.png") + "#F\">");
  }

  // Schemes and fragment-only links stay byte-for-byte, including case and spaces.
  {
    const char* html =
        "<a href=\"#section\">s</a>"
        "<a href=\" mailto:a@b.c\">m</a>"
        "<a href=\"javascript:alert(1)\">j</a>"
        "<a href=\"JavaScript:void(0)\">j</a>"
        "<a href=\"data:text/plain,hi\">d</a>"
        "<a href=\"DATA:text/plain,hi\">d</a>"
        "<a href=\"blob:https://example.com/uuid\">b</a>"
        "<a href=\"ftp://example.com/a\">f</a>"
        "<a href=\"ws://example.com/s\">w</a>";
    const auto out = rewrite(doc(html));
    EXPECT(!out.passthrough);
    EXPECT_EQ(out.body, html);
  }

  // srcset: descriptors stay, each URL is rewritten, data: is not split on commas.
  {
    const auto in = doc(
        "<img src=\"fallback.png\" srcset=\"small.png 480w, large.png 800w, "
        "https://cdn.example/x.png#f 1200w\">"
        "<img srcset=\"data:image/gif;base64,AAAA 1x, pic.png 2x\">"
        "<source srcset=\"a.png 1x, b.png 2x\">");
    const auto out = rewrite(in);
    const std::string want =
        "<img src=\"" + proxy("https://example.com/dir/fallback.png") + "\" srcset=\"" +
        proxy("https://example.com/dir/small.png") + " 480w, " +
        proxy("https://example.com/dir/large.png") + " 800w, " +
        proxy("https://cdn.example/x.png") + "#f 1200w\">"
        "<img srcset=\"data:image/gif;base64,AAAA 1x, " +
        proxy("https://example.com/dir/pic.png") + " 2x\">"
        "<source srcset=\"" + proxy("https://example.com/dir/a.png") + " 1x, " +
        proxy("https://example.com/dir/b.png") + " 2x\">";
    EXPECT_EQ(out.body, want);
  }

  // <base href> is proxied. Earlier URLs use the document; later URLs use the base.
  {
    const auto in = doc(
        "<img src=\"before.png\">"
        "<base href=\"https://cdn.example/assets/\">"
        "<img src=\"logo.png\">"
        "<a href=\"sub/page.html\">t</a>"
        "<base href=\"https://other.example/ignored/\">"
        "<img src=\"after-second.png\">");
    const auto out = rewrite(in);
    const std::string want =
        "<img src=\"" + proxy("https://example.com/dir/before.png") + "\">"
        "<base href=\"" + proxy("https://cdn.example/assets/") + "\">"
        "<img src=\"" + proxy("https://cdn.example/assets/logo.png") + "\">"
        "<a href=\"" + proxy("https://cdn.example/assets/sub/page.html") + "\">t</a>"
        "<base href=\"" + proxy("https://other.example/ignored/") + "\">"
        "<img src=\"" + proxy("https://cdn.example/assets/after-second.png") + "\">";
    EXPECT_EQ(out.body, want);
  }
  {
    const auto in = doc("<base href=\"../assets/\"><img src=\"logo.png\">");
    const auto out = rewrite(in);
    const std::string want =
        "<base href=\"" + proxy("https://example.com/assets/") + "\">"
        "<img src=\"" + proxy("https://example.com/assets/logo.png") + "\">";
    EXPECT_EQ(out.body, want);
  }

  // meta refresh, including a quoted relative URL and a refresh with no URL.
  {
    const auto in = doc(
        "<meta http-equiv=\"refresh\" content=\"0; url=https://example.com/next#f\">"
        "<meta http-equiv=\"Refresh\" content=\"5;URL='rel.html'\">"
        "<meta content=\"3\" http-equiv=\"refresh\">"
        "<meta content=\"0;url=//cdn.example/a\" http-equiv=\"refresh\">"
        "<meta http-equiv=\"refresh\" content=\"0; url=https://example.com/a?b=1&amp;c=2\">"
        "<meta property=\"og:image\" content=\"https://example.com/i.png\">");
    const auto out = rewrite(in);
    const std::string want =
        "<meta http-equiv=\"refresh\" content=\"0; url=" + proxy("https://example.com/next") + "#f\">"
        "<meta http-equiv=\"Refresh\" content=\"5;URL='" +
        proxy("https://example.com/dir/rel.html") + "'\">"
        "<meta content=\"3\" http-equiv=\"refresh\">"
        "<meta content=\"0;url=" + proxy("https://cdn.example/a") + "\" http-equiv=\"refresh\">"
        "<meta http-equiv=\"refresh\" content=\"0; url=" +
        proxy("https://example.com/a?b=1&c=2") + "\">"
        "<meta property=\"og:image\" content=\"https://example.com/i.png\">";
    // The query ampersand is escaped inside the attribute.
    std::string adjusted = want;
    const std::string raw_amp = proxy("https://example.com/a?b=1&c=2");
    const auto pos = adjusted.find(raw_amp);
    EXPECT(pos != std::string::npos);
    if (pos != std::string::npos) {
      adjusted.replace(pos, raw_amp.size(), proxy("https://example.com/a?b=1&amp;c=2"));
    }
    EXPECT_EQ(out.body, adjusted);
  }

  // CSS url() and @import inside <style>, plus a style attribute.
  {
    const char* html =
        "<style>\n"
        "@import \"theme.css\";\n"
        "@import url(\"other.css\") print;\n"
        "@import 'data:text/css,body{}';\n"
        "/* url(secret.png) */\n"
        "body { background: url(\"bg.png\"); }\n"
        "div { background: url( 'bg2.png' ); }\n"
        "p { background: url( icon.png ); }\n"
        "span { background: url(  \"spaced.png\"  ); }\n"
        "i { background: url(\"https://cdn.example/x.png#f\"); }\n"
        "b { background: url(data:image/png;base64,AAAA); }\n"
        "q { background: url(//cdn.example/y.png); }\n"
        "s { content: \"url(a.png)\"; background: url(b.png); }\n"
        "</style>"
        "<div style=\"background: url(inline.png)\"></div>";
    const auto out = rewrite(doc(html));
    const std::string want =
        std::string("<style>\n") +
        "@import \"" + proxy("https://example.com/dir/theme.css") + "\";\n"
        "@import url(\"" + proxy("https://example.com/dir/other.css") + "\") print;\n"
        "@import 'data:text/css,body{}';\n"
        "/* url(secret.png) */\n"
        "body { background: url(\"" + proxy("https://example.com/dir/bg.png") + "\"); }\n"
        "div { background: url( '" + proxy("https://example.com/dir/bg2.png") + "' ); }\n"
        "p { background: url( " + proxy("https://example.com/dir/icon.png") + " ); }\n"
        "span { background: url(  \"" + proxy("https://example.com/dir/spaced.png") + "\"  ); }\n"
        "i { background: url(\"" + proxy("https://cdn.example/x.png") + "#f\"); }\n"
        "b { background: url(data:image/png;base64,AAAA); }\n"
        "q { background: url(" + proxy("https://cdn.example/y.png") + "); }\n"
        "s { content: \"url(a.png)\"; background: url(" + proxy("https://example.com/dir/b.png") +
        "); }\n"
        "</style>"
        "<div style=\"background: url(" + proxy("https://example.com/dir/inline.png") + ")\"></div>";
    EXPECT_EQ(out.body, want);
  }

  // A stylesheet resolves relatives against its own URL, not an HTML document.
  {
    auto in = doc(
        "@import \"theme.css\";\n"
        "body { background: url(\"bg.png\"); }\n"
        ".a { background: url(data:image/png;base64,AAAA); }\n",
        "text/css");
    in.document_url = "https://example.com/static/app.css";
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    const std::string want =
        "@import \"" + proxy("https://example.com/static/theme.css") + "\";\n"
        "body { background: url(\"" + proxy("https://example.com/static/bg.png") + "\"); }\n"
        ".a { background: url(data:image/png;base64,AAAA); }\n";
    EXPECT_EQ(out.body, want);
  }

  // Script source is rewritten. Script text and event handlers are not.
  {
    const char* html =
        "<script src=\"app.js\">var x = \"https://example.com/nope.js\";</script>"
        "<script>var s = \"<a href='https://example.com/nope'>\";</script>"
        "<a href=\"next.html\" onclick=\"go('https://example.com/click')\">go</a>"
        "<body onload=\"location='https://example.com/load'\">";
    const auto out = rewrite(doc(html));
    const std::string want =
        "<script src=\"" + proxy("https://example.com/dir/app.js") +
        "\">var x = \"https://example.com/nope.js\";</script>"
        "<script>var s = \"<a href='https://example.com/nope'>\";</script>"
        "<a href=\"" + proxy("https://example.com/dir/next.html") +
        "\" onclick=\"go('https://example.com/click')\">go</a>"
        "<body onload=\"location='https://example.com/load'\">";
    EXPECT_EQ(out.body, want);
  }

  // URL attributes across the elements the proxy has to catch.
  {
    const auto in = doc(
        "<link rel=\"stylesheet\" href=\"site.css\">"
        "<link rel=\"preload\" imagesrcset=\"icon.png 1x, icon2.png 2x\">"
        "<form action=\"submit.html\"><button formaction=\"go.html\"></button></form>"
        "<video poster=\"poster.png\" src=\"movie.mp4\"></video>"
        "<audio src=\"sound.mp3\"></audio>"
        "<iframe src=\"frame.html\"></iframe>"
        "<embed src=\"plugin.swf\">"
        "<object data=\"file.swf\"></object>"
        "<area href=\"area.html\">"
        "<body background=\"bg.png\">"
        "<blockquote cite=\"quote.html\"></blockquote>"
        "<img xlink:href=\"svg-href.png\">");
    const auto out = rewrite(in);
    const std::string want =
        "<link rel=\"stylesheet\" href=\"" + proxy("https://example.com/dir/site.css") + "\">"
        "<link rel=\"preload\" imagesrcset=\"" + proxy("https://example.com/dir/icon.png") +
        " 1x, " + proxy("https://example.com/dir/icon2.png") + " 2x\">"
        "<form action=\"" + proxy("https://example.com/dir/submit.html") +
        "\"><button formaction=\"" + proxy("https://example.com/dir/go.html") +
        "\"></button></form>"
        "<video poster=\"" + proxy("https://example.com/dir/poster.png") + "\" src=\"" +
        proxy("https://example.com/dir/movie.mp4") + "\"></video>"
        "<audio src=\"" + proxy("https://example.com/dir/sound.mp3") + "\"></audio>"
        "<iframe src=\"" + proxy("https://example.com/dir/frame.html") + "\"></iframe>"
        "<embed src=\"" + proxy("https://example.com/dir/plugin.swf") + "\">"
        "<object data=\"" + proxy("https://example.com/dir/file.swf") + "\"></object>"
        "<area href=\"" + proxy("https://example.com/dir/area.html") + "\">"
        "<body background=\"" + proxy("https://example.com/dir/bg.png") + "\">"
        "<blockquote cite=\"" + proxy("https://example.com/dir/quote.html") + "\"></blockquote>"
        "<img xlink:href=\"" + proxy("https://example.com/dir/svg-href.png") + "\">";
    EXPECT_EQ(out.body, want);
  }

  // Normalization: host case, default port, dot segments, percent-encoded dots, query amp.
  {
    const auto in = doc(
        "<a href=\"http://EXAMPLE.com:80/a/../b?x=1\"></a>"
        "<a href=\"https://Example.COM:443\"></a>"
        "<a href=\"https://cdn.example/%2e%2e/a\"></a>"
        "<a href=\"https://user:pass@Example.com:8443/a/./b\"></a>"
        "<a href=\"https://example.com/search?q=1&amp;x=2\"></a>"
        "<a href='single.html'></a>"
        "<a href=bare.html></a>");
    const auto out = rewrite(in);
    const std::string want =
        "<a href=\"" + proxy("http://example.com/b?x=1") + "\"></a>"
        "<a href=\"" + proxy("https://example.com/") + "\"></a>"
        "<a href=\"" + proxy("https://cdn.example/a") + "\"></a>"
        "<a href=\"" + proxy("https://user:pass@example.com:8443/a/b") + "\"></a>"
        "<a href=\"" + proxy("https://example.com/search?q=1&amp;x=2") + "\"></a>"
        "<a href='" + proxy("https://example.com/dir/single.html") + "'></a>"
        "<a href=" + proxy("https://example.com/dir/bare.html") + "></a>";
    EXPECT_EQ(out.body, want);
  }

  // Comments are not rewritten. XHTML is. A query-bearing document URL is the base.
  {
    const auto in = doc("<!-- <a href=\"https://example.com/secret\"></a> --><a href=\"real.html\">r</a>");
    const auto out = rewrite(in);
    EXPECT_EQ(out.body,
              "<!-- <a href=\"https://example.com/secret\"></a> --><a href=\"" +
                  proxy("https://example.com/dir/real.html") + "\">r</a>");
  }
  {
    auto in = doc(
        "<?xml version=\"1.0\"?>"
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body>"
        "<a href=\"next.html\">n</a><img src=\"a.png\" />"
        "</body></html>",
        "application/xhtml+xml");
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    EXPECT_EQ(out.body,
              "<?xml version=\"1.0\"?>"
              "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body>"
              "<a href=\"" +
                  proxy("https://example.com/dir/next.html") + "\">n</a><img src=\"" +
                  proxy("https://example.com/dir/a.png") + "\" />"
                  "</body></html>");
  }
  {
    auto in = doc("<a href=\"\"></a><a href=\"#f\"></a><a href=\"?x=1#f\"></a>");
    in.document_url = "https://example.com/dir/page.html?q=9#s";
    const auto out = rewrite(in);
    EXPECT_EQ(out.body,
              "<a href=\"" + proxy("https://example.com/dir/page.html?q=9") + "\"></a>"
              "<a href=\"#f\"></a>"
              "<a href=\"" + proxy("https://example.com/dir/page.html?x=1") + "#f\"></a>");
  }

  // Non-HTML/CSS is passthrough, including bytes that are not UTF-8.
  {
    std::string png = "<a href=\"x\">";
    png.push_back(static_cast<char>(0xFF));
    auto in = doc(png, "image/png");
    const auto out = rewrite(in);
    EXPECT(out.passthrough);
  }
  {
    const auto out = rewrite(doc("hello", "text/plain"));
    EXPECT(out.passthrough);
  }
  {
    const auto out = rewrite(doc("var x = 1;", "application/javascript"));
    EXPECT(out.passthrough);
  }
  {
    const auto out = rewrite(doc("<a href=\"a.html\">", ""));
    EXPECT(out.passthrough);
  }
  {
    auto in = doc("<a href=\"a.html\">");
    in.charset = "x-unknown";
    const auto out = rewrite(in);
    EXPECT(out.passthrough);
  }

  // Invalid UTF-8 passes through. Valid UTF-8 is rewritten and preserved.
  {
    std::string body = "hi";
    body.push_back(static_cast<char>(0xFF));
    body += "<a href=\"a.html\">";
    const auto out = rewrite(doc(body));
    EXPECT(out.passthrough);
  }
  {
    std::string body = "<p>";
    body.push_back(static_cast<char>(0xC3));
    body.push_back(static_cast<char>(0xA9));
    body += "</p><a href=\"a.html\">x</a>";
    const auto out = rewrite(doc(body));
    EXPECT(!out.passthrough);
    EXPECT_EQ(out.body, std::string("<p>\xC3\xA9</p><a href=\"") +
                            proxy("https://example.com/dir/a.html") + "\">x</a>");
  }
  {
    std::string body = "<a href=\"a.html\">";
    body.push_back(static_cast<char>(0xC0));
    body.push_back(static_cast<char>(0xAF));
    auto in = doc(body);
    in.charset = "utf-8";
    const auto out = rewrite(in);
    EXPECT(out.passthrough);
  }
  {
    std::string body = "x";
    body.push_back(static_cast<char>(0xE2));
    body.push_back(static_cast<char>(0x82));
    auto in = doc(body);
    in.charset = "UTF-8";
    const auto out = rewrite(in);
    EXPECT(out.passthrough);
  }

  // windows-1252 / iso-8859-1 round-trips bytes that are not rewritten.
  {
    std::string body = "<p>caf";
    body.push_back(static_cast<char>(0xE9));
    body += "</p><a href=\"a.html\">x</a>";
    auto in = doc(body);
    in.charset = "iso-8859-1";
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    std::string want = "<p>caf";
    want.push_back(static_cast<char>(0xE9));
    want += "</p><a href=\"" + proxy("https://example.com/dir/a.html") + "\">x</a>";
    EXPECT_EQ(out.body, want);
  }
  {
    std::string body = "<a href=\"a.html\">";
    body.push_back(static_cast<char>(0x80));
    body += "</a>";
    auto in = doc(body);
    in.charset = "windows-1252";
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    EXPECT(out.body.size() == body.size() - std::string("a.html").size() +
                                   proxy("https://example.com/dir/a.html").size());
    EXPECT(static_cast<unsigned char>(out.body.back()) == '>');
    EXPECT(out.body.find(static_cast<char>(0x80)) != std::string::npos);
  }

  // UTF-16LE body is decoded, rewritten, and encoded back.
  {
    const std::string utf8 = "<a href=\"b.html\">z</a>";
    std::string utf16;
    for (unsigned char c : utf8) {
      utf16.push_back(static_cast<char>(c));
      utf16.push_back('\0');
    }
    auto in = doc(utf16);
    in.charset = "utf-16le";
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    const std::string want8 = "<a href=\"" + proxy("https://example.com/dir/b.html") + "\">z</a>";
    std::string want16;
    for (unsigned char c : want8) {
      want16.push_back(static_cast<char>(c));
      want16.push_back('\0');
    }
    EXPECT_EQ(out.body, want16);
  }

  // Empty HTML is a successful rewrite, not a passthrough.
  {
    const auto out = rewrite(doc(""));
    EXPECT(!out.passthrough);
    EXPECT(out.body.empty());
  }

  // Truncated markup does not throw and still rewrites the URL it can see.
  {
    const auto out = rewrite(doc("<a href=\"foo\""));
    EXPECT(!out.passthrough);
    EXPECT_EQ(out.body, "<a href=\"" + proxy("https://example.com/dir/foo") + "\"");
  }

  // Same-scheme reference without "//" resolves against the document.
  {
    const auto out = rewrite(doc("<a href=\"https:foo?x=1#f\"></a>"));
    EXPECT_EQ(out.body, "<a href=\"" + proxy("https://example.com/dir/foo?x=1") + "#f\"></a>");
  }

  // A second rewrite of an already proxied URL stays one hop, and the proxy's own origin is not tunneled.
  {
    const std::string once = proxy("https://cdn.example/a.png");
    const auto nested = rewrite(doc("<img src=\"" + once + "\">"));
    EXPECT_EQ(nested.body, "<img src=\"" + once + "\">");
    const auto self = rewrite(doc("<img src=\"https://wormhole.test/logo.png\">"));
    EXPECT_EQ(self.body, "<img src=\"https://wormhole.test/logo.png\">");
  }

  // Custom-domain base (origin + neutral prefix) and encoded target-URL path segments.
  {
    using wormhole::rewriter::decode_proxy_target;
    using wormhole::rewriter::decode_target_url;
    using wormhole::rewriter::encode_target_url;
    using wormhole::rewriter::format_proxy_url;

    const std::string target = "https://secret-site.example/path?a=1&b=two";
    const std::string enc = encode_target_url(target);
    EXPECT(enc.find("secret-site") == std::string::npos);
    EXPECT(enc.find('=') == std::string::npos);
    EXPECT(enc.find('+') == std::string::npos);
    EXPECT(enc.find('/') == std::string::npos);
    const auto dec = decode_target_url(enc);
    EXPECT(dec.has_value());
    if (dec) EXPECT_EQ(*dec, target);

    // Malformed base64url inputs are rejected.
    EXPECT(!decode_target_url("").has_value());
    EXPECT(!decode_target_url("a").has_value());
    EXPECT(!decode_target_url("abc$").has_value());
    EXPECT(!decode_proxy_target("e/!!!bad!!!").has_value());

    // Extra GET form query appended after encoded segment merges cleanly onto decoded URL.
    const auto merged1 = decode_proxy_target("e/" + encode_target_url("https://example.com/search") + "?q=wormhole");
    EXPECT(merged1.has_value());
    if (merged1) EXPECT_EQ(*merged1, "https://example.com/search?q=wormhole");

    const auto merged2 =
        decode_proxy_target("e/" + encode_target_url("https://example.com/search?lang=en") + "?q=wormhole");
    EXPECT(merged2.has_value());
    if (merged2) EXPECT_EQ(*merged2, "https://example.com/search?lang=en&q=wormhole");

    // Standard cleartext target restores reverse-proxy-collapsed scheme slash.
    const auto collapsed = decode_proxy_target("https:/example.com/x");
    EXPECT(collapsed.has_value());
    if (collapsed) EXPECT_EQ(*collapsed, "https://example.com/x");

    // HTML rewrite under custom path-rewrite base with encoded targets preserves fragments outside base64url
    // and leaves zero cleartext target hostnames in the rewritten URLs.
    auto in = doc(
        "<base href=\"https://cdn.hidden.example/assets/\">"
        "<a href=\"/page?x=1#top\">go</a>"
        "<img src=\"pic.png\" srcset=\"a.png 1x, b.png 2x\">"
        "<meta http-equiv=\"refresh\" content=\"0; url=https://other.hidden.example/next#f\">"
        "<style>.bg{background:url(bg.png)}@import 'theme.css';</style>");
    in.public_origin = "https://embedder.example/portal";
    in.encode_target = true;
    const auto out = rewrite(in);
    EXPECT(!out.passthrough);
    EXPECT(out.body.find("hidden.example") == std::string::npos);
    const std::string want_link =
        format_proxy_url("https://embedder.example/portal", "/p", "tok", "https://cdn.hidden.example/page?x=1#top", true);
    EXPECT(out.body.find("href=\"" + want_link + "\"") != std::string::npos);
    const std::string want_css =
        format_proxy_url("https://embedder.example/portal", "/p", "tok", "https://cdn.hidden.example/assets/bg.png", true);
    EXPECT(out.body.find(want_css) != std::string::npos);

    // External CSS rewrite under custom base with encoded targets.
    auto css_in = doc("body{background:url('/img/hero.png#hash')}@import \"sub/font.css\";", "text/css");
    css_in.public_origin = "https://embedder.example/portal";
    css_in.encode_target = true;
    const auto css_out = rewrite(css_in);
    EXPECT(!css_out.passthrough);
    EXPECT(css_out.body.find("example.com") == std::string::npos);
    const std::string want_hero =
        format_proxy_url("https://embedder.example/portal", "/p", "tok", "https://example.com/img/hero.png#hash", true);
    EXPECT(css_out.body.find(want_hero) != std::string::npos);
  }

  if (g_failed != 0) {
    std::printf("failed %d, first: %s\n", g_failed, g_first.c_str());
    return 1;
  }
  std::printf("passed %d\n", g_passed);
  return 0;
}
