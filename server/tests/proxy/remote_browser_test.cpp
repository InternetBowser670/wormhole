#include "proxy/remote_browser.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace wormhole::proxy;

int g_failed = 0;

void expect(bool cond, const char* name) {
  if (!cond) {
    std::cerr << "FAIL: " << name << "\n";
    ++g_failed;
  }
}

}  // namespace

int main() {
  // 1. Route parsing (/r/<token>/ws and /r/<token>/capabilities).
  {
    std::string tok;
    expect(parse_remote_ws_target("/r/abc123/ws", tok) && tok == "abc123", "ws path basic");
    expect(parse_remote_ws_target("/r/tok%2F1/ws?foo=bar&x=1", tok) && tok == "tok/1",
           "ws path percent-decoded and ignores query");
    expect(!parse_remote_ws_target("/r//ws", tok), "ws rejects empty token");
    expect(!parse_remote_ws_target("/r/abc/ws/extra", tok), "ws rejects extra path");
    expect(!parse_remote_ws_target("/r/abc/capabilities", tok), "ws rejects capabilities suffix");
    expect(!parse_remote_ws_target("/t/abc/ws", tok), "ws rejects /t/ prefix");
    expect(!parse_remote_ws_target("/r/abc%ZZ/ws", tok), "ws rejects invalid percent encoding");
    expect(!parse_remote_ws_target("/r/abc%0a/ws", tok), "ws rejects control chars");

    expect(parse_remote_capabilities_target("/r/sess_1/capabilities", tok) && tok == "sess_1",
           "capabilities path basic");
    expect(parse_remote_capabilities_target("/r/tok%201/capabilities?v=1", tok) && tok == "tok 1",
           "capabilities path percent-decoded and ignores query");
    expect(!parse_remote_capabilities_target("/r//capabilities", tok),
           "capabilities rejects empty token");
    expect(!parse_remote_capabilities_target("/r/abc/capabilities/extra", tok),
           "capabilities rejects extra path");
    expect(!parse_remote_capabilities_target("/r/abc/ws", tok), "capabilities rejects ws suffix");
    expect(!parse_remote_capabilities_target("/p/abc/capabilities", tok),
           "capabilities rejects /p/ prefix");
  }

  // 2. Binary frame encode/decode (12-byte big-endian WH\x01 header + payload).
  {
    const std::string payload = std::string("\xff\xd8\xff\xe0\x00\x10JFIF", 10);
    const std::string pkt =
        encode_remote_frame(RemoteFrameFormat::Jpeg, 0x12345678u, 1920u, 1080u, payload);
    expect(pkt.size() == 12u + payload.size(), "frame packet length");
    expect(pkt[0] == 'W' && pkt[1] == 'H' && static_cast<std::uint8_t>(pkt[2]) == 0x01u &&
               static_cast<std::uint8_t>(pkt[3]) == 1u,
           "frame magic, version, format");
    expect(static_cast<std::uint8_t>(pkt[4]) == 0x12u &&
               static_cast<std::uint8_t>(pkt[5]) == 0x34u &&
               static_cast<std::uint8_t>(pkt[6]) == 0x56u &&
               static_cast<std::uint8_t>(pkt[7]) == 0x78u,
           "frame_id big-endian");
    expect(static_cast<std::uint8_t>(pkt[8]) == 0x07u &&
               static_cast<std::uint8_t>(pkt[9]) == 0x80u &&
               static_cast<std::uint8_t>(pkt[10]) == 0x04u &&
               static_cast<std::uint8_t>(pkt[11]) == 0x38u,
           "width/height big-endian");

    RemoteFrameHeader hdr;
    std::string_view decoded_payload;
    expect(decode_remote_frame(pkt, hdr, decoded_payload) &&
               hdr.format == RemoteFrameFormat::Jpeg && hdr.frame_id == 0x12345678u &&
               hdr.width == 1920u && hdr.height == 1080u && decoded_payload == payload,
           "decode jpeg frame round-trip");

    const std::string png_pkt =
        encode_remote_frame(RemoteFrameHeader{RemoteFrameFormat::Png, 42u, 800u, 600u}, "PNGDATA");
    expect(decode_remote_frame(png_pkt, hdr, decoded_payload) &&
               hdr.format == RemoteFrameFormat::Png && hdr.frame_id == 42u &&
               hdr.width == 800u && hdr.height == 600u && decoded_payload == "PNGDATA",
           "decode png frame overload round-trip");

    const std::string webp_pkt =
        encode_remote_frame(RemoteFrameFormat::Webp, 0u, 320u, 240u, "");
    expect(decode_remote_frame(webp_pkt, hdr, decoded_payload) &&
               hdr.format == RemoteFrameFormat::Webp && hdr.frame_id == 0u &&
               hdr.width == 320u && hdr.height == 240u && decoded_payload.empty(),
           "decode empty webp frame");

    expect(!decode_remote_frame(pkt.substr(0, 11), hdr, decoded_payload), "short packet rejected");

    std::string bad_magic = pkt;
    bad_magic[0] = 'X';
    expect(!decode_remote_frame(bad_magic, hdr, decoded_payload), "bad magic rejected");

    std::string bad_ver = pkt;
    bad_ver[2] = 0x02;
    expect(!decode_remote_frame(bad_ver, hdr, decoded_payload), "bad version rejected");

    std::string bad_fmt = pkt;
    bad_fmt[3] = 0x04;
    expect(!decode_remote_frame(bad_fmt, hdr, decoded_payload), "bad format 4 rejected");
    bad_fmt[3] = 0x00;
    expect(!decode_remote_frame(bad_fmt, hdr, decoded_payload), "bad format 0 rejected");
  }

  // 3. Cookie sanitization & Google cookie isolation.
  {
    RemoteCookie c;
    c.name = " sid ";
    c.value = "val123";
    c.domain = " .Example.COM. ";
    c.path = "";
    c.secure = true;
    c.http_only = true;
    c.same_site = "lax";
    c.expires_epoch_s = 2000;

    RemoteCookie clean;
    expect(sanitize_remote_cookie(c, clean, 1000) && clean.name == "sid" &&
               clean.value == "val123" && clean.domain == ".example.com" && clean.path == "/" &&
               clean.secure && clean.http_only && clean.same_site == "Lax" &&
               clean.expires_epoch_s == 2000,
           "sanitize valid domain cookie");

    // Expired cookie rejected when now_epoch_s >= expires_epoch_s.
    expect(!sanitize_remote_cookie(c, clean, 2000), "expired cookie rejected");

    // Session cookie (<= 0) normalized to 0 and kept regardless of now.
    RemoteCookie sess = c;
    sess.expires_epoch_s = -1;
    expect(sanitize_remote_cookie(sess, clean, 2000) && clean.expires_epoch_s == 0,
           "negative expires treated as session cookie");

    // SameSite normalization.
    RemoteCookie ss = c;
    ss.same_site = "STRICT";
    expect(sanitize_remote_cookie(ss, clean, 1000) && clean.same_site == "Strict",
           "sameSite Strict");
    ss.same_site = "None";
    expect(sanitize_remote_cookie(ss, clean, 1000) && clean.same_site == "None", "sameSite None");
    ss.same_site = "invalid";
    expect(sanitize_remote_cookie(ss, clean, 1000) && clean.same_site.empty(),
           "invalid sameSite cleared");

    // Invalid names, values, domains, paths, and RFC 6265bis prefixes.
    RemoteCookie bad = c;
    bad.name = "bad=name";
    expect(!sanitize_remote_cookie(bad, clean), "equals in name rejected");
    bad = c;
    bad.name = "";
    expect(!sanitize_remote_cookie(bad, clean), "empty name rejected");
    bad = c;
    bad.value = "bad\nval";
    expect(!sanitize_remote_cookie(bad, clean), "newline in value rejected");
    bad = c;
    bad.domain = "..example.com";
    expect(!sanitize_remote_cookie(bad, clean), "double dot domain rejected");
    bad = c;
    bad.domain = "example.com:443";
    expect(!sanitize_remote_cookie(bad, clean), "port in domain rejected");
    bad = c;
    bad.path = "relative";
    expect(!sanitize_remote_cookie(bad, clean), "relative path rejected");
    bad = c;
    bad.name = "__Secure-tok";
    bad.secure = false;
    expect(!sanitize_remote_cookie(bad, clean), "__Secure- requires secure");
    bad = c;
    bad.name = "__Host-tok";
    bad.domain = ".example.com";
    expect(!sanitize_remote_cookie(bad, clean), "__Host- forbids leading dot domain");
    bad.domain = "example.com";
    bad.path = "/sub";
    expect(!sanitize_remote_cookie(bad, clean), "__Host- requires root path");
    bad.path = "/";
    expect(sanitize_remote_cookie(bad, clean), "__Host- valid host-only root secure");

    // Hydration vs export filtering.
    std::vector<RemoteCookie> batch = {
        RemoteCookie{"state", "v1", "app.example.com", "/", true, false, "Lax", 2000},
        RemoteCookie{"state", "v2", "app.example.com", "/", true, false, "Lax", 2000},  // dedup latest
        RemoteCookie{"SID", "secret", ".google.com", "/", true, true, "None", 2000},
        RemoteCookie{"LSID", "secret2", "accounts.google.com", "/", true, true, "None", 2000},
        RemoteCookie{"GAPS", "secret3", "accounts.youtube.com", "/", true, true, "Lax", 2000},
        RemoteCookie{"gh_sess", "ok", ".github.com", "/", true, true, "Lax", 2000},
        RemoteCookie{"expired", "old", "github.com", "/", false, false, "", 500},
    };
    const auto hydrated = sanitize_cookies_for_hydration(batch, 1000, 10);
    expect(hydrated.size() == 5, "hydration deduplicates and drops expired");
    expect(hydrated[0].name == "state" && hydrated[0].value == "v2",
           "hydration keeps latest duplicate");

    const auto exported = sanitize_cookies_for_export(batch, 1000, 10);
    expect(exported.size() == 2, "export keeps only non-Google cookies");
    expect(exported[0].domain == "app.example.com" && exported[0].value == "v2",
           "export retains app.example.com");
    expect(exported[1].domain == ".github.com" && exported[1].name == "gh_sess",
           "export retains .github.com");

    const auto exported_for_app =
        sanitize_cookies_for_export_for_target(batch, "https://app.example.com/callback", 1000, 10);
    expect(exported_for_app.size() == 2, "non-Google target strips Google cookies");

    const auto exported_for_google =
        sanitize_cookies_for_export_for_target(batch, "https://www.google.com/search?q=hi", 1000, 10);
    expect(exported_for_google.size() == 3,
           "Google target preserves .google.com session cookies while stripping accounts.* login cookies");
    expect(exported_for_google[1].domain == ".google.com" && exported_for_google[1].name == "SID",
           "Google target retains .google.com SID cookie");
  }

  // 4. Google cookie domain classifier & origin stay/handoff matching.
  {
    expect(is_google_auth_or_app_cookie_domain("accounts.google.com"), "accounts.google.com");
    expect(is_google_auth_or_app_cookie_domain(".google.com"), ".google.com");
    expect(is_google_auth_or_app_cookie_domain("google.com"), "google.com");
    expect(is_google_auth_or_app_cookie_domain("mail.google.com"), "mail.google.com");
    expect(is_google_auth_or_app_cookie_domain(".accounts.google.co.uk"), ".accounts.google.co.uk");
    expect(is_google_auth_or_app_cookie_domain("google.com.au"), "google.com.au");
    expect(is_google_auth_or_app_cookie_domain("googleapis.com"), "googleapis.com");
    expect(is_google_auth_or_app_cookie_domain(".gstatic.com"), ".gstatic.com");
    expect(is_google_auth_or_app_cookie_domain("lh3.googleusercontent.com"), "googleusercontent.com");
    expect(is_google_auth_or_app_cookie_domain("accounts.youtube.com"), "accounts.youtube.com");

    expect(!is_google_auth_or_app_cookie_domain("github.com"), "github.com not google");
    expect(!is_google_auth_or_app_cookie_domain(".notion.so"), ".notion.so not google");
    expect(!is_google_auth_or_app_cookie_domain("notgoogle.com"), "notgoogle.com not google");
    expect(!is_google_auth_or_app_cookie_domain("google.evil.example"),
           "google.evil.example not google");
    expect(!is_google_auth_or_app_cookie_domain(""), "empty domain not google");

    const std::vector<std::string> stay = {
        "accounts.google.com", "myaccount.google.com", "mail.google.com",
        "drive.google.com",    "docs.google.com",      "calendar.google.com",
    };
    expect(is_remote_stay_host("ACCOUNTS.GOOGLE.COM", stay), "stay host case-insensitive");
    expect(is_remote_stay_host("mail.google.com:443", stay), "stay host strips port");
    expect(is_remote_stay_host("docs.google.com.", stay), "stay host strips trailing dot");
    expect(!is_remote_stay_host("www.google.com", stay), "www.google.com not in default stay");
    expect(!is_remote_stay_host("github.com", stay), "github.com not in stay");

    const std::vector<std::string> wildcard_stay = {"*.google.com", "https://login.example.com:8443"};
    expect(is_remote_stay_host("accounts.google.com", wildcard_stay), "wildcard matches sub");
    expect(is_remote_stay_host("google.com", wildcard_stay), "wildcard matches apex");
    expect(is_remote_stay_host("login.example.com", wildcard_stay), "origin entry normalized");
    expect(!is_remote_stay_host("badgoogle.com", wildcard_stay), "wildcard boundary safe");

    expect(!should_handoff_to_v2("https://accounts.google.com/v3/signin", stay),
           "stay on accounts.google.com");
    expect(!should_handoff_to_v2("https://mail.google.com/mail/u/0/#inbox", stay),
           "stay on mail.google.com");
    expect(!should_handoff_to_v2("about:blank", stay), "do not handoff about:blank");
    expect(!should_handoff_to_v2("chrome-error://chromewebdata/", stay),
           "do not handoff chrome-error:");
    expect(!should_handoff_to_v2("chrome://settings", stay), "do not handoff chrome://");
    expect(!should_handoff_to_v2("data:text/html,ok", stay), "do not handoff data:");
    expect(!should_handoff_to_v2("javascript:void(0)", stay), "do not handoff javascript:");
    expect(!should_handoff_to_v2("", stay), "do not handoff empty");
    expect(should_handoff_to_v2("https://github.com/login/oauth/callback?code=abc", stay),
           "handoff github oauth callback");
    expect(should_handoff_to_v2("http://app.example.com:8080/home#done", stay),
           "handoff http app url with port and fragment");
    expect(should_handoff_to_v2("https://user@app.example.com/ok", stay),
           "handoff url with userinfo");
  }

  if (g_failed != 0) {
    std::cerr << g_failed << " remote_browser_test checks failed\n";
    return 1;
  }
  std::cout << "remote_browser_test: PASS\n";
  return 0;
}
