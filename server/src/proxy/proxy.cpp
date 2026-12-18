#include "proxy.hpp"

#include "guard/guard.hpp"
#include "proxy/custom_domain.hpp"
#include "proxy/remote_browser.hpp"
#include "proxy/tunnel.hpp"
#include "rewriter/rewriter.hpp"
#include "rewriter/url.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <optional>
#include <utility>

namespace wormhole::proxy {
namespace {

bool ascii_iequal(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

bool ascii_istarts_with(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) return false;
  return ascii_iequal(text.substr(0, prefix.size()), prefix);
}

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::string upper_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'a' && c <= 'z') ch = static_cast<char>(c - 'a' + 'A');
  }
  return out;
}

bool is_trial_blocked_media_type(std::string_view type) {
  return type.rfind("video/", 0) == 0 || type.rfind("audio/", 0) == 0;
}

bool is_blocked_free_demo_type(std::string_view type) {
  if (type.rfind("video/", 0) == 0 || type.rfind("audio/", 0) == 0) return true;
  if (type.rfind("application/vnd.", 0) == 0) return true;
  return type == "application/octet-stream" ||
         type == "application/pdf" ||
         type == "application/zip" ||
         type == "application/gzip" ||
         type == "application/x-gzip" ||
         type == "application/x-tar" ||
         type == "application/x-7z-compressed" ||
         type == "application/x-rar-compressed" ||
         type == "application/wasm" ||
         type == "application/x-msdownload" ||
         type == "application/x-executable";
}

std::string html_escape(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char ch : text) {
    switch (ch) {
      case '&':
        out += "&amp;";
        break;
      case '<':
        out += "&lt;";
        break;
      case '>':
        out += "&gt;";
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
  return out;
}

Response page(int status, std::string_view text) {
  Response response;
  response.status = status;
  response.body =
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      "<meta name=\"color-scheme\" content=\"light dark\">"
      "<title>Wormhole</title>"
      "<style>"
      ":root{color-scheme:light dark;--bg:#f3ecdf;--card:#fffaf3;--ink:#1c1612;--muted:#52473d;--line:#d4c8b6;--accent:#9a3412;--tint:#f7e6da}"
      "@media(prefers-color-scheme:dark){:root{--bg:#14110e;--card:#1c1814;--ink:#f5eee3;--muted:#c5b8a6;--line:#342c25;--accent:#e8894f;--tint:#261b14}}"
      "*{box-sizing:border-box}"
      "body{margin:0;min-block-size:100dvh;display:grid;place-items:center;padding:1.5rem;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,-apple-system,\"Segoe UI\",sans-serif;-webkit-font-smoothing:antialiased}"
      "main{inline-size:min(100%,30rem);padding:1.5rem 1.75rem;border:1px solid var(--line);border-radius:.75rem;background:var(--card)}"
      ".code{display:inline-block;margin:0 0 .65rem;padding:.15rem .55rem;border-radius:999px;background:var(--tint);color:var(--accent);font:700 .76rem/1.3 ui-monospace,monospace;letter-spacing:.06em}"
      "h1{margin:0 0 .45rem;font:600 1.4rem/1.2 \"Iowan Old Style\",Palatino,Georgia,serif;letter-spacing:-.02em}"
      "p{margin:0;color:var(--muted)}"
      "</style></head><body><main>"
      "<span class=\"code\">HTTP " +
      std::to_string(status) +
      "</span><h1>Wormhole</h1><p>";
  response.body += html_escape(text);
  response.body += "</p></main></body></html>";
  return response;
}

std::string_view header_value_view(const Headers& headers, std::string_view name) {
  for (const auto& header : headers) {
    if (ascii_iequal(header.first, name)) return header.second;
  }
  return {};
}

std::string_view without_fragment_view(std::string_view url) {
  const auto hash = url.find('#');
  if (hash == std::string_view::npos) return url;
  return url.substr(0, hash);
}

bool http_scheme(std::string_view url) {
  return ascii_istarts_with(url, "http://") || ascii_istarts_with(url, "https://");
}

bool allowed(const Settings& settings, std::string_view url) {
  const std::string_view bare = without_fragment_view(url);
  for (const std::string& rule : settings.allow) {
    if (bare == rule || url == rule) return true;
    if (bare.size() > rule.size() && bare.compare(0, rule.size(), rule) == 0) {
      const char next = bare[rule.size()];
      if (rule.back() == '/' || next == '/' || next == '?' || next == '#') return true;
    }
  }
  return false;
}

struct UrlParts {
  std::string scheme;
  std::string host;
  int port = 0;
  std::string path;
};

bool split_url(std::string_view url, UrlParts& out) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos || mark == 0) return false;
  out.scheme = lower_copy(url.substr(0, mark));
  std::string_view rest = url.substr(mark + 3);
  const auto delim = rest.find_first_of("/?#");
  const std::string_view hostport = delim == std::string_view::npos ? rest : rest.substr(0, delim);
  if (delim == std::string_view::npos || rest[delim] == '#') {
    out.path = "/";
  } else if (rest[delim] == '?') {
    out.path = "/" + std::string(rest.substr(delim));
  } else {
    out.path = std::string(rest.substr(delim));
  }
  const auto hash = out.path.find('#');
  if (hash != std::string::npos) out.path.resize(hash);
  if (hostport.empty()) return false;
  const auto colon = hostport.rfind(':');
  if (colon != std::string_view::npos && hostport.find(':') == colon) {
    out.host = std::string(hostport.substr(0, colon));
    const std::string_view port_sv = hostport.substr(colon + 1);
    int p = 0;
    const auto fc = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p, 10);
    if (port_sv.empty() || fc.ec != std::errc{} || fc.ptr != port_sv.data() + port_sv.size()) {
      return false;
    }
    out.port = p;
  } else {
    out.host = std::string(hostport);
    out.port = out.scheme == "https" ? 443 : 80;
  }
  return !out.host.empty() && out.port > 0 && out.port < 65536;
}

std::string media_type(std::string_view content_type) {
  const auto semi = content_type.find(';');
  std::string type = lower_copy(semi == std::string_view::npos ? content_type : content_type.substr(0, semi));
  while (!type.empty() && std::isspace(static_cast<unsigned char>(type.front()))) type.erase(type.begin());
  while (!type.empty() && std::isspace(static_cast<unsigned char>(type.back()))) type.pop_back();
  return type;
}

std::string charset_of(std::string_view content_type) {
  const std::string lower = lower_copy(content_type);
  const auto pos = lower.find("charset=");
  if (pos == std::string::npos) return {};
  std::string value = lower.substr(pos + 8);
  const auto semi = value.find(';');
  if (semi != std::string::npos) value.resize(semi);
  if (!value.empty() && (value.front() == '"' || value.front() == '\'')) value.erase(value.begin());
  if (!value.empty() && (value.back() == '"' || value.back() == '\'')) value.pop_back();
  return value;
}

std::string proxy_url(std::string_view public_base, std::string_view token, std::string_view absolute,
                      bool encode_target = false) {
  return rewriter::format_proxy_url(public_base, "/p", token, absolute, encode_target);
}

std::string resolve_location_with_parts(std::string_view base, const UrlParts* pre_parsed,
                                        std::string_view location) {
  while (!location.empty() && std::isspace(static_cast<unsigned char>(location.front()))) location.remove_prefix(1);
  while (!location.empty() && std::isspace(static_cast<unsigned char>(location.back()))) location.remove_suffix(1);
  const auto scheme_end = location.find("://");
  const auto delim = location.find_first_of("/?#");
  if (scheme_end != std::string_view::npos && (delim == std::string_view::npos || scheme_end < delim)) {
    return std::string(location);
  }
  UrlParts local_parts;
  const UrlParts* parts = pre_parsed;
  if (parts == nullptr) {
    if (!split_url(base, local_parts)) return std::string(location);
    parts = &local_parts;
  }
  if (location.rfind("//", 0) == 0) {
    return parts->scheme + ":" + std::string(location);
  }
  const bool default_port = (parts->scheme == "http" && parts->port == 80) ||
                            (parts->scheme == "https" && parts->port == 443);
  const std::string port_suffix = default_port ? std::string() : ":" + std::to_string(parts->port);
  if (!location.empty() && location.front() == '/') {
    return parts->scheme + "://" + parts->host + port_suffix + std::string(location);
  }
  const auto qpos = parts->path.find('?');
  const std::string_view path_only =
      qpos == std::string_view::npos ? std::string_view(parts->path) : std::string_view(parts->path).substr(0, qpos);
  if (!location.empty() && location.front() == '?') {
    return parts->scheme + "://" + parts->host + port_suffix + std::string(path_only) + std::string(location);
  }
  const auto slash = path_only.rfind('/');
  const std::string dir = slash == std::string_view::npos ? "/" : std::string(path_only.substr(0, slash + 1));
  return parts->scheme + "://" + parts->host + port_suffix + dir + std::string(location);
}

int hex_nibble(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

std::string percent_decode_url_param(std::string_view in) {
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '%' && i + 2 < in.size()) {
      const int hi = hex_nibble(in[i + 1]);
      const int lo = hex_nibble(in[i + 2]);
      if (hi >= 0 && lo >= 0) {
        const char ch = static_cast<char>((hi << 4) | lo);
        if (ch != '\0') out.push_back(ch);
        i += 2;
        continue;
      }
    }
    out.push_back(in[i]);
  }
  return out;
}

bool is_alpha_label(std::string_view s) {
  if (s.size() < 2 || s.size() > 6) return false;
  for (char ch : s) {
    if (ch < 'a' || ch > 'z') return false;
  }
  return true;
}

bool is_google_host(std::string_view host) {
  const std::string lower = lower_copy(host);
  std::string_view rest;
  if (lower.rfind("google.", 0) == 0) {
    rest = std::string_view(lower).substr(7);
  } else {
    const auto pos = lower.find(".google.");
    if (pos == std::string::npos || pos == 0) return false;
    rest = std::string_view(lower).substr(pos + 8);
  }
  const auto dot = rest.find('.');
  if (dot == std::string_view::npos) return is_alpha_label(rest);
  if (rest.find('.', dot + 1) != std::string_view::npos) return false;
  return is_alpha_label(rest.substr(0, dot)) && is_alpha_label(rest.substr(dot + 1));
}

bool is_duckduckgo_host(std::string_view host) {
  const std::string lower = lower_copy(host);
  return lower == "duckduckgo.com" ||
         (lower.size() > 15 && lower.compare(lower.size() - 15, 15, ".duckduckgo.com") == 0);
}

std::optional<std::string> extract_search_redirect_target(std::string_view url) {
  UrlParts parts;
  if (!split_url(url, parts)) return std::nullopt;
  const auto qpos = parts.path.find('?');
  if (qpos == std::string::npos) return std::nullopt;
  const std::string_view path_only = std::string_view(parts.path).substr(0, qpos);
  const bool google_url = is_google_host(parts.host) && path_only == "/url";
  const bool ddg_url = is_duckduckgo_host(parts.host) && (path_only == "/l/" || path_only == "/l");
  if (!google_url && !ddg_url) return std::nullopt;
  const std::string_view query = std::string_view(parts.path).substr(qpos + 1);
  std::string q_val;
  std::string url_val;
  std::string uddg_val;
  std::size_t pos = 0;
  while (pos <= query.size()) {
    const auto amp = query.find('&', pos);
    const std::string_view pair =
        amp == std::string_view::npos ? query.substr(pos) : query.substr(pos, amp - pos);
    const auto eq = pair.find('=');
    if (eq != std::string_view::npos) {
      const std::string_view key = pair.substr(0, eq);
      const std::string_view val = pair.substr(eq + 1);
      if (google_url && key == "q" && q_val.empty()) {
        q_val = percent_decode_url_param(val);
      } else if (google_url && key == "url" && url_val.empty()) {
        url_val = percent_decode_url_param(val);
      } else if (ddg_url && key == "uddg" && uddg_val.empty()) {
        uddg_val = percent_decode_url_param(val);
      }
    }
    if (amp == std::string_view::npos) break;
    pos = amp + 1;
  }
  auto check_candidate = [](const std::string& candidate) -> std::optional<std::string> {
    if (!http_scheme(candidate)) return std::nullopt;
    UrlParts inner;
    if (!split_url(candidate, inner)) return std::nullopt;
    return candidate;
  };
  if (ddg_url) return check_candidate(uddg_val);
  if (auto found = check_candidate(q_val)) return found;
  if (auto found = check_candidate(url_val)) return found;
  return std::nullopt;
}

std::string js_string_literal_safe(std::string_view text) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 8);
  out.push_back('"');
  for (unsigned char ch : text) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(ch));
    } else if (ch == '<') {
      out += "\\u003c";
    } else if (ch == '>') {
      out += "\\u003e";
    } else if (ch == '&') {
      out += "\\u0026";
    } else if (ch == '\'') {
      out += "\\u0027";
    } else if (ch == '\n') {
      out += "\\n";
    } else if (ch == '\r') {
      out += "\\r";
    } else if (ch == '\t') {
      out += "\\t";
    } else if (ch < 0x20 || ch == 0x7F) {
      out += "\\u00";
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 0x0F]);
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  out.push_back('"');
  return out;
}

std::size_t find_tag_end(std::string_view html, std::size_t lt_pos) {
  char quote = 0;
  for (std::size_t i = lt_pos + 1; i < html.size(); ++i) {
    const char c = html[i];
    if (quote != 0) {
      if (c == quote) quote = 0;
    } else if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '>') {
      return i + 1;
    }
  }
  return std::string_view::npos;
}

std::size_t find_bridge_insert_pos(std::string_view html) {
  std::size_t doctype_end = 0;
  std::size_t html_end = std::string_view::npos;
  std::size_t i = 0;
  while (i < html.size()) {
    if (html[i] != '<') {
      ++i;
      continue;
    }
    if (i + 4 <= html.size() && html.substr(i, 4) == "<!--") {
      const auto end = html.find("-->", i + 4);
      i = end == std::string_view::npos ? html.size() : end + 3;
      continue;
    }
    if (i + 1 < html.size() && (html[i + 1] == '!' || html[i + 1] == '?')) {
      const auto end = html.find('>', i + 2);
      if (end == std::string_view::npos) break;
      if (ascii_istarts_with(html.substr(i), "<!doctype")) {
        doctype_end = end + 1;
      }
      i = end + 1;
      continue;
    }
    const std::size_t name_start = i + 1;
    std::size_t name_end = name_start;
    while (name_end < html.size()) {
      const unsigned char c = static_cast<unsigned char>(html[name_end]);
      if (std::isalnum(c) || c == '-' || c == ':' || c == '_') ++name_end;
      else break;
    }
    const std::string_view name = html.substr(name_start, name_end - name_start);
    const std::size_t tag_end = find_tag_end(html, i);
    if (tag_end == std::string_view::npos) break;
    if (ascii_iequal(name, "head")) return tag_end;
    if (ascii_iequal(name, "html") && html_end == std::string_view::npos) {
      html_end = tag_end;
    } else if (ascii_iequal(name, "body")) {
      return html_end != std::string_view::npos ? html_end : i;
    }
    i = tag_end;
  }
  if (html_end != std::string_view::npos) return html_end;
  return doctype_end;
}

std::string build_free_demo_bridge_script(std::string_view proxy_base, std::string_view document_url,
                                          std::string_view dashboard_origin, bool xhtml) {
  const std::string target_origin = dashboard_origin.empty() ? std::string("*") : std::string(dashboard_origin);
  std::string js;
  js.reserve(6144);
  js += "<script data-wormhole-bridge=\"1\">";
  if (xhtml) js += "//<![CDATA[\n";
  js += "(function(){if(window.__whBridgeInstalled)return;window.__whBridgeInstalled=true;";
  js += "var PROXY_BASE=" + js_string_literal_safe(proxy_base) + ";";
  js += "var DOC_URL=" + js_string_literal_safe(document_url) + ";";
  js += "var TARGET_ORIGIN=" + js_string_literal_safe(target_origin) + ";";
  js +=
      "var SELF_ORIGIN=window.location.origin;"
      "var PROXY_PATH=PROXY_BASE;try{PROXY_PATH=new URL(PROXY_BASE).pathname;}catch(e){}"
      "var DOC_ID=String(Date.now())+'-'+Math.random().toString(36).slice(2,10);"
      "function stripHash(u){var i=u.indexOf('#');return i===-1?u:u.slice(0,i);}"
      "var currentDocUrl=stripHash(DOC_URL);"
      "var inFrame=false;try{inFrame=!!(window.parent&&window.parent!==window);}catch(e){}"
      "var saved=typeof WeakMap==='function'?new WeakMap():null;"
      "function accounts(u){try{return new URL(u).hostname==='accounts.google.com';}catch(e){return false;}}"
      "function post(m){if(!inFrame||accounts(m.url))return;try{window.parent.postMessage(m,TARGET_ORIGIN);}catch(e){}}"
      "function restoreSlash(u){if(/^https:\\/[^/]/i.test(u))return 'https://'+u.slice(7);"
      "if(/^http:\\/[^/]/i.test(u))return 'http://'+u.slice(6);return u;}"
      "function currentFullUrl(){return currentDocUrl+(window.location.hash||'');}"
      "function extractFromProxyHref(href){if(typeof href!=='string')return null;"
      "if(href.indexOf(PROXY_BASE)===0)return restoreSlash(href.slice(PROXY_BASE.length));"
      "if(SELF_ORIGIN&&href.indexOf(SELF_ORIGIN+'/p/')===0){"
      "var ap=href.slice((SELF_ORIGIN+'/p/').length);var sl=ap.indexOf('/');"
      "if(sl>0)return restoreSlash(ap.slice(sl+1));}"
      "if(href.indexOf('/p/')===0){var ap2=href.slice(3);var sl2=ap2.indexOf('/');"
      "if(sl2>0)return restoreSlash(ap2.slice(sl2+1));}"
      "return null;}"
      "function isGoogleHost(h){h=(h||'').toLowerCase();var r='';"
      "if(h.indexOf('google.')===0)r=h.slice(7);"
      "else{var i=h.indexOf('.google.');if(i===-1)return false;r=h.slice(i+8);}"
      "return /^[a-z]{2,6}(\\.[a-z]{2,6})?$/.test(r);}"
      "function isDdgHost(h){h=(h||'').toLowerCase();"
      "return h==='duckduckgo.com'||h.slice(-15)==='.duckduckgo.com';}"
      "function rawParam(s,k){if(!s||s.charAt(0)!=='?')return '';var ps=s.slice(1).split('&');"
      "for(var i=0;i<ps.length;i++){var eq=ps[i].indexOf('=');"
      "var key=eq===-1?ps[i]:ps[i].slice(0,eq);if(key!==k)continue;"
      "var val=eq===-1?'':ps[i].slice(eq+1);"
      "try{return decodeURIComponent(val);}catch(e){return val;}}return '';}"
      "function unwrapSearch(u){try{var p=new URL(u);var c='';"
      "if(isGoogleHost(p.hostname)&&p.pathname==='/url'){"
      "c=rawParam(p.search,'q');if(!c||!/^https?:\\/\\//i.test(c))c=rawParam(p.search,'url');}"
      "else if(isDdgHost(p.hostname)&&(p.pathname==='/l/'||p.pathname==='/l')){"
      "c=rawParam(p.search,'uddg');}"
      "else return u;"
      "if(c&&/^https?:\\/\\//i.test(c)){var inner=new URL(c);"
      "if((inner.protocol==='http:'||inner.protocol==='https:')&&inner.hostname)return inner.toString();}"
      "}catch(e){}return u;}"
      "function baseDocUrl(){try{var b=document.querySelector('base[href]');"
      "if(b){var bh=b.getAttribute('href');if(bh){var ex=extractFromProxyHref(bh);"
      "if(ex)return ex;return new URL(bh,currentDocUrl).toString();}}}catch(e){}return currentDocUrl;}"
      "function resolveUrl(raw){if(typeof raw!=='string')return null;var s=raw.trim();"
      "if(!s||s.charAt(0)==='#')return null;"
      "if(/^(javascript|mailto|tel|data|blob|about):/i.test(s))return null;"
      "var base=baseDocUrl();var target=extractFromProxyHref(s);"
      "if(!target){"
      "if(SELF_ORIGIN&&s.indexOf(SELF_ORIGIN+'/')===0){"
      "try{target=new URL(s.slice(SELF_ORIGIN.length),base).toString();}catch(e){return null;}}"
      "else{try{target=new URL(s,base).toString();}catch(e){return null;}}}"
      "if(!target)return null;try{var parsed=new URL(target);"
      "if(parsed.protocol!=='http:'&&parsed.protocol!=='https:')return null;"
      "var ft=unwrapSearch(parsed.toString());"
      "return{targetUrl:ft,proxiedUrl:PROXY_BASE+ft};}catch(e){return null;}}"
      "function resolveStateUrl(raw){if(raw==null)return null;var s=String(raw).trim();"
      "if(!s)return null;var target=extractFromProxyHref(s);"
      "if(!target){try{target=new URL(s,currentFullUrl()).toString();}catch(e){return null;}}"
      "try{var parsed=new URL(target);"
      "if(parsed.protocol!=='http:'&&parsed.protocol!=='https:')return null;"
      "var docOrigin=new URL(currentDocUrl).origin;"
      "if(parsed.origin!==docOrigin)return null;"
      "var ft=parsed.toString();"
      "return{targetUrl:ft,proxiedPath:PROXY_PATH+ft};}catch(e){return null;}}"
      "function notify(mode,overrideUrl){post({type:'wormhole:navigated',"
      "url:overrideUrl||currentFullUrl(),title:document.title||'',docId:DOC_ID,mode:mode||'load'});}"
      "try{if(window.history){"
      "var origReplace=window.history.replaceState;"
      "var origPush=window.history.pushState;"
      "if(typeof origReplace==='function'){"
      "window.history.replaceState=function(state,title,url){"
      "if(arguments.length<3||url==null||String(url).trim()===''){return origReplace.apply(this,arguments);}"
      "var res=resolveStateUrl(url);if(!res)return;"
      "var out=origReplace.call(this,state,title,res.proxiedPath);"
      "currentDocUrl=stripHash(res.targetUrl);notify('replace',res.targetUrl);return out;};}"
      "if(typeof origPush==='function'){"
      "window.history.pushState=function(state,title,url){"
      "if(arguments.length<3||url==null||String(url).trim()===''){"
      "return (inFrame?origReplace:origPush).apply(this,arguments);}"
      "var res=resolveStateUrl(url);if(!res)return;"
      "var out=(inFrame?origReplace:origPush).call(this,state,title,res.proxiedPath);"
      "currentDocUrl=stripHash(res.targetUrl);notify('push',res.targetUrl);return out;};}"
      "}}catch(e){}"
      "function closestLink(n){var el=n&&n.nodeType===1?n:n&&n.parentElement;"
      "return el&&el.closest?el.closest('a[href],area[href],a[xlink\\\\:href]'):null;}"
      "function getLinkRes(link){var raw=link.getAttribute('href');"
      "if(raw==null)raw=link.getAttribute('xlink:href');"
      "return raw!=null?resolveUrl(raw):null;}"
      "function effTarget(el){var t=(el.getAttribute('target')||'').trim().toLowerCase();"
      "if(!t){var b=document.querySelector('base[target]');"
      "if(b)t=(b.getAttribute('target')||'').trim().toLowerCase();}return t;}"
      "function linkTitle(el){var t=(el.getAttribute('title')||el.textContent||'').replace(/\\s+/g,' ').trim();"
      "return t.length>80?t.slice(0,80):t;}"
      "function openNewTab(res,title,activate,fallbackCurrent){"
      "if(inFrame&&!accounts(res.targetUrl)){post({type:'wormhole:open-tab',url:res.targetUrl,title:title||'',"
      "activate:!!activate,fallbackCurrentTab:!!fallbackCurrent});}"
      "else{window.location.assign(res.proxiedUrl);}}"
      "function navigateCurrent(res,title){var hi=res.targetUrl.indexOf('#');"
      "if(hi!==-1&&stripHash(res.targetUrl)===stripHash(currentDocUrl)){"
      "if(inFrame)window.location.replace(res.targetUrl.slice(hi));"
      "else window.location.hash=res.targetUrl.slice(hi);return;}"
      "post({type:'wormhole:loading',url:res.targetUrl,title:title||'',docId:DOC_ID});"
      "if(inFrame)window.location.replace(res.proxiedUrl);"
      "else window.location.assign(res.proxiedUrl);}"
      "window.addEventListener('mousedown',function(e){"
      "var link=closestLink(e.target);if(!link)return;"
      "var res=getLinkRes(link);if(!res)return;"
      "if(saved)saved.set(link,res);"
      "if(e.button===1&&inFrame){e.preventDefault();e.stopImmediatePropagation();}"
      "},true);"
      "window.addEventListener('auxclick',function(e){"
      "if(e.button!==1)return;var link=closestLink(e.target);if(!link)return;"
      "var res=(saved&&saved.get(link))||getLinkRes(link);"
      "if(saved)saved.delete(link);if(!res)return;"
      "if(inFrame){e.preventDefault();e.stopImmediatePropagation();"
      "openNewTab(res,linkTitle(link),false,false);}"
      "},true);"
      "window.addEventListener('click',function(e){"
      "if(e.defaultPrevented||e.button!==0)return;var link=closestLink(e.target);if(!link)return;"
      "var res=(saved&&saved.get(link))||getLinkRes(link);"
      "if(saved)saved.delete(link);if(!res)return;"
      "var modBg=e.ctrlKey||e.metaKey;var modFg=e.shiftKey;var tgt=effTarget(link);"
      "var wantsNew=modBg||modFg||(tgt!==''&&tgt!=='_self'&&tgt!=='_top'&&tgt!=='_parent');"
      "if(wantsNew){if(inFrame){e.preventDefault();e.stopImmediatePropagation();"
      "openNewTab(res,linkTitle(link),!modBg,!modBg&&!modFg);}return;}"
      "e.preventDefault();e.stopImmediatePropagation();navigateCurrent(res,linkTitle(link));"
      "},false);"
      "window.addEventListener('submit',function(e){"
      "var form=e.target;if(!form||!form.tagName||form.tagName.toLowerCase()!=='form')return;"
      "var sub=e.submitter||null;"
      "var raw=(sub&&sub.getAttribute&&sub.getAttribute('formaction'))||form.getAttribute('action')||currentDocUrl;"
      "var res=resolveUrl(raw);"
      "if(res){if(sub&&sub.hasAttribute&&sub.hasAttribute('formaction'))sub.setAttribute('formaction',res.proxiedUrl);"
      "else form.setAttribute('action',res.proxiedUrl);}"
      "var ft=((sub&&sub.getAttribute&&sub.getAttribute('formtarget'))||form.getAttribute('target')||'').trim().toLowerCase();"
      "if(ft&&ft!=='_self'){if(sub&&sub.hasAttribute&&sub.hasAttribute('formtarget'))sub.setAttribute('formtarget','_self');"
      "else form.setAttribute('target','_self');}"
      "},true);"
      "window.addEventListener('submit',function(e){"
      "if(e.defaultPrevented)return;"
      "var form=e.target;if(!form||!form.tagName||form.tagName.toLowerCase()!=='form')return;"
      "var sub=e.submitter||null;"
      "var raw=(sub&&sub.getAttribute&&sub.getAttribute('formaction'))||form.getAttribute('action')||currentDocUrl;"
      "var res=resolveUrl(raw);"
      "post({type:'wormhole:loading',url:res?res.targetUrl:currentDocUrl,title:'',docId:DOC_ID});"
      "},false);"
      "try{window.open=function(u){if(u!=null&&String(u).trim()!==''){"
      "var res=resolveUrl(String(u));if(res){openNewTab(res,'',true,true);return null;}}return null;};}catch(e){}"
      "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',function(){notify('load');},{once:true});"
      "else notify('load');"
      "window.addEventListener('load',function(){notify('update');});"
      "window.addEventListener('pageshow',function(e){"
      "if(e&&e.persisted){var lt=extractFromProxyHref(window.location.href);"
      "if(lt)currentDocUrl=stripHash(lt);notify('popstate');}else{notify('update');}});"
      "window.addEventListener('hashchange',function(){notify('hash');});"
      "window.addEventListener('popstate',function(){var lt=extractFromProxyHref(window.location.href);"
      "if(lt)currentDocUrl=stripHash(lt);notify('popstate');});"
      "})();";
  if (xhtml) js += "\n//]]>";
  js += "</script>";
  return js;
}

void inject_free_demo_bridge(std::string& html, bool xhtml, std::string_view proxy_base,
                             std::string_view document_url, std::string_view dashboard_origin) {
  const std::string snippet = build_free_demo_bridge_script(proxy_base, document_url, dashboard_origin, xhtml);
  const std::size_t pos = find_bridge_insert_pos(html);
  html.insert(pos, snippet);
}

const char k_builtin_fixture[] =
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"color-scheme\" content=\"light dark\">"
    "<title>Fixture</title><link rel=\"stylesheet\" href=\"/style.css\"></head>"
    "<body><main class=\"c\"><p class=\"k\">fixture-ok</p><h1>Fixture page</h1>"
    "<p>Served through Wormhole with rewritten links and styles.</p>"
    "<div class=\"r\"><a class=\"b\" href=\"/next\">Next page &rarr;</a>"
    "<code>fixture.local/page</code></div></main></body></html>";

const char k_builtin_next[] =
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"color-scheme\" content=\"light dark\">"
    "<title>Fixture &middot; Next</title><link rel=\"stylesheet\" href=\"/style.css\"></head>"
    "<body><main class=\"c\"><p class=\"k\">fixture-next</p><h1>Rewritten navigation</h1>"
    "<p>You followed a relative link rewritten by Wormhole without leaving the proxy.</p>"
    "<div class=\"r\"><a class=\"b\" href=\"/page\">&larr; Back to fixture</a>"
    "<code>fixture.local/next</code></div></main></body></html>";

const char k_builtin_style[] =
    ":root{color-scheme:light dark;--bg:#f3ecdf;--card:#fffaf3;--sunken:#eae1d1;"
    "--ink:#1c1612;--muted:#52473d;--line:#d4c8b6;--line-s:#b7a68f;--grid:#e6dccb;"
    "--accent:#9a3412;--accent-h:#7f2a0e;--accent-ink:#fff7ed;--tint:#f7e6da;--focus:#9a3412;"
    "--shadow:0 14px 32px -18px rgba(42,33,24,.28),0 2px 6px -2px rgba(42,33,24,.08)}"
    "@media(prefers-color-scheme:dark){:root{--bg:#14110e;--card:#1c1814;--sunken:#0e0c0a;"
    "--ink:#f5eee3;--muted:#c5b8a6;--line:#342c25;--line-s:#53473c;--grid:#221d18;"
    "--accent:#e8894f;--accent-h:#f39d66;--accent-ink:#19100a;--tint:#261b14;--focus:#ffb07a;"
    "--shadow:0 18px 36px -18px rgba(0,0,0,.65),0 2px 8px -2px rgba(0,0,0,.35)}}"
    "*{box-sizing:border-box}"
    "body{margin:0;min-block-size:100dvh;display:grid;place-items:center;padding:1.75rem 1.5rem;"
    "background-color:var(--bg);"
    "background-image:linear-gradient(to right,var(--grid) 1px,transparent 1px),"
    "linear-gradient(to bottom,var(--grid) 1px,transparent 1px);"
    "background-size:2rem 2rem;color:var(--ink);"
    "font:1rem/1.55 system-ui,-apple-system,\"Segoe UI\",sans-serif;-webkit-font-smoothing:antialiased}"
    ".c{inline-size:min(100%,34rem);padding:1.65rem 1.85rem;border:1px solid var(--line-s);"
    "border-radius:.85rem;background:var(--card);box-shadow:var(--shadow)}"
    ".k{display:inline-flex;align-items:center;margin:0 0 .85rem;padding:.2rem .65rem;"
    "border:1px solid color-mix(in oklab,var(--accent) 42%,var(--line));border-radius:999px;"
    "background:var(--tint);color:var(--accent);"
    "font:700 .74rem/1.2 ui-monospace,\"Cascadia Code\",monospace;letter-spacing:.08em;text-transform:uppercase}"
    "h1{margin:0 0 .6rem;font:600 clamp(1.45rem,3.5vw,1.9rem)/1.15 \"Iowan Old Style\",Palatino,Georgia,serif;"
    "letter-spacing:-.02em;color:var(--ink)}"
    ".c>p:not(.k){margin:0 0 1.25rem;color:var(--muted);max-inline-size:52ch}"
    ".r{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem 1rem;"
    "padding-block-start:1rem;border-block-start:1px solid var(--line)}"
    ".b{display:inline-flex;align-items:center;justify-content:center;min-block-size:2.4rem;"
    "padding:.4rem 1.05rem;border:1px solid var(--accent);border-radius:999px;"
    "background:var(--accent);color:var(--accent-ink);font-size:.9rem;font-weight:600;"
    "text-decoration:none;transition:background-color .14s ease,border-color .14s ease}"
    ".b:hover{background:var(--accent-h);border-color:var(--accent-h)}"
    ".b:focus-visible{outline:2.5px solid var(--focus);outline-offset:2px}"
    "code{padding:.25rem .6rem;border:1px solid var(--line);border-radius:.45rem;"
    "background:var(--sunken);color:var(--muted);font:.8rem/1.3 ui-monospace,\"Cascadia Code\",monospace}"
    "@media(forced-colors:active){.c,.k,.b,code{border:1px solid CanvasText}}";

}  // namespace

Service::Service(store::Db& db, Settings settings, guard::Resolver resolver)
    : db_(db),
      settings_(std::move(settings)),
      inflight_(settings_.inflight_cap),
      resolver_(std::move(resolver)),
      cached_resolver_([this](std::string_view host) { return resolve_cached(host); }) {}

std::vector<guard::Address> Service::resolve_cached(std::string_view host) {
  if (!resolver_) return {};
  char lower_buf[256];
  std::string lower_heap;
  std::string_view key_sv;
  if (host.size() <= sizeof(lower_buf)) {
    for (std::size_t i = 0; i < host.size(); ++i) {
      const unsigned char c = static_cast<unsigned char>(host[i]);
      lower_buf[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    }
    key_sv = std::string_view(lower_buf, host.size());
  } else {
    lower_heap = lower_copy(host);
    key_sv = lower_heap;
  }

  const auto now = std::chrono::steady_clock::now();
  {
    std::shared_lock lock(dns_mu_);
    const auto it = dns_cache_.find(key_sv);
    if (it != dns_cache_.end() && it->second.expires > now) {
      return it->second.addresses;
    }
  }

  std::vector<guard::Address> addrs = resolver_(host);
  const auto ttl = addrs.empty() ? std::chrono::seconds(2) : std::chrono::seconds(10);
  {
    std::unique_lock lock(dns_mu_);
    if (dns_cache_.size() >= 2048) {
      dns_cache_.clear();
    }
    dns_cache_.insert_or_assign(std::string(key_sv), DnsCacheEntry{addrs, now + ttl});
  }
  return addrs;
}

int Service::free_demo_requests_last_minute(std::string_view embedder_id) {
  std::lock_guard lock(free_mu_);
  auto it = free_rpm_.find(std::string(embedder_id));
  if (it == free_rpm_.end()) return 0;
  const auto cutoff = std::chrono::steady_clock::now() - std::chrono::seconds(60);
  while (!it->second.empty() && it->second.front() <= cutoff) {
    it->second.pop_front();
  }
  const int count = static_cast<int>(it->second.size());
  if (it->second.empty()) free_rpm_.erase(it);
  return count;
}

Response Service::handle(const Request& request, const Upstream& fetch) {
  if (request.target.rfind("/p/", 0) != 0) {
    return page(404, "Not found.");
  }
  const std::string_view rest(request.target.data() + 3, request.target.size() - 3);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0) {
    return page(400, "The proxy URL is missing a target.");
  }
  const std::string_view token = rest.substr(0, slash);
  const std::string_view raw_target = rest.substr(slash + 1);
  auto decoded_target = rewriter::decode_proxy_target(raw_target);
  if (!decoded_target) {
    return page(400, "The encoded proxy target is invalid.");
  }
  std::string target = std::move(*decoded_target);
  if (!http_scheme(target)) {
    return page(403, "address refused");
  }

  std::string embedder;
  std::string user;
  std::string session_key;
  std::string session_bound_host;
  store::CustomDomain custom_domain;
  bool free_demo = false;
  bool unrestricted = false;
  bool is_admin = false;
  bool active_trial = false;
  const auto now = std::chrono::system_clock::now();
  {
    std::lock_guard lock(db_mu_);
    const auto found = db_.lookup_session_with_budgets(token, now);
    if (found) {
      is_admin = found->embedder_admin;
      embedder = found->session.embedder_id;
      user = found->session.user_id;
      unrestricted = found->session.unrestricted;
      session_key = found->session.token_hash;
      session_bound_host = found->session.custom_domain_host;
      custom_domain = found->custom_domain;
      if (!is_admin) {
        if (found->budgets.user_remaining <= 0) return page(403, "byte limit");
        if (!found->budgets.embedder_unlimited && found->budgets.embedder_remaining <= 0) {
          const auto phase = meter::evaluate_trial(found->budgets, settings_.trial_duration_seconds, now);
          if (phase == meter::TrialPhase::active) {
            active_trial = true;
          } else if (phase == meter::TrialPhase::expired) {
            db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
            return page(403, "Trial time limit expired. Top up to continue.");
          } else if (phase == meter::TrialPhase::exhausted && found->budgets.trial_started_ns > 0) {
            db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
            return page(403, "Trial byte limit reached. Top up to continue.");
          } else {
            return page(403, "byte limit");
          }
        }
      }
    } else {
      const auto demo_found = db_.lookup_free_demo_session(token, now);
      if (!demo_found) return page(401, "session");
      free_demo = true;
      embedder = demo_found->embedder_id;
      const auto emb = db_.get_embedder(embedder);
      is_admin = emb.has_value() && emb->admin;
    }
  }

  const std::string method = request.method.empty() ? std::string("GET") : upper_copy(request.method);
  if (free_demo && !is_admin && method != "GET" && method != "HEAD") {
    return page(405, "Free tier allows GET and HEAD requests only.");
  }

  const std::string& effective_origin =
      request.public_origin.empty() ? settings_.public_origin : request.public_origin;
  const std::string& effective_dashboard_origin =
      request.dashboard_origin.empty() ? settings_.dashboard_origin : request.dashboard_origin;

  const bool bound_to_custom_domain = !free_demo && !session_bound_host.empty();
  if (bound_to_custom_domain && !custom_domain.active()) {
    return page(403, "Host does not match this browse session.");
  }
  const bool use_custom_domain = bound_to_custom_domain && custom_domain.active();
  const std::string effective_base = use_custom_domain ? custom_domain.public_base() : effective_origin;
  const bool encode_targets = use_custom_domain && custom_domain.encode_targets;
  const std::string expected_host =
      use_custom_domain
          ? canonical_host(custom_domain.host, custom_domain.scheme)
          : (request.primary_host.empty() ? origin_host(effective_origin) : canonical_host(request.primary_host));
  if (!request.request_host.empty() && !expected_host.empty()) {
    const std::string actual_host =
        use_custom_domain ? canonical_host(request.request_host, custom_domain.scheme)
                          : canonical_host(request.request_host);
    if (actual_host != expected_host) {
      return page(403, "Host does not match this browse session.");
    }
  }

  const std::string_view bare_target = without_fragment_view(target);
  const bool is_allowed = allowed(settings_, target);
  const auto dest = header_value_view(request.headers, "sec-fetch-dest");
  const bool navigation = ascii_iequal(header_value_view(request.headers, "sec-fetch-mode"), "navigate") ||
                          ascii_iequal(dest, "document") || ascii_iequal(dest, "iframe") || ascii_iequal(dest, "frame");
  // Keep the sign-in request out of the upstream dialer. When Remote Chromium
  // is enabled, redirect to #remote= so the frame streams an isolated browser
  // viewport; otherwise keep the external-tab #google= handoff. A 303 drops any submitted body.
  auto google_handoff = [&](std::string_view url) -> std::optional<Response> {
    if (!navigation || token == "demo") return std::nullopt;
    UrlParts parts;
    if (!split_url(url, parts)) return std::nullopt;
    if (ascii_iequal(parts.host, "accounts.google.com.")) return page(403, "Invalid Google Accounts destination.");
    bool matches_remote = false;
    if (settings_.remote_chromium_enabled) {
      std::string bare_host = parts.host;
      while (!bare_host.empty() && bare_host.back() == '.') bare_host.pop_back();
      if (settings_.remote_chromium_origins.empty()) {
        matches_remote = ascii_iequal(bare_host, "accounts.google.com");
      } else {
        matches_remote = is_remote_stay_host(bare_host, settings_.remote_chromium_origins);
      }
      if (!matches_remote) return std::nullopt;
      if (ascii_iequal(bare_host, "accounts.google.com") && (parts.scheme != "https" || parts.port != 443)) {
        return page(403, "Invalid Google Accounts destination.");
      }
      Response handoff;
      handoff.status = 303;
      handoff.headers.emplace_back("Cache-Control", "no-store");
      handoff.headers.emplace_back("Referrer-Policy", "no-referrer");
      handoff.headers.emplace_back("Location", effective_base + "/frame/?token=" + std::string(token) +
                                   "#remote=" + rewriter::encode_target_url(url));
      return handoff;
    }
    if (!ascii_iequal(parts.host, "accounts.google.com")) return std::nullopt;
    if (parts.scheme != "https" || parts.port != 443) return page(403, "Invalid Google Accounts destination.");
    Response handoff;
    handoff.status = 303;
    handoff.headers.emplace_back("Cache-Control", "no-store");
    handoff.headers.emplace_back("Referrer-Policy", "no-referrer");
    handoff.headers.emplace_back("Location", effective_base + "/frame/?token=" + std::string(token) +
                                 "#google=" + rewriter::encode_target_url(url));
    return handoff;
  };
  if (free_demo || unrestricted || is_allowed) {
    if (auto handoff = google_handoff(bare_target)) return *handoff;
  }
  const bool operator_upstream = is_allowed && !settings_.fixture_upstream.empty();
  const bool no_custom_upstream = (free_demo || is_allowed) && settings_.fixture_upstream.empty();
  const bool builtin_page = no_custom_upstream && bare_target == "https://fixture.local/page";
  const bool builtin_next = no_custom_upstream && bare_target == "https://fixture.local/next";
  const bool builtin_style = no_custom_upstream && bare_target == "https://fixture.local/style.css";
  const bool builtin = builtin_page || builtin_next || builtin_style;
  const FreeDemoLimits& limits = settings_.free_demo;
  const std::chrono::seconds window(limits.window_seconds);

  if (free_demo && !operator_upstream && !builtin) {
    if (auto unwrapped = extract_search_redirect_target(bare_target)) {
      if (guard::check_url(without_fragment_view(*unwrapped), cached_resolver_) != guard::Verdict::allow) {
        return page(403, "address refused");
      }
      if (!is_admin) {
        store::FreeDemoQuota quota;
        {
          std::lock_guard lock(db_mu_);
          quota = db_.get_free_demo_quota(embedder, now, window);
        }
        if (quota.bytes_used >= limits.daily_bytes) {
          return page(403, "Free-tier daily byte limit reached.");
        }
        if (quota.requests_used >= limits.daily_requests) {
          return page(403, "Free-tier daily request limit reached.");
        }
      }
      Response redirect;
      redirect.status = 302;
      redirect.headers.emplace_back("Location", proxy_url(effective_base, token, *unwrapped, encode_targets));
      return redirect;
    }
  }

  std::vector<guard::Address> pinned_addresses;
  if (!operator_upstream && !builtin) {
    const guard::CheckResult checked = guard::check_url_with_addresses(bare_target, cached_resolver_);
    if (checked.verdict != guard::Verdict::allow) {
      return page(403, "address refused");
    }
    pinned_addresses = checked.addresses;
    if (!free_demo && !unrestricted && !is_allowed) return page(403, "not allowed");
  }

  if (free_demo && !is_admin) {
    store::FreeDemoQuota quota;
    {
      std::lock_guard lock(db_mu_);
      quota = db_.get_free_demo_quota(embedder, now, window);
    }
    if (quota.bytes_used >= limits.daily_bytes) {
      return page(403, "Free-tier daily byte limit reached.");
    }
    if (quota.requests_used >= limits.daily_requests) {
      return page(403, "Free-tier daily request limit reached.");
    }
  }

  struct Release {
    meter::PerSessionInflight* inflight = nullptr;
    std::string key;
    ~Release() {
      if (inflight != nullptr) inflight->release(key);
    }
  } release;
  struct FreeRelease {
    Service* service = nullptr;
    std::string embedder;
    ~FreeRelease() {
      if (service != nullptr) {
        std::lock_guard lock(service->free_mu_);
        auto it = service->free_inflight_.find(embedder);
        if (it != service->free_inflight_.end()) {
          if (--it->second <= 0) service->free_inflight_.erase(it);
        }
      }
    }
  } free_release;

  if (free_demo) {
    if (!is_admin) {
      std::lock_guard lock(free_mu_);
      const auto steady_now = std::chrono::steady_clock::now();
      auto& dq = free_rpm_[embedder];
      const auto cutoff = steady_now - std::chrono::seconds(60);
      while (!dq.empty() && dq.front() <= cutoff) {
        dq.pop_front();
      }
      if (static_cast<int>(dq.size()) >= limits.requests_per_minute) {
        Response resp = page(429, "Free-tier rate limit reached. Wait a moment and try again.");
        resp.headers.emplace_back("Retry-After", "60");
        return resp;
      }
      int& cur_inflight = free_inflight_[embedder];
      if (cur_inflight >= limits.inflight_cap) {
        return page(503, "Free-tier concurrency limit reached.");
      }
      dq.push_back(steady_now);
      ++cur_inflight;
      free_release.service = this;
      free_release.embedder = embedder;
    }
  } else if (!is_admin) {
    const int session_inflight_cap =
        (settings_.demo_mode && !unrestricted && !settings_.inflight_set)
            ? settings_.demo_inflight_cap
            : settings_.inflight_cap;
    if (!inflight_.try_acquire(session_key, session_inflight_cap)) return page(503, "busy");
    release.inflight = &inflight_;
    release.key = session_key;
  }

  const std::string jar_key = free_demo ? ("free-demo:" + embedder) : user;
  std::string cookie;
  if (!builtin) {
    const auto jar_now = std::chrono::system_clock::now();
    std::vector<jar::CookieRecord> stored;
    {
      std::lock_guard lock(db_mu_);
      stored = db_.load_cookies(jar_key, jar_now);
    }
    cookie = jar::build_cookie_header(bare_target, stored, jar_now);
  }

  UpstreamReply upstream;
  UrlParts target_parts;
  bool have_target_parts = false;
  const std::string_view document_url = bare_target;
  if (builtin) {
    upstream.status = 200;
    if (builtin_style) {
      upstream.headers.push_back({"Content-Type", "text/css; charset=utf-8"});
      upstream.body = k_builtin_style;
    } else {
      upstream.headers.push_back({"Content-Type", "text/html; charset=utf-8"});
      upstream.body = builtin_next ? k_builtin_next : k_builtin_fixture;
    }
    upstream.bytes_read = static_cast<std::int64_t>(upstream.body.size());
  } else {
    if (!split_url(target, target_parts)) return page(400, "The target URL is not usable.");
    have_target_parts = true;
    UpstreamCall call;
    call.method = method;
    const bool default_port = (target_parts.scheme == "http" && target_parts.port == 80) ||
                              (target_parts.scheme == "https" && target_parts.port == 443);
    call.host_header =
        default_port ? target_parts.host : target_parts.host + ":" + std::to_string(target_parts.port);
    call.path_and_query = target_parts.path.empty() ? "/" : target_parts.path;
    call.body = request.body;
    const std::int64_t normal_max_body =
        (settings_.demo_mode && !unrestricted && !settings_.max_body_set)
            ? settings_.demo_max_body
            : settings_.max_body;
    call.max_body = is_admin ? -1 : (free_demo ? limits.max_body : normal_max_body);
    call.session_key = free_demo ? ("free-demo:" + embedder) : session_key;
    call.target_host = target_parts.host;
    if (operator_upstream) {
      call.connect_url = settings_.fixture_upstream;
    } else {
      call.connect_url = target_parts.scheme + "://" + target_parts.host + ":" + std::to_string(target_parts.port);
      call.resolved_addresses = std::move(pinned_addresses);
    }

    // Single-pass scan over incoming headers instead of 21 linear scans.
    std::uint32_t seen_mask = 0;
    bool seen_referer = false;
    call.headers.reserve(8);
    for (const auto& hdr : request.headers) {
      if (hdr.second.empty()) continue;
      const std::string_view name = hdr.first;
      int slot = -1;
      std::string_view canonical_name;
      switch (name.size()) {
        case 3:
          if (ascii_iequal(name, "dnt")) { slot = 7; canonical_name = "dnt"; }
          break;
        case 6:
          if (ascii_iequal(name, "accept")) { slot = 0; canonical_name = "accept"; }
          else if (ascii_iequal(name, "pragma")) { slot = 6; canonical_name = "pragma"; }
          break;
        case 7:
          if (ascii_iequal(name, "referer")) {
            if (!seen_referer) {
              seen_referer = true;
              const std::string_view raw_ref = hdr.second;
              const auto p_pos = raw_ref.find("/p/");
              if (p_pos != std::string_view::npos) {
                const std::size_t tok_start = p_pos + 3;
                if (raw_ref.size() > tok_start + token.size() &&
                    raw_ref.compare(tok_start, token.size(), token) == 0 &&
                    raw_ref[tok_start + token.size()] == '/') {
                  const std::string_view encoded_ref = raw_ref.substr(tok_start + token.size() + 1);
                  if (auto decoded_ref = rewriter::decode_proxy_target(encoded_ref)) {
                    const std::string_view clean_ref = without_fragment_view(*decoded_ref);
                    if (http_scheme(clean_ref)) {
                      call.headers.emplace_back("referer", std::string(clean_ref));
                    }
                  }
                }
              }
            }
            continue;
          }
          break;
        case 9:
          if (ascii_iequal(name, "sec-ch-ua")) { slot = 8; canonical_name = "sec-ch-ua"; }
          break;
        case 10:
          if (ascii_iequal(name, "user-agent")) { slot = 3; canonical_name = "user-agent"; }
          break;
        case 12:
          if (ascii_iequal(name, "content-type")) { slot = 2; canonical_name = "content-type"; }
          break;
        case 13:
          if (ascii_iequal(name, "cache-control")) { slot = 5; canonical_name = "cache-control"; }
          break;
        case 14:
          if (ascii_iequal(name, "sec-fetch-dest")) { slot = 16; canonical_name = "sec-fetch-dest"; }
          else if (ascii_iequal(name, "sec-fetch-mode")) { slot = 17; canonical_name = "sec-fetch-mode"; }
          else if (ascii_iequal(name, "sec-fetch-site")) { slot = 18; canonical_name = "sec-fetch-site"; }
          else if (ascii_iequal(name, "sec-fetch-user")) { slot = 19; canonical_name = "sec-fetch-user"; }
          break;
        case 15:
          if (ascii_iequal(name, "accept-language")) { slot = 1; canonical_name = "accept-language"; }
          else if (ascii_iequal(name, "sec-ch-ua-model")) { slot = 14; canonical_name = "sec-ch-ua-model"; }
          break;
        case 16:
          if (ascii_iequal(name, "sec-ch-ua-mobile")) { slot = 9; canonical_name = "sec-ch-ua-mobile"; }
          break;
        case 17:
          if (ascii_iequal(name, "sec-ch-ua-bitness")) { slot = 12; canonical_name = "sec-ch-ua-bitness"; }
          break;
        case 18:
          if (ascii_iequal(name, "sec-ch-ua-platform")) { slot = 10; canonical_name = "sec-ch-ua-platform"; }
          break;
        case 25:
          if (ascii_iequal(name, "upgrade-insecure-requests")) { slot = 4; canonical_name = "upgrade-insecure-requests"; }
          break;
        case 26:
          if (ascii_iequal(name, "sec-ch-ua-platform-version")) { slot = 15; canonical_name = "sec-ch-ua-platform-version"; }
          break;
        case 27:
          if (ascii_iequal(name, "sec-ch-ua-full-version-list")) { slot = 13; canonical_name = "sec-ch-ua-full-version-list"; }
          break;
        default:
          break;
      }
      if (slot >= 0) {
        const std::uint32_t bit = std::uint32_t{1} << slot;
        if ((seen_mask & bit) == 0) {
          seen_mask |= bit;
          call.headers.emplace_back(std::string(canonical_name), hdr.second);
        }
      }
    }
    // Embedded Wormhole iframes arrive with sec-fetch-dest: iframe on top-level
    // navigations; present them upstream as top-level document navigations so
    // IdPs (such as Google Accounts) do not reject them with 401/403.
    const std::string_view nav_mode = header_value_view(call.headers, "sec-fetch-mode");
    if (ascii_iequal(nav_mode, "navigate")) {
      bool rewrote_iframe_dest = false;
      bool has_fetch_user = false;
      for (auto& hdr : call.headers) {
        if (hdr.first == "sec-fetch-dest" && ascii_iequal(hdr.second, "iframe")) {
          hdr.second = "document";
          rewrote_iframe_dest = true;
        } else if (hdr.first == "sec-fetch-user") {
          has_fetch_user = true;
        }
      }
      if (rewrote_iframe_dest && !has_fetch_user) {
        call.headers.emplace_back("sec-fetch-user", "?1");
      }
    }
    if (!cookie.empty()) call.headers.emplace_back("Cookie", std::move(cookie));
    upstream = fetch(call);
    if (!upstream.error.empty()) return page(502, upstream.error);
  }

  auto record_usage = [&](std::int64_t req_bytes, std::int64_t resp_bytes) {
    std::lock_guard lock(db_mu_);
    if (free_demo) {
      db_.record_free_demo_usage(embedder, req_bytes, resp_bytes, std::chrono::system_clock::now(), window);
    } else {
      db_.apply_bytes(user, embedder, req_bytes, resp_bytes);
    }
  };

  if (upstream.too_big) {
    record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
    if (free_demo) return page(413, "Free-tier response size limit exceeded.");
    return page(502, "The response was larger than the cap.");
  }

  if (!builtin) {
    std::vector<jar::CookieMutation> mutations;
    const auto jar_now = std::chrono::system_clock::now();
    const std::string& target_host = target_parts.host;
    for (const auto& header : upstream.headers) {
      if (ascii_iequal(header.first, "set-cookie")) {
        if (auto parsed = jar::parse_set_cookie_header(jar_key, target_host, header.second, jar_now)) {
          mutations.push_back(std::move(*parsed));
        }
      }
    }
    if (!mutations.empty()) {
      std::lock_guard lock(db_mu_);
      db_.apply_cookie_mutations(jar_key, mutations, jar_now);
    }
  }

  Response response;
  response.status = upstream.status == 0 ? 502 : upstream.status;
  if (response.status >= 300 && response.status < 400) {
    const std::string_view location = header_value_view(upstream.headers, "location");
    if (!location.empty()) {
      const std::string absolute =
          resolve_location_with_parts(document_url, have_target_parts ? &target_parts : nullptr, location);
      if (!http_scheme(absolute) ||
          guard::check_url(without_fragment_view(absolute), cached_resolver_) != guard::Verdict::allow) {
        record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
        return page(403, "address refused");
      }
      if (auto handoff = google_handoff(absolute)) {
        response = std::move(*handoff);
      } else {
        response.headers.emplace_back("Location", proxy_url(effective_base, token, absolute, encode_targets));
      }
    }
  } else {
    const std::string_view content_type = header_value_view(upstream.headers, "content-type");
    const std::string type = media_type(content_type);
    if (free_demo && !is_admin && is_blocked_free_demo_type(type)) {
      record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
      return page(403, "Free tier blocks audio, video, and binary downloads.");
    }
    if (active_trial && settings_.trial_media_blocked && is_trial_blocked_media_type(type)) {
      record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
      return page(403, "Audio and video streams are blocked during the operator trial.");
    }
    const std::string charset = charset_of(content_type);
    rewriter::Input input;
    input.body = upstream.body;
    input.content_type = type;
    input.charset = charset;
    input.browse_token = token;
    input.public_origin = effective_base;
    input.document_url = document_url;
    input.proxy_prefix = "/p";
    input.encode_target = encode_targets;
    rewriter::Result rewritten = rewriter::rewrite(input);
    response.body = rewritten.passthrough ? std::move(upstream.body) : std::move(rewritten.body);
    const bool html_doc = (type == "text/html" || type == "application/xhtml+xml");
    const bool utf16_charset = charset.find("utf-16") != std::string::npos;
    if (free_demo && method != "HEAD" && response.status >= 200 && response.status < 300 && html_doc &&
        !rewritten.passthrough && !utf16_charset) {
      const std::string proxy_base = effective_base + "/p/" + std::string(token) + "/";
      inject_free_demo_bridge(response.body, type == "application/xhtml+xml", proxy_base, document_url,
                              effective_dashboard_origin);
    }
    if (!content_type.empty()) response.content_type.assign(content_type);
  }

  record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
  return response;
}

namespace {

bool tunnel_target_allowed(const Settings& settings, std::string_view host, int port) {
  for (const std::string& rule : settings.allow) {
    if (rule.find("://") != std::string::npos) {
      UrlParts parts;
      if (split_url(rule, parts)) {
        if (ascii_iequal(parts.host, host) && parts.port == port) return true;
      }
    } else {
      std::string rhost;
      int rport = 0;
      if (parse_tunnel_host_port(rule, rhost, rport) && ascii_iequal(rhost, host) && rport == port) {
        return true;
      }
    }
  }
  return false;
}

bool parse_fixture_upstream_endpoint(std::string_view spec, std::string& host_out, int& port_out) {
  if (spec.find("://") != std::string_view::npos) {
    UrlParts parts;
    if (!split_url(spec, parts)) return false;
    host_out = std::move(parts.host);
    port_out = parts.port;
    return true;
  }
  return parse_tunnel_host_port(spec, host_out, port_out);
}

TunnelGrant deny_tunnel(int status, std::string code, std::string message) {
  TunnelGrant g;
  g.ok = false;
  g.error_status = status;
  g.error_code = std::move(code);
  g.error_message = std::move(message);
  return g;
}

}  // namespace

TunnelGrant Service::authorize_tunnel(const Request& request) {
  std::string token;
  std::string raw_host_port;
  if (!parse_tunnel_request_target(request.target, token, raw_host_port)) {
    return deny_tunnel(400, "BAD_TARGET", "The tunnel URL must be /t/<token>/<host:port> or /t/<token>/e/<base64url>.");
  }

  const std::string method = request.method.empty() ? std::string("GET") : upper_copy(request.method);
  if (method != "GET") {
    return deny_tunnel(405, "METHOD_NOT_ALLOWED", "Tunnel upgrade requires HTTP GET.");
  }

  std::string ws_accept;
  std::string ws_protocol;
  if (!validate_websocket_upgrade(request.headers, ws_accept, ws_protocol)) {
    return deny_tunnel(426, "UPGRADE_REQUIRED", "WebSocket upgrade required (Upgrade: websocket, Sec-WebSocket-Version: 13).");
  }

  std::string embedder;
  std::string user;
  std::string session_key;
  std::string session_bound_host;
  store::CustomDomain custom_domain;
  store::Db::Budgets budgets{0, 0, false};
  bool free_demo = false;
  bool unrestricted = false;
  bool is_admin = false;
  const FreeDemoLimits& limits = settings_.free_demo;
  const std::chrono::seconds window(limits.window_seconds);
  store::FreeDemoQuota demo_quota;
  const auto now = std::chrono::system_clock::now();
  {
    std::lock_guard lock(db_mu_);
    const auto found = db_.lookup_session_with_budgets(token, now);
    if (found) {
      is_admin = found->embedder_admin;
      budgets = found->budgets;
      embedder = found->session.embedder_id;
      user = found->session.user_id;
      unrestricted = found->session.unrestricted;
      session_key = found->session.token_hash;
      session_bound_host = found->session.custom_domain_host;
      custom_domain = found->custom_domain;
    } else {
      const auto demo_found = db_.lookup_free_demo_session(token, now);
      if (!demo_found) {
        return deny_tunnel(401, "SESSION_INVALID", "session");
      }
      free_demo = true;
      unrestricted = true;
      embedder = demo_found->embedder_id;
      user = "free-demo:" + embedder;
      session_key = user;
      const auto emb = db_.get_embedder(embedder);
      is_admin = emb.has_value() && emb->admin;
      if (!is_admin) {
        demo_quota = db_.get_free_demo_quota(embedder, now, window);
      }
    }
  }

  const std::string& effective_origin =
      request.public_origin.empty() ? settings_.public_origin : request.public_origin;
  const bool bound_to_custom_domain = !free_demo && !session_bound_host.empty();
  if (bound_to_custom_domain && !custom_domain.active()) {
    return deny_tunnel(403, "HOST_MISMATCH", "Host does not match this browse session.");
  }
  const bool use_custom_domain = bound_to_custom_domain && custom_domain.active();
  const std::string expected_host =
      use_custom_domain
          ? canonical_host(custom_domain.host, custom_domain.scheme)
          : (request.primary_host.empty() ? origin_host(effective_origin) : canonical_host(request.primary_host));
  if (!request.request_host.empty() && !expected_host.empty()) {
    const std::string actual_host =
        use_custom_domain ? canonical_host(request.request_host, custom_domain.scheme)
                          : canonical_host(request.request_host);
    if (actual_host != expected_host) {
      return deny_tunnel(403, "HOST_MISMATCH", "Host does not match this browse session.");
    }
  }

  bool active_trial = false;
  std::chrono::system_clock::time_point trial_expires_at{};
  if (!is_admin) {
    if (free_demo) {
      if (demo_quota.bytes_used >= limits.daily_bytes) {
        return deny_tunnel(403, "BYTE_LIMIT", "Free-tier daily byte limit reached.");
      }
      if (demo_quota.requests_used >= limits.daily_requests) {
        return deny_tunnel(403, "BYTE_LIMIT", "Free-tier daily request limit reached.");
      }
    } else {
      if (budgets.user_remaining <= 0) {
        return deny_tunnel(403, "BYTE_LIMIT", "byte limit");
      }
      if (!budgets.embedder_unlimited && budgets.embedder_remaining <= 0) {
        const auto phase = meter::evaluate_trial(budgets, settings_.trial_duration_seconds, now);
        if (phase == meter::TrialPhase::active) {
          active_trial = true;
          trial_expires_at = std::chrono::system_clock::time_point(
              std::chrono::duration_cast<std::chrono::system_clock::duration>(
                  std::chrono::nanoseconds(budgets.trial_started_ns) +
                  std::chrono::seconds(settings_.trial_duration_seconds)));
        } else if (phase == meter::TrialPhase::expired) {
          std::lock_guard lock(db_mu_);
          db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
          return deny_tunnel(403, "TRIAL_EXPIRED", "Trial time limit expired. Top up to continue.");
        } else if (phase == meter::TrialPhase::exhausted && budgets.trial_started_ns > 0) {
          std::lock_guard lock(db_mu_);
          db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
          return deny_tunnel(403, "BYTE_LIMIT", "Trial byte limit reached. Top up to continue.");
        } else {
          return deny_tunnel(403, "BYTE_LIMIT", "byte limit");
        }
      }
    }
  }

  std::string parsed_host;
  int parsed_port = 0;
  if (!parse_tunnel_host_port(raw_host_port, parsed_host, parsed_port)) {
    return deny_tunnel(400, "BAD_TARGET", "The tunnel target must be a valid host:port.");
  }

  const std::string dest_bare = bare_hostname(parsed_host);
  const auto self_host = [&](std::string_view origin_or_host) {
    if (origin_or_host.empty() || dest_bare.empty()) return false;
    const std::string host = origin_or_host.find("://") == std::string_view::npos
                                 ? bare_hostname(origin_or_host)
                                 : bare_hostname(origin_host(origin_or_host));
    return !host.empty() && host == dest_bare;
  };
  if (self_host(effective_origin) || self_host(request.dashboard_origin) || self_host(expected_host)) {
    return deny_tunnel(403, "ADDRESS_REFUSED", "address refused");
  }

  const bool is_allowed = tunnel_target_allowed(settings_, parsed_host, parsed_port);
  const bool operator_upstream = is_allowed && !settings_.fixture_upstream.empty();

  TunnelGrant grant;
  if (operator_upstream) {
    std::string up_host;
    int up_port = 0;
    if (!parse_fixture_upstream_endpoint(settings_.fixture_upstream, up_host, up_port)) {
      return deny_tunnel(502, "BAD_UPSTREAM", "The fixture upstream configuration is invalid.");
    }
    grant.target_host = parsed_host;
    grant.target_port = parsed_port;
    grant.connect_host = std::move(up_host);
    grant.connect_port = up_port;
    grant.operator_upstream = true;
  } else {
    const guard::HostPortCheckResult checked =
        guard::check_host_port_with_addresses(raw_host_port, cached_resolver_);
    if (checked.verdict != guard::Verdict::allow) {
      return deny_tunnel(403, "ADDRESS_REFUSED", "address refused");
    }
    if (!unrestricted && !is_allowed) {
      return deny_tunnel(403, "NOT_ALLOWED", "not allowed");
    }
    grant.target_host = checked.host;
    grant.target_port = checked.port;
    grant.connect_host = checked.host;
    grant.connect_port = checked.port;
    grant.resolved_addresses = checked.addresses;
  }

  if (!is_admin) {
    const int session_inflight_cap =
        free_demo
            ? std::max(limits.inflight_cap, 6)
            : (settings_.demo_mode && !unrestricted && !settings_.inflight_set)
                  ? settings_.demo_inflight_cap
                  : settings_.inflight_cap;
    if (!inflight_.try_acquire(session_key, session_inflight_cap)) {
      return deny_tunnel(503, "BUSY", "busy");
    }
    grant.slot = TunnelSlot(&inflight_, session_key);
  }

  grant.ok = true;
  grant.ws_accept = std::move(ws_accept);
  grant.ws_protocol = std::move(ws_protocol);
  grant.embedder_id = std::move(embedder);
  grant.user_id = std::move(user);
  grant.session_key = std::move(session_key);
  grant.is_admin = is_admin;
  grant.is_free_demo = free_demo;
  grant.embedder_unlimited = budgets.embedder_unlimited;
  grant.using_trial = active_trial;
  grant.trial_expires_at = trial_expires_at;
  if (is_admin) {
    grant.remaining_budget = -1;
  } else if (free_demo) {
    grant.remaining_budget = std::max<std::int64_t>(0, limits.daily_bytes - demo_quota.bytes_used);
  } else if (budgets.embedder_unlimited) {
    grant.remaining_budget = budgets.user_remaining;
  } else if (active_trial) {
    grant.remaining_budget = std::min(budgets.user_remaining, budgets.trial_remaining_bytes);
  } else {
    grant.remaining_budget = std::min(budgets.user_remaining, budgets.embedder_remaining);
  }
  return grant;
}

bool Service::authorize_session_core(const Request& request, std::string_view token, bool deny_demo_token,
                                     bool check_free_rpm, TunnelGrant& out_grant) {
  out_grant = TunnelGrant{};
  if (token.empty()) {
    out_grant = deny_tunnel(401, "SESSION_INVALID", "session");
    return false;
  }

  std::string embedder;
  std::string user;
  std::string session_key;
  std::string session_bound_host;
  store::CustomDomain custom_domain;
  store::Db::Budgets budgets{0, 0, false};
  bool free_demo = false;
  bool unrestricted = false;
  bool is_admin = false;
  const FreeDemoLimits& limits = settings_.free_demo;
  const std::chrono::seconds window(limits.window_seconds);
  store::FreeDemoQuota demo_quota;
  const auto now = std::chrono::system_clock::now();
  {
    std::lock_guard lock(db_mu_);
    const auto found = db_.lookup_session_with_budgets(token, now);
    if (found) {
      is_admin = found->embedder_admin;
      budgets = found->budgets;
      embedder = found->session.embedder_id;
      user = found->session.user_id;
      unrestricted = found->session.unrestricted;
      session_key = found->session.token_hash;
      session_bound_host = found->session.custom_domain_host;
      custom_domain = found->custom_domain;
    } else {
      const auto demo_found = db_.lookup_free_demo_session(token, now);
      if (!demo_found) {
        out_grant = deny_tunnel(401, "SESSION_INVALID", "session");
        return false;
      }
      free_demo = true;
      unrestricted = true;
      embedder = demo_found->embedder_id;
      user = "free-demo:" + embedder;
      session_key = user;
      const auto emb = db_.get_embedder(embedder);
      is_admin = emb.has_value() && emb->admin;
      if (!is_admin) {
        demo_quota = db_.get_free_demo_quota(embedder, now, window);
      }
    }
  }

  const std::string& effective_origin =
      request.public_origin.empty() ? settings_.public_origin : request.public_origin;
  const std::string dashboard_origin =
      request.dashboard_origin.empty() ? settings_.dashboard_origin : request.dashboard_origin;
  const bool bound_to_custom_domain = !free_demo && !session_bound_host.empty();
  if (bound_to_custom_domain && !custom_domain.active()) {
    out_grant = deny_tunnel(403, "HOST_MISMATCH", "Host does not match this browse session.");
    return false;
  }
  const bool use_custom_domain = bound_to_custom_domain && custom_domain.active();
  const std::string expected_host =
      use_custom_domain
          ? canonical_host(custom_domain.host, custom_domain.scheme)
          : (request.primary_host.empty() ? origin_host(effective_origin) : canonical_host(request.primary_host));
  if (!request.request_host.empty() && !expected_host.empty()) {
    const std::string actual_host =
        use_custom_domain ? canonical_host(request.request_host, custom_domain.scheme)
                          : canonical_host(request.request_host);
    if (actual_host != expected_host) {
      out_grant = deny_tunnel(403, "HOST_MISMATCH", "Host does not match this browse session.");
      return false;
    }
  }

  if (deny_demo_token && token == "demo") {
    out_grant = deny_tunnel(403, "DEMO_RESTRICTED",
                            "Remote browser is disabled for the anonymous demo fixture token.");
    return false;
  }

  bool active_trial = false;
  std::chrono::system_clock::time_point trial_expires_at{};
  if (!is_admin) {
    if (free_demo) {
      if (demo_quota.bytes_used >= limits.daily_bytes) {
        out_grant = deny_tunnel(403, "BYTE_LIMIT", "Free-tier daily byte limit reached.");
        return false;
      }
      if (demo_quota.requests_used >= limits.daily_requests) {
        out_grant = deny_tunnel(403, "BYTE_LIMIT", "Free-tier daily request limit reached.");
        return false;
      }
      if (check_free_rpm && free_demo_requests_last_minute(embedder) >= limits.requests_per_minute) {
        out_grant = deny_tunnel(429, "RATE_LIMIT",
                                "Free-tier rate limit reached. Wait a moment and try again.");
        return false;
      }
    } else {
      if (budgets.user_remaining <= 0) {
        out_grant = deny_tunnel(403, "BYTE_LIMIT", "byte limit");
        return false;
      }
      if (!budgets.embedder_unlimited && budgets.embedder_remaining <= 0) {
        const auto phase = meter::evaluate_trial(budgets, settings_.trial_duration_seconds, now);
        if (phase == meter::TrialPhase::active) {
          active_trial = true;
          trial_expires_at = std::chrono::system_clock::time_point(
              std::chrono::duration_cast<std::chrono::system_clock::duration>(
                  std::chrono::nanoseconds(budgets.trial_started_ns) +
                  std::chrono::seconds(settings_.trial_duration_seconds)));
        } else if (phase == meter::TrialPhase::expired) {
          std::lock_guard lock(db_mu_);
          db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
          out_grant = deny_tunnel(403, "TRIAL_EXPIRED", "Trial time limit expired. Top up to continue.");
          return false;
        } else if (phase == meter::TrialPhase::exhausted && budgets.trial_started_ns > 0) {
          std::lock_guard lock(db_mu_);
          db_.expire_embedder_trial_if_needed(embedder, settings_.trial_duration_seconds, now);
          out_grant = deny_tunnel(403, "BYTE_LIMIT", "Trial byte limit reached. Top up to continue.");
          return false;
        } else {
          out_grant = deny_tunnel(403, "BYTE_LIMIT", "byte limit");
          return false;
        }
      }
    }
  }

  out_grant.ok = true;
  out_grant.embedder_id = std::move(embedder);
  out_grant.user_id = std::move(user);
  out_grant.session_key = std::move(session_key);
  out_grant.is_admin = is_admin;
  out_grant.is_free_demo = free_demo;
  out_grant.embedder_unlimited = budgets.embedder_unlimited;
  out_grant.unrestricted = unrestricted;
  out_grant.using_trial = active_trial;
  out_grant.trial_expires_at = trial_expires_at;
  out_grant.effective_origin = effective_origin;
  out_grant.dashboard_origin = dashboard_origin;
  out_grant.expected_host = expected_host;
  if (is_admin) {
    out_grant.remaining_budget = -1;
  } else if (free_demo) {
    out_grant.remaining_budget = std::max<std::int64_t>(0, limits.daily_bytes - demo_quota.bytes_used);
  } else if (budgets.embedder_unlimited) {
    out_grant.remaining_budget = budgets.user_remaining;
  } else if (active_trial) {
    out_grant.remaining_budget = std::min(budgets.user_remaining, budgets.trial_remaining_bytes);
  } else {
    out_grant.remaining_budget = std::min(budgets.user_remaining, budgets.embedder_remaining);
  }
  return true;
}

TunnelGrant Service::authorize_mux(const Request& request) {
  std::string token;
  if (!parse_mux_request_target(request.target, token)) {
    return deny_tunnel(400, "BAD_TARGET", "The multiplexed tunnel URL must be /t/<token>/mux.");
  }

  const std::string method = request.method.empty() ? std::string("GET") : upper_copy(request.method);
  if (method != "GET") {
    return deny_tunnel(405, "METHOD_NOT_ALLOWED", "Tunnel upgrade requires HTTP GET.");
  }

  std::string ws_accept;
  std::string ws_protocol;
  if (!validate_websocket_upgrade(request.headers, ws_accept, ws_protocol, k_mux_subprotocol)) {
    return deny_tunnel(426, "UPGRADE_REQUIRED",
                       "WebSocket upgrade required (Sec-WebSocket-Protocol: wormhole-tunnel-mux-v1).");
  }

  TunnelGrant grant;
  if (!authorize_session_core(request, token, /*deny_demo_token=*/false, /*check_free_rpm=*/false, grant)) {
    return grant;
  }
  grant.ws_accept = std::move(ws_accept);
  grant.ws_protocol = std::move(ws_protocol);
  return grant;
}

bool Service::authorize_remote_browser(const Request& req, std::string_view token,
                                       bool require_ws_upgrade, TunnelGrant& out_grant) {
  out_grant = TunnelGrant{};

  const std::string method = req.method.empty() ? std::string("GET") : upper_copy(req.method);
  if (method != "GET") {
    out_grant = deny_tunnel(405, "METHOD_NOT_ALLOWED", "Remote browser endpoint requires HTTP GET.");
    return false;
  }

  if (!authorize_session_core(req, token, /*deny_demo_token=*/true, /*check_free_rpm=*/true, out_grant)) {
    return false;
  }

  if (require_ws_upgrade) {
    std::string ws_accept;
    std::string ws_protocol;
    if (!validate_websocket_upgrade(req.headers, ws_accept, ws_protocol, k_remote_subprotocol)) {
      out_grant = deny_tunnel(
          426, "UPGRADE_REQUIRED",
          "WebSocket upgrade required (Sec-WebSocket-Protocol: wormhole-remote-v1).");
      return false;
    }

    if (!out_grant.is_admin) {
      if (out_grant.is_free_demo) {
        const FreeDemoLimits& limits = settings_.free_demo;
        {
          std::lock_guard lock(free_mu_);
          const auto steady_now = std::chrono::steady_clock::now();
          auto& dq = free_rpm_[out_grant.embedder_id];
          const auto cutoff = steady_now - std::chrono::seconds(60);
          while (!dq.empty() && dq.front() <= cutoff) {
            dq.pop_front();
          }
          if (static_cast<int>(dq.size()) >= limits.requests_per_minute) {
            out_grant = deny_tunnel(429, "RATE_LIMIT",
                                    "Free-tier rate limit reached. Wait a moment and try again.");
            return false;
          }
          dq.push_back(steady_now);
        }
        {
          std::lock_guard lock(db_mu_);
          db_.record_free_demo_usage(out_grant.embedder_id, 0, 0, std::chrono::system_clock::now(),
                                     std::chrono::seconds(limits.window_seconds), 1);
        }
      }

      const int session_inflight_cap =
          out_grant.is_free_demo
              ? std::max(settings_.free_demo.inflight_cap, 6)
              : (settings_.demo_mode && !out_grant.unrestricted && !settings_.inflight_set)
                    ? settings_.demo_inflight_cap
                    : settings_.inflight_cap;
      if (!inflight_.try_acquire(out_grant.session_key, session_inflight_cap)) {
        out_grant = deny_tunnel(503, "BUSY", "busy");
        return false;
      }
      out_grant.slot = TunnelSlot(&inflight_, out_grant.session_key);
    }

    out_grant.ws_accept = std::move(ws_accept);
    out_grant.ws_protocol = std::move(ws_protocol);
  }

  return true;
}

bool Service::record_remote_bytes(const TunnelGrant& grant, std::int64_t bytes,
                                  std::int64_t* remaining_out) {
  if (!grant.ok) {
    if (remaining_out != nullptr) *remaining_out = 0;
    return false;
  }
  std::int64_t remaining = 0;
  const std::int64_t safe_bytes = bytes > 0 ? bytes : 0;
  const bool funded =
      grant.is_free_demo
          ? record_free_demo_tunnel_bytes(grant.embedder_id, 0, safe_bytes, 0, grant.is_admin, remaining)
          : record_tunnel_bytes(grant.user_id, grant.embedder_id, 0, safe_bytes, grant.is_admin, remaining);
  if (remaining_out != nullptr) *remaining_out = remaining;
  return funded;
}

TunnelGrant Service::authorize_mux_stream(const TunnelGrant& session, std::string host, int port) {
  if (host.empty() || host.size() > k_mux_max_host || port <= 0 || port > 65535) {
    return deny_tunnel(400, "BAD_TARGET", "The tunnel target must be a valid host:port.");
  }
  for (char& ch : host) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }

  if (!session.is_admin) {
    std::int64_t remaining = 0;
    const bool funded = session.is_free_demo
                            ? record_free_demo_tunnel_bytes(session.embedder_id, 0, 0, 0, false, remaining)
                            : record_tunnel_bytes(session.user_id, session.embedder_id, 0, 0, false, remaining);
    if (!funded) return deny_tunnel(403, "BYTE_LIMIT", "byte limit");
    if (session.is_free_demo) {
      std::lock_guard lock(db_mu_);
      const auto quota = db_.get_free_demo_quota(session.embedder_id, std::chrono::system_clock::now(),
                                                 std::chrono::seconds(settings_.free_demo.window_seconds));
      if (quota.requests_used >= settings_.free_demo.daily_requests) {
        return deny_tunnel(403, "BYTE_LIMIT", "Free-tier daily request limit reached.");
      }
    }
  }

  const std::string raw_host_port =
      host.find(':') == std::string::npos ? host + ":" + std::to_string(port)
                                          : "[" + host + "]:" + std::to_string(port);

  const std::string dest_bare = bare_hostname(host);
  const auto self_host = [&](std::string_view origin_or_host) {
    if (origin_or_host.empty() || dest_bare.empty()) return false;
    const std::string checked = origin_or_host.find("://") == std::string_view::npos
                                    ? bare_hostname(origin_or_host)
                                    : bare_hostname(origin_host(origin_or_host));
    return !checked.empty() && checked == dest_bare;
  };
  if (self_host(session.effective_origin) || self_host(session.dashboard_origin) || self_host(session.expected_host)) {
    return deny_tunnel(403, "ADDRESS_REFUSED", "address refused");
  }

  const bool is_allowed = tunnel_target_allowed(settings_, host, port);
  const bool operator_upstream = is_allowed && !settings_.fixture_upstream.empty();

  TunnelGrant grant;
  if (operator_upstream) {
    std::string up_host;
    int up_port = 0;
    if (!parse_fixture_upstream_endpoint(settings_.fixture_upstream, up_host, up_port)) {
      return deny_tunnel(502, "BAD_UPSTREAM", "The fixture upstream configuration is invalid.");
    }
    grant.target_host = host;
    grant.target_port = port;
    grant.connect_host = std::move(up_host);
    grant.connect_port = up_port;
    grant.operator_upstream = true;
  } else {
    const guard::HostPortCheckResult checked =
        guard::check_host_port_with_addresses(raw_host_port, cached_resolver_);
    if (checked.verdict != guard::Verdict::allow) {
      return deny_tunnel(403, "ADDRESS_REFUSED", "address refused");
    }
    if (!session.unrestricted && !is_allowed) {
      return deny_tunnel(403, "NOT_ALLOWED", "not allowed");
    }
    grant.target_host = checked.host;
    grant.target_port = checked.port;
    grant.connect_host = checked.host;
    grant.connect_port = checked.port;
    grant.resolved_addresses = checked.addresses;
  }

  if (!session.is_admin) {
    const int session_inflight_cap =
        session.is_free_demo
            ? std::max(settings_.free_demo.inflight_cap, 6)
            : (settings_.demo_mode && !session.unrestricted && !settings_.inflight_set)
                  ? settings_.demo_inflight_cap
                  : settings_.inflight_cap;
    if (!inflight_.try_acquire(session.session_key, session_inflight_cap)) {
      return deny_tunnel(503, "BUSY", "busy");
    }
    grant.slot = TunnelSlot(&inflight_, session.session_key);
  }

  grant.ok = true;
  grant.embedder_id = session.embedder_id;
  grant.user_id = session.user_id;
  grant.session_key = session.session_key;
  grant.is_admin = session.is_admin;
  grant.is_free_demo = session.is_free_demo;
  grant.embedder_unlimited = session.embedder_unlimited;
  grant.unrestricted = session.unrestricted;
  grant.using_trial = session.using_trial;
  grant.trial_expires_at = session.trial_expires_at;
  grant.remaining_budget = session.remaining_budget;
  return grant;
}

bool Service::record_tunnel_bytes(std::string_view user_id, std::string_view embedder_id,
                                  std::int64_t upstream_bytes, std::int64_t downstream_bytes,
                                  bool is_admin, std::int64_t& remaining_after) {
  std::lock_guard lock(db_mu_);
  if (upstream_bytes > 0 || downstream_bytes > 0) {
    db_.apply_bytes(user_id, embedder_id, upstream_bytes, downstream_bytes);
  }
  if (is_admin) {
    remaining_after = -1;
    return true;
  }
  const auto now = std::chrono::system_clock::now();
  const store::Db::Budgets b = db_.budgets(user_id, embedder_id);
  if (b.user_remaining <= 0) {
    remaining_after = 0;
    return false;
  }
  if (b.embedder_unlimited) {
    remaining_after = b.user_remaining;
    return true;
  }
  if (b.embedder_remaining > 0) {
    remaining_after = std::min(b.user_remaining, b.embedder_remaining);
    return true;
  }
  const auto phase = meter::evaluate_trial(b, settings_.trial_duration_seconds, now);
  if (phase == meter::TrialPhase::active) {
    remaining_after = std::min(b.user_remaining, b.trial_remaining_bytes);
    return remaining_after > 0;
  }
  if (phase == meter::TrialPhase::expired || phase == meter::TrialPhase::exhausted) {
    db_.expire_embedder_trial_if_needed(embedder_id, settings_.trial_duration_seconds, now);
  }
  remaining_after = 0;
  return false;
}

bool Service::record_free_demo_tunnel_bytes(std::string_view embedder_id,
                                            std::int64_t upstream_bytes,
                                            std::int64_t downstream_bytes,
                                            std::int64_t request_delta,
                                            bool is_admin,
                                            std::int64_t& remaining_after) {
  std::lock_guard lock(db_mu_);
  const FreeDemoLimits& limits = settings_.free_demo;
  const std::chrono::seconds window(limits.window_seconds);
  const auto now = std::chrono::system_clock::now();
  store::Db::FreeDemoQuota quota;
  if (upstream_bytes > 0 || downstream_bytes > 0 || request_delta > 0) {
    quota = db_.record_free_demo_usage(embedder_id, upstream_bytes, downstream_bytes, now, window, request_delta);
  } else {
    quota = db_.get_free_demo_quota(embedder_id, now, window);
  }
  if (is_admin) {
    remaining_after = -1;
    return true;
  }
  remaining_after = std::max<std::int64_t>(0, limits.daily_bytes - quota.bytes_used);
  return remaining_after > 0;
}

}  // namespace wormhole::proxy
