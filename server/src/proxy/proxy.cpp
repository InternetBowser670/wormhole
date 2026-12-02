#include "proxy.hpp"

#include "guard/guard.hpp"
#include "rewriter/rewriter.hpp"

#include <cctype>
#include <chrono>
#include <optional>
#include <sstream>
#include <utility>

namespace wormhole::proxy {
namespace {

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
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

std::string header_value(const Headers& headers, std::string_view name) {
  const std::string want = lower_copy(name);
  for (const auto& header : headers) {
    if (lower_copy(header.first) == want) return header.second;
  }
  return {};
}

std::string without_fragment(std::string_view url) {
  const auto hash = url.find('#');
  if (hash == std::string_view::npos) return std::string(url);
  return std::string(url.substr(0, hash));
}

void restore_scheme_slash(std::string& url) {
  const std::string lower = lower_copy(url);
  if (lower.rfind("https:/", 0) == 0 && url.size() > 7 && url[7] != '/') {
    url.insert(7, 1, '/');
  } else if (lower.rfind("http:/", 0) == 0 && url.size() > 6 && url[6] != '/') {
    url.insert(6, 1, '/');
  }
}

bool http_scheme(std::string_view url) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos) return false;
  const std::string scheme = lower_copy(url.substr(0, mark));
  return scheme == "http" || scheme == "https";
}

bool allowed(const Settings& settings, std::string_view url) {
  const std::string bare = without_fragment(url);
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
  const auto slash = rest.find('/');
  const std::string_view hostport = slash == std::string_view::npos ? rest : rest.substr(0, slash);
  out.path = slash == std::string_view::npos ? "/" : std::string(rest.substr(slash));
  const auto hash = out.path.find('#');
  if (hash != std::string::npos) out.path.resize(hash);
  if (hostport.empty()) return false;
  const auto colon = hostport.rfind(':');
  if (colon != std::string_view::npos && hostport.find(':') == colon) {
    out.host = std::string(hostport.substr(0, colon));
    try {
      out.port = std::stoi(std::string(hostport.substr(colon + 1)));
    } catch (...) {
      return false;
    }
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

std::string host_of(std::string_view url) {
  UrlParts parts;
  if (!split_url(url, parts)) return {};
  return parts.host;
}

std::string proxy_url(const Settings& settings, std::string_view token, std::string_view absolute) {
  const std::string bare = without_fragment(absolute);
  std::string fragment;
  const auto hash = absolute.find('#');
  if (hash != std::string_view::npos) fragment = std::string(absolute.substr(hash));
  return settings.public_origin + "/p/" + std::string(token) + "/" + bare + fragment;
}

std::string resolve_location(std::string_view base, std::string_view location) {
  if (location.find("://") != std::string_view::npos) return std::string(location);
  UrlParts parts;
  if (!split_url(base, parts)) return std::string(location);
  if (!location.empty() && location.front() == '/') {
    return parts.scheme + "://" + parts.host + (parts.port == 80 || parts.port == 443 ? "" : ":" + std::to_string(parts.port)) +
           std::string(location);
  }
  const auto slash = parts.path.rfind('/');
  const std::string dir = slash == std::string::npos ? "/" : parts.path.substr(0, slash + 1);
  return parts.scheme + "://" + parts.host + dir + std::string(location);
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

Service::Service(store::Db& db, jar::Jar& jar, Settings settings, std::function<void()> persist_jar, guard::Resolver resolver)
    : db_(db),
      jar_(jar),
      settings_(std::move(settings)),
      inflight_(settings_.inflight_cap),
      persist_jar_(std::move(persist_jar)),
      resolver_(std::move(resolver)) {}

Response Service::handle(const Request& request, const Upstream& fetch) {
  if (request.target.rfind("/p/", 0) != 0) {
    return page(404, "Not found.");
  }
  const std::string_view rest(request.target.data() + 3, request.target.size() - 3);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0) {
    return page(400, "The proxy URL is missing a target.");
  }
  const std::string token(rest.substr(0, slash));
  std::string target(rest.substr(slash + 1));
  restore_scheme_slash(target);
  if (!http_scheme(target)) {
    return page(403, "address refused");
  }

  std::string embedder;
  std::string user;
  {
    std::lock_guard lock(mu_);
    const auto session = db_.lookup_session(token, std::chrono::system_clock::now());
    if (!session) return page(401, "session");
    embedder = session->embedder_id;
    user = session->user_id;
    store::Db::Budgets budgets;
    try {
      budgets = db_.budgets(user, embedder);
    } catch (const std::exception&) {
      return page(401, "session");
    }
    if (!meter::may_start(budgets)) return page(403, "byte limit");
  }

  const std::string bare_target = without_fragment(target);
  const bool operator_upstream = allowed(settings_, target) && !settings_.fixture_upstream.empty();
  const bool builtin_page =
      allowed(settings_, target) && settings_.fixture_upstream.empty() && bare_target == "https://fixture.local/page";
  const bool builtin_next =
      allowed(settings_, target) && settings_.fixture_upstream.empty() && bare_target == "https://fixture.local/next";
  const bool builtin_style = allowed(settings_, target) && settings_.fixture_upstream.empty() &&
                             bare_target == "https://fixture.local/style.css";
  const bool builtin = builtin_page || builtin_next || builtin_style;
  if (!operator_upstream && !builtin) {
    if (guard::check_url(bare_target, resolver_) != guard::Verdict::allow) {
      return page(403, "address refused");
    }
    if (!allowed(settings_, target)) return page(403, "not allowed");
  }

  if (!inflight_.try_acquire()) return page(503, "busy");
  struct Release {
    meter::Inflight& inflight;
    ~Release() { inflight.release(); }
  } release{inflight_};

  std::string cookie;
  {
    std::lock_guard lock(mu_);
    cookie = jar_.cookie_header(user, bare_target, std::chrono::system_clock::now());
  }

  UpstreamReply upstream;
  std::string document_url = bare_target;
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
    UrlParts target_parts;
    if (!split_url(target, target_parts)) return page(400, "The target URL is not usable.");
    UpstreamCall call;
    call.method = request.method.empty() ? "GET" : request.method;
    call.host_header = target_parts.host;
    call.path_and_query = target_parts.path.empty() ? "/" : target_parts.path;
    call.body = request.body;
    call.max_body = settings_.max_body;
    if (operator_upstream) {
      call.connect_url = settings_.fixture_upstream;
    } else {
      call.connect_url = target_parts.scheme + "://" + target_parts.host + ":" + std::to_string(target_parts.port);
    }
    const std::string accept = header_value(request.headers, "accept");
    const std::string language = header_value(request.headers, "accept-language");
    const std::string type = header_value(request.headers, "content-type");
    if (!accept.empty()) call.headers.push_back({"Accept", accept});
    if (!language.empty()) call.headers.push_back({"Accept-Language", language});
    if (!type.empty()) call.headers.push_back({"Content-Type", type});
    if (!cookie.empty()) call.headers.push_back({"Cookie", cookie});
    upstream = fetch(call);
    if (!upstream.error.empty()) return page(502, upstream.error);
  }

  if (upstream.too_big) {
    std::lock_guard lock(mu_);
    db_.apply_bytes(user, embedder, static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
    return page(502, "The response was larger than the cap.");
  }

  for (const auto& header : upstream.headers) {
    if (lower_copy(header.first) == "set-cookie") {
      std::lock_guard lock(mu_);
      jar_.store(user, host_of(target), header.second, std::chrono::system_clock::now());
      if (persist_jar_) persist_jar_();
    }
  }

  Response response;
  response.status = upstream.status == 0 ? 502 : upstream.status;
  if (response.status >= 300 && response.status < 400) {
    const std::string location = header_value(upstream.headers, "location");
    if (!location.empty()) {
      const std::string absolute = resolve_location(document_url, location);
      if (!http_scheme(absolute) ||
          guard::check_url(without_fragment(absolute), resolver_) != guard::Verdict::allow) {
        std::lock_guard lock(mu_);
        db_.apply_bytes(user, embedder, static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
        return page(403, "address refused");
      }
      response.headers.push_back({"Location", proxy_url(settings_, token, absolute)});
    }
  } else {
    const std::string content_type = header_value(upstream.headers, "content-type");
    const std::string type = media_type(content_type);
    const std::string charset = charset_of(content_type);
    rewriter::Input input;
    input.body = upstream.body;
    input.content_type = type;
    input.charset = charset;
    input.browse_token = token;
    input.public_origin = settings_.public_origin;
    input.document_url = document_url;
    const rewriter::Result rewritten = rewriter::rewrite(input);
    response.body = rewritten.passthrough ? upstream.body : rewritten.body;
    if (!content_type.empty()) response.content_type = content_type;
  }

  {
    std::lock_guard lock(mu_);
    db_.apply_bytes(user, embedder, static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
  }
  return response;
}

}  // namespace wormhole::proxy
