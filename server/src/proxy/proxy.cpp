#include "proxy.hpp"

#include "guard/guard.hpp"
#include "rewriter/rewriter.hpp"

#include <cctype>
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

void restore_scheme_slash(std::string& url) {
  if (ascii_istarts_with(url, "https:/") && url.size() > 7 && url[7] != '/') {
    url.insert(7, 1, '/');
  } else if (ascii_istarts_with(url, "http:/") && url.size() > 6 && url[6] != '/') {
    url.insert(6, 1, '/');
  }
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
  const std::string_view bare = without_fragment_view(absolute);
  const auto hash = absolute.find('#');
  const std::string_view fragment = hash == std::string_view::npos ? std::string_view{} : absolute.substr(hash);
  std::string out;
  out.reserve(settings.public_origin.size() + 4 + token.size() + bare.size() + fragment.size());
  out += settings.public_origin;
  out += "/p/";
  out += token;
  out.push_back('/');
  out += bare;
  out += fragment;
  return out;
}

std::string resolve_location(std::string_view base, std::string_view location) {
  const auto scheme_end = location.find("://");
  const auto delim = location.find_first_of("/?#");
  if (scheme_end != std::string_view::npos && (delim == std::string_view::npos || scheme_end < delim)) {
    return std::string(location);
  }
  UrlParts parts;
  if (!split_url(base, parts)) return std::string(location);
  if (location.rfind("//", 0) == 0) {
    return parts.scheme + ":" + std::string(location);
  }
  const bool default_port = (parts.scheme == "http" && parts.port == 80) ||
                            (parts.scheme == "https" && parts.port == 443);
  const std::string port_suffix = default_port ? std::string() : ":" + std::to_string(parts.port);
  if (!location.empty() && location.front() == '/') {
    return parts.scheme + "://" + parts.host + port_suffix + std::string(location);
  }
  const auto slash = parts.path.rfind('/');
  const std::string dir = slash == std::string::npos ? "/" : parts.path.substr(0, slash + 1);
  return parts.scheme + "://" + parts.host + port_suffix + dir + std::string(location);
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
  std::string target(rest.substr(slash + 1));
  restore_scheme_slash(target);
  if (!http_scheme(target)) {
    return page(403, "address refused");
  }

  std::string embedder;
  std::string user;
  std::string session_key;
  bool free_demo = false;
  bool unrestricted = false;
  bool is_admin = false;
  const auto now = std::chrono::system_clock::now();
  {
    std::lock_guard lock(db_mu_);
    const auto found = db_.lookup_session_with_budgets(token, now);
    if (found) {
      is_admin = found->embedder_admin;
      if (!is_admin && !meter::may_start(found->budgets)) return page(403, "byte limit");
      embedder = found->session.embedder_id;
      user = found->session.user_id;
      unrestricted = found->session.unrestricted;
      session_key = found->session.token_hash;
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

  const std::string_view bare_target = without_fragment_view(target);
  const bool is_allowed = allowed(settings_, target);
  const bool operator_upstream = is_allowed && !settings_.fixture_upstream.empty();
  const bool no_custom_upstream = (free_demo || is_allowed) && settings_.fixture_upstream.empty();
  const bool builtin_page = no_custom_upstream && bare_target == "https://fixture.local/page";
  const bool builtin_next = no_custom_upstream && bare_target == "https://fixture.local/next";
  const bool builtin_style = no_custom_upstream && bare_target == "https://fixture.local/style.css";
  const bool builtin = builtin_page || builtin_next || builtin_style;
  if (!operator_upstream && !builtin) {
    if (guard::check_url(bare_target, resolver_) != guard::Verdict::allow) {
      return page(403, "address refused");
    }
    if (!free_demo && !unrestricted && !is_allowed) return page(403, "not allowed");
  }

  const FreeDemoLimits& limits = settings_.free_demo;
  const std::chrono::seconds window(limits.window_seconds);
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
    if (!inflight_.try_acquire(session_key)) return page(503, "busy");
    release.inflight = &inflight_;
    release.key = session_key;
  }

  const std::string jar_key = free_demo ? ("free-demo:" + embedder) : user;
  std::string cookie;
  if (!builtin) {
    std::lock_guard lock(jar_mu_);
    cookie = jar_.cookie_header(jar_key, bare_target, std::chrono::system_clock::now());
  }

  UpstreamReply upstream;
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
    UrlParts target_parts;
    if (!split_url(target, target_parts)) return page(400, "The target URL is not usable.");
    UpstreamCall call;
    call.method = method;
    const bool default_port = (target_parts.scheme == "http" && target_parts.port == 80) ||
                              (target_parts.scheme == "https" && target_parts.port == 443);
    call.host_header =
        default_port ? target_parts.host : target_parts.host + ":" + std::to_string(target_parts.port);
    call.path_and_query = target_parts.path.empty() ? "/" : target_parts.path;
    call.body = request.body;
    call.max_body = is_admin ? -1 : (free_demo ? limits.max_body : settings_.max_body);
    if (operator_upstream) {
      call.connect_url = settings_.fixture_upstream;
    } else {
      call.connect_url = target_parts.scheme + "://" + target_parts.host + ":" + std::to_string(target_parts.port);
    }
    const std::string_view accept = header_value_view(request.headers, "accept");
    const std::string_view language = header_value_view(request.headers, "accept-language");
    const std::string_view type = header_value_view(request.headers, "content-type");
    const std::string_view user_agent = header_value_view(request.headers, "user-agent");
    if (!accept.empty()) call.headers.emplace_back("Accept", std::string(accept));
    if (!language.empty()) call.headers.emplace_back("Accept-Language", std::string(language));
    if (!type.empty()) call.headers.emplace_back("Content-Type", std::string(type));
    if (!user_agent.empty()) call.headers.emplace_back("User-Agent", std::string(user_agent));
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
    bool has_set_cookie = false;
    for (const auto& header : upstream.headers) {
      if (ascii_iequal(header.first, "set-cookie")) {
        has_set_cookie = true;
        break;
      }
    }
    if (has_set_cookie) {
      const std::string target_host = host_of(target);
      const auto jar_now = std::chrono::system_clock::now();
      std::lock_guard lock(jar_mu_);
      for (const auto& header : upstream.headers) {
        if (ascii_iequal(header.first, "set-cookie")) {
          jar_.store(jar_key, target_host, header.second, jar_now);
        }
      }
      if (persist_jar_) persist_jar_();
    }
  }

  Response response;
  response.status = upstream.status == 0 ? 502 : upstream.status;
  if (response.status >= 300 && response.status < 400) {
    const std::string_view location = header_value_view(upstream.headers, "location");
    if (!location.empty()) {
      const std::string absolute = resolve_location(document_url, location);
      if (!http_scheme(absolute) ||
          guard::check_url(without_fragment_view(absolute), resolver_) != guard::Verdict::allow) {
        record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
        return page(403, "address refused");
      }
      response.headers.emplace_back("Location", proxy_url(settings_, token, absolute));
    }
  } else {
    const std::string_view content_type = header_value_view(upstream.headers, "content-type");
    const std::string type = media_type(content_type);
    if (free_demo && !is_admin && is_blocked_free_demo_type(type)) {
      record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
      return page(403, "Free tier blocks audio, video, and binary downloads.");
    }
    const std::string charset = charset_of(content_type);
    rewriter::Input input;
    input.body = upstream.body;
    input.content_type = type;
    input.charset = charset;
    input.browse_token = token;
    input.public_origin = settings_.public_origin;
    input.document_url = document_url;
    rewriter::Result rewritten = rewriter::rewrite(input);
    response.body = rewritten.passthrough ? std::move(upstream.body) : std::move(rewritten.body);
    if (!content_type.empty()) response.content_type.assign(content_type);
  }

  record_usage(static_cast<std::int64_t>(request.body.size()), upstream.bytes_read);
  return response;
}

}  // namespace wormhole::proxy
