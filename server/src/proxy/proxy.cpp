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
  response.body = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body><p>";
  response.body += html_escape(text);
  response.body += "</p></body></html>";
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
    "<!DOCTYPE html><html lang=\"en\"><head><title>Fixture</title></head>"
    "<body><p>fixture-ok</p><a href=\"/next\">next</a></body></html>";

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
  const std::string target(rest.substr(slash + 1));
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

  const bool operator_upstream = allowed(settings_, target) && !settings_.fixture_upstream.empty();
  const bool builtin = allowed(settings_, target) && settings_.fixture_upstream.empty() &&
                       without_fragment(target) == "https://fixture.local/page";
  if (!operator_upstream && !builtin) {
    if (guard::check_url(without_fragment(target), resolver_) != guard::Verdict::allow) {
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
    cookie = jar_.cookie_header(user, without_fragment(target), std::chrono::system_clock::now());
  }

  UpstreamReply upstream;
  std::string document_url = without_fragment(target);
  if (builtin) {
    upstream.status = 200;
    upstream.headers.push_back({"Content-Type", "text/html; charset=utf-8"});
    upstream.body = k_builtin_fixture;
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
