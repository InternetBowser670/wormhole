#pragma once

#include "proxy/proxy.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace wormhole::http {

struct Incoming {
  std::string method;
  std::string target;
  proxy::Headers headers;
  std::string body;
  bool keep_alive = false;
  std::string peer_ip;
  std::string client_ip;
  std::string raw_host;
  std::string request_host;
  std::string effective_origin;
  std::string effective_host;
  std::string effective_proto;
  bool trusted_proxy = false;
  bool has_forwarded_host = false;
};

struct HttpResponse {
  int status = 200;
  std::string content_type = "text/html; charset=utf-8";
  proxy::Headers headers;
  std::string body;
  bool head_only = false;
  bool close_connection = false;
};

struct StaticHit {
  int status = 404;
  std::string location;
  std::string content_type = "text/html; charset=utf-8";
  std::string body;
};

class StaticCache {
 public:
  explicit StaticCache(const std::filesystem::path& web_root);

  StaticHit serve(std::string_view url_path, std::string_view query);
  // Fast non-blocking lookup for cached regular files (used on the reactor fast path).
  std::optional<StaticHit> try_get_cached(std::string_view url_path) const;

 private:
  struct Entry {
    std::string content_type;
    std::string body;
    std::chrono::steady_clock::time_point expires;
  };

  std::filesystem::path root_canon_;
  mutable std::shared_mutex mu_;
  std::unordered_map<std::string, Entry> entries_;
};

std::string_view server_version() noexcept;
bool parse_i64(std::string_view text, std::int64_t& out);
bool ascii_iequal(std::string_view a, std::string_view b);
std::string header_value(const proxy::Headers& headers, std::string_view name);
std::string html_page(std::string_view text);
std::string html_escape(std::string_view text);
std::string js_quote(std::string_view text);
bool percent_decode(std::string_view in, std::string& out);
std::string derive_dashboard_origin(std::string_view public_origin);

}  // namespace wormhole::http
