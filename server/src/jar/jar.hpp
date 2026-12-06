#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::jar {

// Serialized cookie record shared between the cookie-rule helpers and the persistent store.
struct CookieRecord {
  std::string user_id;
  std::string name;
  std::string value;
  std::string domain;
  std::string path;
  bool host_only = true;
  bool secure = false;
  bool persistent = false;
  std::int64_t expiry_ns = 0;   // valid when persistent is true
  std::int64_t created_ns = 0;
  std::int64_t seq = 0;
};

struct CookieMutation {
  CookieRecord cookie;
  bool remove = false;  // true when Max-Age <= 0 or Expires <= now
};

// Parses one Set-Cookie header value received from from_host at time now.
// Honors Domain, Path, Expires, Max-Age, and Secure. Returns nullopt if invalid or
// if Domain does not domain-match from_host.
std::optional<CookieMutation> parse_set_cookie_header(std::string_view user_id, std::string_view from_host,
                                                      std::string_view set_cookie_line,
                                                      std::chrono::system_clock::time_point now);

// Builds the Cookie request-header value for target_url from a user's stored cookies,
// filtering by host-only/Domain, Path, Secure, and expiry (> now), and sorting by
// path length descending, created_ns ascending, seq ascending.
std::string build_cookie_header(std::string_view target_url, const std::vector<CookieRecord>& cookies,
                                std::chrono::system_clock::time_point now);

// Per-user, per-site in-memory cookie store. Instances do not share memory.
// Keys are the end-user id plus the cookie domain (host-only or Domain attribute).
class Jar {
 public:
  // from_host is the request host that received the Set-Cookie, used when Domain is absent.
  // set_cookie_line is one Set-Cookie header value without the header name.
  void store(std::string_view user_id, std::string_view from_host, std::string_view set_cookie_line,
             std::chrono::system_clock::time_point now);

  // Cookie request-header value for this user and this absolute target URL, or empty.
  // Deletes expired cookies when they are read.
  std::string cookie_header(std::string_view user_id, std::string_view target_url,
                            std::chrono::system_clock::time_point now);

  // Round-trip the whole jar so a later server can keep it past one process.
  std::string export_state() const;
  static Jar import_state(std::string_view blob);

 private:
  struct Cookie {
    std::string user_id;
    std::string name;
    std::string value;
    std::string domain;
    std::string path;
    bool host_only = true;
    bool secure = false;
    bool persistent = false;
    std::chrono::system_clock::time_point expiry{};
    std::chrono::system_clock::time_point created{};
    std::uint64_t seq = 0;
  };

  void evict_expired(std::chrono::system_clock::time_point now);

  std::vector<Cookie> cookies_;
  // Monotonic store order. Equal creation times keep this order.
  std::uint64_t next_seq_ = 1;
  // Lower bound on persistent cookie expiries to skip evict_expired scans.
  std::chrono::system_clock::time_point min_expiry_ = std::chrono::system_clock::time_point::max();
};

}  // namespace wormhole::jar
