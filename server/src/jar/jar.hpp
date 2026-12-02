#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::jar {

// Per-user, per-site cookie store. Instances do not share memory.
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
};

}  // namespace wormhole::jar
