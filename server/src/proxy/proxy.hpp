#pragma once

#include "guard/guard.hpp"
#include "jar/jar.hpp"
#include "meter/meter.hpp"
#include "store/db.hpp"

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wormhole::proxy {

using Headers = std::vector<std::pair<std::string, std::string>>;

struct UpstreamCall {
  std::string method;
  std::string connect_url;
  std::string host_header;
  std::string path_and_query;
  Headers headers;
  std::string body;
  std::int64_t max_body = 0;
  std::vector<guard::Address> resolved_addresses;
  std::string session_key;
  std::string target_host;
};

struct UpstreamReply {
  int status = 0;
  Headers headers;
  std::string body;
  std::int64_t bytes_read = 0;
  bool too_big = false;
  std::string error;
};

using Upstream = std::function<UpstreamReply(const UpstreamCall&)>;

struct FreeDemoLimits {
  std::int64_t daily_bytes = 5 * 1024 * 1024;  // 5 MiB / 24h
  std::int64_t daily_requests = 60;            // 60 req / 24h
  int requests_per_minute = 15;                // 15 req / min
  std::int64_t max_body = 512 * 1024;          // 512 KiB / response
  int inflight_cap = 2;                        // 2 concurrent upstream fetches per embedder
  int session_ttl_seconds = 600;               // 10 min session TTL
  int max_tabs = 3;                            // 3 tabs max (advertised to UI)
  std::int64_t window_seconds = 86400;         // 24h rolling quota window
};

struct Settings {
  std::string public_origin;
  std::string dashboard_origin;
  bool dashboard_origin_explicit = false;
  std::vector<std::string> allow;
  std::string fixture_upstream;
  std::int64_t max_body = 2 * 1024 * 1024;
  int inflight_cap = 16;
  bool demo_mode = false;
  bool max_body_set = false;
  bool inflight_set = false;
  std::int64_t demo_max_body = 262144;
  int demo_inflight_cap = 1;
  FreeDemoLimits free_demo;
};

struct Request {
  std::string method;
  std::string target;
  Headers headers;
  std::string body;
  std::string public_origin;
  std::string dashboard_origin;
  std::string client_ip;
  std::string request_host;
  std::string primary_host;
};

struct Response {
  int status = 500;
  std::string content_type = "text/html; charset=utf-8";
  Headers headers;
  std::string body;
};

class Service {
 public:
  Service(store::Db& db, Settings settings, guard::Resolver resolver);

  Response handle(const Request& request, const Upstream& fetch);

  const FreeDemoLimits& free_demo_limits() const { return settings_.free_demo; }
  int free_demo_requests_last_minute(std::string_view embedder_id);

 private:
  store::Db& db_;
  Settings settings_;
  meter::PerSessionInflight inflight_;
  guard::Resolver resolver_;
  std::mutex db_mu_;
  std::mutex free_mu_;
  std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> free_rpm_;
  std::unordered_map<std::string, int> free_inflight_;
};

}  // namespace wormhole::proxy
