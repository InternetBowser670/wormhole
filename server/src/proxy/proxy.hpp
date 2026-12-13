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
#include <shared_mutex>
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
  int trial_duration_seconds = 600;
  std::int64_t trial_bytes = 40000000LL;
  bool trial_media_blocked = true;
  bool remote_chromium_enabled = false;
  std::vector<std::string> remote_chromium_origins;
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

class TunnelSlot {
 public:
  TunnelSlot() = default;
  TunnelSlot(meter::PerSessionInflight* inflight, std::string key)
      : inflight_(inflight), key_(std::move(key)) {}
  ~TunnelSlot() { release(); }

  TunnelSlot(const TunnelSlot&) = delete;
  TunnelSlot& operator=(const TunnelSlot&) = delete;
  TunnelSlot(TunnelSlot&& other) noexcept
      : inflight_(other.inflight_), key_(std::move(other.key_)) {
    other.inflight_ = nullptr;
    other.key_.clear();
  }
  TunnelSlot& operator=(TunnelSlot&& other) noexcept {
    if (this != &other) {
      release();
      inflight_ = other.inflight_;
      key_ = std::move(other.key_);
      other.inflight_ = nullptr;
      other.key_.clear();
    }
    return *this;
  }

  void release() {
    if (inflight_ != nullptr) {
      inflight_->release(key_);
      inflight_ = nullptr;
      key_.clear();
    }
  }

 private:
  meter::PerSessionInflight* inflight_ = nullptr;
  std::string key_;
};

struct TunnelGrant {
  bool ok = false;
  int error_status = 403;
  std::string error_code;
  std::string error_message;
  std::string ws_accept;
  std::string ws_protocol;
  std::string embedder_id;
  std::string user_id;
  std::string session_key;
  bool is_admin = false;
  bool is_free_demo = false;
  bool embedder_unlimited = false;
  bool using_trial = false;
  std::chrono::system_clock::time_point trial_expires_at{};
  std::int64_t remaining_budget = -1;
  std::string target_host;
  int target_port = 0;
  std::string connect_host;
  int connect_port = 0;
  std::vector<guard::Address> resolved_addresses;
  bool operator_upstream = false;
  bool unrestricted = false;
  std::string effective_origin;
  std::string dashboard_origin;
  std::string expected_host;
  TunnelSlot slot;
};

class Service {
 public:
  Service(store::Db& db, Settings settings, guard::Resolver resolver);

  Response handle(const Request& request, const Upstream& fetch);

  // v2 encrypted byte tunnel seam: authenticates the session, enforces host isolation,
  // pre-connect budget, SSRF address guard (pinning validated public IPs), and per-session
  // in-flight stream cap without reading or terminating target TLS.
  TunnelGrant authorize_tunnel(const Request& request);

  // Authenticates one multiplexed socket at GET /t/<token>/mux. A session that is already
  // out of bytes fails here with 403. Per-target dialing happens in authorize_mux_stream.
  TunnelGrant authorize_mux(const Request& request);

  // Runs the per-stream address guard, budget re-check, and in-flight slot for one OPEN.
  TunnelGrant authorize_mux_stream(const TunnelGrant& session, std::string host, int port);

  // Atomically debits upstream + downstream tunneled ciphertext bytes in the shared ledger
  // and reports whether the session remains funded (false => close stream cleanly).
  bool record_tunnel_bytes(std::string_view user_id, std::string_view embedder_id,
                           std::int64_t upstream_bytes, std::int64_t downstream_bytes,
                           bool is_admin, std::int64_t& remaining_after);

  bool record_free_demo_tunnel_bytes(std::string_view embedder_id,
                                     std::int64_t upstream_bytes, std::int64_t downstream_bytes,
                                     std::int64_t request_delta, bool is_admin,
                                     std::int64_t& remaining_after);

  // Remote Chromium browser seam: authorizes /r/<token>/capabilities (require_ws_upgrade=false)
  // and /r/<token>/ws (require_ws_upgrade=true, requiring "wormhole-remote-v1").
  bool authorize_remote_browser(const Request& req, std::string_view token,
                                bool require_ws_upgrade, TunnelGrant& out_grant);

  // Atomically debits Remote Chromium egress/frame bytes against the session grant.
  bool record_remote_bytes(const TunnelGrant& grant, std::int64_t bytes,
                           std::int64_t* remaining_out = nullptr);

  const FreeDemoLimits& free_demo_limits() const { return settings_.free_demo; }
  int free_demo_requests_last_minute(std::string_view embedder_id);

 private:
  struct TransparentStringHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view sv) const noexcept {
      return std::hash<std::string_view>{}(sv);
    }
  };

  struct DnsCacheEntry {
    std::vector<guard::Address> addresses;
    std::chrono::steady_clock::time_point expires;
  };

  std::vector<guard::Address> resolve_cached(std::string_view host);
  bool authorize_session_core(const Request& request, std::string_view token, bool deny_demo_token,
                              bool check_free_rpm, TunnelGrant& out_grant);

  store::Db& db_;
  Settings settings_;
  meter::PerSessionInflight inflight_;
  guard::Resolver resolver_;
  guard::Resolver cached_resolver_;
  mutable std::shared_mutex dns_mu_;
  std::unordered_map<std::string, DnsCacheEntry, TransparentStringHash, std::equal_to<>> dns_cache_;
  std::mutex db_mu_;
  std::mutex free_mu_;
  std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> free_rpm_;
  std::unordered_map<std::string, int> free_inflight_;
};

}  // namespace wormhole::proxy
