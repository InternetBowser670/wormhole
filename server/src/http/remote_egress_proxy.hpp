#pragma once

#include "egress.hpp"
#include "guard/guard.hpp"
#include "proxy/proxy.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace wormhole::http {

struct RemoteEgressSessionMeta {
  std::string embedder_id;
  std::string user_id;
  std::string session_key;
  bool is_admin = false;
  bool is_free_demo = false;
  bool unrestricted = false;
  bool using_trial = false;
  std::chrono::system_clock::time_point trial_expires_at{};
  std::int64_t remaining_budget = -1;
  std::string effective_origin;
  std::string dashboard_origin;
  std::string expected_host;
};

struct RemoteEgressProxyConfig {
  proxy::Service* service = nullptr;
  RemoteEgressSessionMeta grant;
  EgressPool* egress = nullptr;
  guard::Resolver resolver;
  std::vector<std::string> allow;
  std::string fixture_upstream;
  std::function<void()> on_budget_exhausted;
};

// Per-session loopback HTTP + HTTPS CONNECT forward proxy that enforces SSRF checks,
// self-origin refusal, EgressPool routing, and live byte metering for Remote Chromium.
class RemoteEgressProxy {
 public:
  RemoteEgressProxy();
  ~RemoteEgressProxy();

  RemoteEgressProxy(const RemoteEgressProxy&) = delete;
  RemoteEgressProxy& operator=(const RemoteEgressProxy&) = delete;

  bool start(RemoteEgressProxyConfig config, std::string& error_out);
  void stop();

  int port() const noexcept { return port_; }
  bool budget_exhausted() const noexcept {
    return budget_exhausted_.load(std::memory_order_acquire);
  }

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  int port_ = 0;
  std::atomic<bool> budget_exhausted_{false};
};

}  // namespace wormhole::http
