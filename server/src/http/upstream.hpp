#pragma once

#include "egress.hpp"
#include "guard/guard.hpp"
#include "proxy/proxy.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::http {

struct UpstreamOptions {
  EgressPool* egress = nullptr;
  std::string tls_profile = "browser";  // "browser" or "default"
  bool http2_enabled = true;
};

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call);
proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, EgressPool* egress);
proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, const UpstreamOptions& options);

// v2 raw TCP tunnel stream dialer (no TLS termination on target traffic; dials pinned validated
// public IPs through the configured Milestone 3 egress pool).
struct TunnelDialRequest {
  std::string target_host;
  int target_port = 0;
  std::string connect_host;
  int connect_port = 0;
  std::vector<guard::Address> resolved_addresses;
  std::string session_key;
  int connect_timeout_ms = 5000;
};

class RawTunnelStream {
 public:
  virtual ~RawTunnelStream() = default;

  // Underlying OS socket handle for poll()/WSAPoll().
  virtual std::intptr_t native_fd() const = 0;
  // True when an outer peer TLS layer already has decrypted tunnel bytes buffered.
  virtual bool has_pending_read() const = 0;
  // Non-blocking read: >0 bytes read, 0 clean EOF, -2 would-block, -1 error.
  virtual int read_some(char* dest, int cap) = 0;
  // Non-blocking write: >0 bytes written, -2 would-block, -1 error.
  virtual int write_some(const char* src, int len) = 0;
  // Half-closes the outbound write direction when supported.
  virtual void shutdown_write() = 0;
  virtual void close() = 0;
};

struct TunnelDialResult {
  std::unique_ptr<RawTunnelStream> stream;
  std::string error;
};

TunnelDialResult dial_tunnel_upstream(const TunnelDialRequest& req, EgressPool* egress);

// Fast native C++ reachability probe for a configured/synced egress peer URI.
bool probe_egress_peer(std::string_view peer_spec, int timeout_ms = 2000);

}  // namespace wormhole::http
