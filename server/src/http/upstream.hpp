#pragma once

#include "egress.hpp"
#include "proxy/proxy.hpp"

#include <string>
#include <string_view>

namespace wormhole::http {

struct UpstreamOptions {
  EgressPool* egress = nullptr;
  std::string tls_profile = "browser";  // "browser" or "default"
  bool http2_enabled = true;
};

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call);
proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, EgressPool* egress);
proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, const UpstreamOptions& options);

// Fast native C++ reachability probe for a configured/synced egress peer URI.
bool probe_egress_peer(std::string_view peer_spec, int timeout_ms = 2000);

}  // namespace wormhole::http
