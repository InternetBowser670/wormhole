#pragma once

#include "dashboard_http.hpp"
#include "http_wire.hpp"
#include "proxy/proxy.hpp"
#include "remote_chromium.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>

namespace wormhole::http {

// True when the path (or custom-domain-prefixed path) targets GET /r/<token>/ws.
bool is_remote_ws_path(std::string_view target, AuthContext* auth, std::string_view request_host,
                       std::string_view primary_host);

// Handles GET /r/<token>/capabilities (JSON capability & origin metadata for the frame/SW).
HttpResponse handle_remote_capabilities(const Incoming& incoming, proxy::Service& service,
                                        const RemoteChromiumManager& manager, std::string_view custom_prefix,
                                        std::string_view primary_host, bool head);

// Runs a full Remote Chromium WebSocket session (/r/<token>/ws, subprotocol "wormhole-remote-v1"):
// authorizes session/budget, acquires a RemoteChromiumManager slot, spawns an isolated
// RemoteEgressProxy + Chromium process (or connects to cdp_url), relays CDP screencast frames
// and user input bidirectionally, handles v2 cookie hydration & post-auth handoff, and enforces
// live byte metering with Close 1008 on exhaustion.
void serve_remote_ws_connection(std::intptr_t client_fd, Incoming incoming, std::string initial_client_bytes,
                                proxy::Service& service, AuthContext* auth, RemoteChromiumManager& manager,
                                std::string public_origin, std::string primary_host,
                                std::atomic<int>& active_tunnels, std::atomic<bool>& stop_flag);

}  // namespace wormhole::http
