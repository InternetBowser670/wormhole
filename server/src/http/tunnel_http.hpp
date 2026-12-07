#pragma once

#include "dashboard_http.hpp"
#include "egress.hpp"
#include "http_wire.hpp"
#include "proxy/proxy.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>

namespace wormhole::http {

// True when the path (or custom-domain-prefixed path) targets the v2 byte tunnel route (/t/...).
bool is_tunnel_path(std::string_view target, AuthContext* auth, std::string_view request_host,
                    std::string_view primary_host);

// Runs a full v2 encrypted byte tunnel lifecycle on a detached client socket:
// authorizes the session/budget/SSRF guard/in-flight cap, dials the pinned upstream via EgressPool,
// completes the RFC 6455 WebSocket 101 handshake, relays raw binary ciphertext bidirectionally,
// atomically meters both directions in store::Db, and closes cleanly on EOF or budget exhaustion.
void serve_tunnel_connection(std::intptr_t client_fd, Incoming incoming, std::string initial_client_bytes,
                             proxy::Service& service, AuthContext* auth, EgressPool* egress,
                             std::string public_origin, std::string primary_host,
                             std::atomic<int>& active_tunnels, std::atomic<bool>& stop_flag);

// Relays many raw TCP streams on one already-accepted client socket. Does not close client_fd.
void serve_mux_connection(std::intptr_t client_fd, proxy::Request request, std::string initial_client_bytes,
                          proxy::Service& service, EgressPool* egress, std::atomic<bool>& stop_flag);

}  // namespace wormhole::http
