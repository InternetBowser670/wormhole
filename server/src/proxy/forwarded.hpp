#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::proxy {

using Headers = std::vector<std::pair<std::string, std::string>>;

// Pure IPv4/IPv6 address and CIDR matcher for --trust-proxy. No sockets.
class TrustedProxyList {
 public:
  // Accepts a single IP/CIDR or a comma-separated list of IPs/CIDRs.
  // Returns false (leaving the list unchanged) if any entry is malformed.
  bool add(std::string_view spec);

  bool empty() const noexcept { return v4_.empty() && v6_.empty(); }

  // Returns true when ip parses as a valid IPv4 or IPv6 address matching any rule.
  // IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) also match IPv4 rules.
  bool matches(std::string_view ip) const noexcept;

 private:
  struct V4Cidr {
    std::uint32_t network = 0;
    std::uint32_t mask = 0;
  };
  struct V6Cidr {
    std::array<std::uint8_t, 16> network{};
    int prefix_len = 0;
  };

  std::vector<V4Cidr> v4_;
  std::vector<V6Cidr> v6_;
};

// Parses an IPv4 or IPv6 literal (with optional [ipv6] brackets) into canonical text.
// Normalizes IPv4-mapped IPv6 (::ffff:a.b.c.d) to dotted IPv4.
bool canonicalize_ip(std::string_view text, std::string& out);

// Validates and lowercases an HTTP Host or X-Forwarded-Host value (host or host:port).
// Rejects whitespace, control chars, userinfo, paths, and invalid ports.
bool normalize_host_port(std::string_view raw, std::string& out);

// Builds "<scheme>://<host_port>" stripping redundant default ports (:80 for http, :443 for https).
std::string normalize_origin(std::string_view scheme, std::string_view host_port);

struct ForwardedResult {
  bool trusted_peer = false;
  bool bad_forwarded_header = false;
  bool has_forwarded_host = false;
  std::string peer_ip;
  std::string client_ip;
  std::string proto;
  std::string host;
  std::string effective_origin;
};

// Evaluates X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host against trusted_proxies.
// When peer_ip does not match trusted_proxies, strips forwarded headers from `headers` and
// keeps client_ip = canonical(peer_ip) and effective_origin = configured_public_origin.
ForwardedResult resolve_forwarded(std::string_view peer_ip, Headers& headers,
                                  const TrustedProxyList& trusted_proxies,
                                  std::string_view configured_public_origin);

}  // namespace wormhole::proxy
