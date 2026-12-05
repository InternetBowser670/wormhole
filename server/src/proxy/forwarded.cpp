#include "proxy/forwarded.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::proxy {
namespace {

bool ascii_iequal(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

std::string ascii_lower(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::string_view trim_ows(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
  return text;
}

int hex_digit(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parse_uint_range(std::string_view text, int min_val, int max_val, int& out) {
  if (text.empty() || text.size() > 6) return false;
  int value = 0;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    value = value * 10 + (ch - '0');
    if (value > max_val) return false;
  }
  if (value < min_val) return false;
  out = value;
  return true;
}

bool parse_ipv4(std::string_view text, std::uint32_t& out) {
  if (text.empty()) return false;
  std::uint32_t ip = 0;
  int parts = 0;
  int digits = 0;
  std::uint32_t value = 0;
  bool leading_zero = false;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    const bool end = i == text.size();
    const unsigned char c = end ? static_cast<unsigned char>('.') : static_cast<unsigned char>(text[i]);
    if (c == '.') {
      if (digits == 0 || value > 255u) return false;
      if (leading_zero && digits > 1) return false;
      ip = (ip << 8) | value;
      ++parts;
      if (parts > 4) return false;
      digits = 0;
      value = 0;
      leading_zero = false;
      continue;
    }
    if (c < '0' || c > '9') return false;
    if (digits == 0 && c == '0') leading_zero = true;
    if (digits == 3) return false;
    value = value * 10u + static_cast<std::uint32_t>(c - '0');
    ++digits;
  }
  if (parts != 4) return false;
  out = ip;
  return true;
}

std::string format_ipv4(std::uint32_t ip) {
  return std::to_string((ip >> 24) & 0xffu) + "." + std::to_string((ip >> 16) & 0xffu) + "." +
         std::to_string((ip >> 8) & 0xffu) + "." + std::to_string(ip & 0xffu);
}

bool parse_ipv6_side(std::string_view side, std::vector<std::uint16_t>& groups) {
  if (side.empty()) return true;
  std::size_t i = 0;
  while (i < side.size()) {
    if (groups.size() >= 8) return false;
    std::size_t j = i;
    unsigned value = 0;
    int digits = 0;
    while (j < side.size() && side[j] != ':') {
      const int d = hex_digit(static_cast<unsigned char>(side[j]));
      if (d < 0) return false;
      value = (value << 4) | static_cast<unsigned>(d);
      ++digits;
      if (digits > 4) return false;
      ++j;
    }
    if (digits == 0) return false;
    groups.push_back(static_cast<std::uint16_t>(value));
    if (j == side.size()) break;
    i = j + 1;
    if (i >= side.size()) return false;
  }
  return true;
}

std::string format_hex16(std::uint16_t v) {
  if (v == 0) return "0";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  bool started = false;
  for (int shift = 12; shift >= 0; shift -= 4) {
    const unsigned nibble = (v >> shift) & 0xfu;
    if (!started && nibble == 0) continue;
    started = true;
    out.push_back(kHex[nibble]);
  }
  return out;
}

bool parse_ipv6_hex(std::string_view text, std::array<std::uint8_t, 16>& out) {
  if (text.empty()) return false;
  for (char ch : text) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c != ':' && hex_digit(c) < 0) return false;
  }
  const auto compress = text.find("::");
  if (compress != std::string_view::npos && text.find("::", compress + 1) != std::string_view::npos) {
    return false;
  }
  std::vector<std::uint16_t> left;
  std::vector<std::uint16_t> right;
  if (compress == std::string_view::npos) {
    if (!parse_ipv6_side(text, left) || left.size() != 8) return false;
  } else {
    if (!parse_ipv6_side(text.substr(0, compress), left)) return false;
    if (!parse_ipv6_side(text.substr(compress + 2), right)) return false;
    if (left.size() + right.size() > 7) return false;
  }
  std::uint16_t full[8] = {};
  std::size_t n = 0;
  for (std::uint16_t g : left) full[n++] = g;
  if (compress != std::string_view::npos) {
    const std::size_t zeros = 8 - left.size() - right.size();
    for (std::size_t z = 0; z < zeros; ++z) full[n++] = 0;
  }
  for (std::uint16_t g : right) full[n++] = g;
  if (n != 8) return false;
  for (int i = 0; i < 8; ++i) {
    out[static_cast<std::size_t>(i * 2)] = static_cast<std::uint8_t>(full[i] >> 8);
    out[static_cast<std::size_t>(i * 2 + 1)] = static_cast<std::uint8_t>(full[i] & 0xffu);
  }
  return true;
}

bool parse_ipv6(std::string_view text, std::array<std::uint8_t, 16>& out) {
  if (text.empty() || text.size() > 64) return false;
  if (text.find('.') == std::string_view::npos) {
    return parse_ipv6_hex(text, out);
  }
  const auto colon = text.rfind(':');
  if (colon == std::string_view::npos || colon + 1 >= text.size()) return false;
  std::uint32_t v4 = 0;
  if (!parse_ipv4(text.substr(colon + 1), v4)) return false;
  const std::string expanded = std::string(text.substr(0, colon + 1)) +
                               format_hex16(static_cast<std::uint16_t>((v4 >> 16) & 0xffffu)) + ":" +
                               format_hex16(static_cast<std::uint16_t>(v4 & 0xffffu));
  return parse_ipv6_hex(expanded, out);
}

bool is_ipv4_mapped_v6(const std::array<std::uint8_t, 16>& addr, std::uint32_t& out_v4) {
  for (int i = 0; i < 10; ++i) {
    if (addr[static_cast<std::size_t>(i)] != 0) return false;
  }
  if (addr[10] != 0xff || addr[11] != 0xff) return false;
  out_v4 = (std::uint32_t{addr[12]} << 24) | (std::uint32_t{addr[13]} << 16) |
           (std::uint32_t{addr[14]} << 8) | std::uint32_t{addr[15]};
  return true;
}

// RFC 5952 canonical compressed IPv6 text.
std::string format_ipv6(const std::array<std::uint8_t, 16>& addr) {
  std::uint16_t g[8];
  for (int i = 0; i < 8; ++i) {
    g[i] = static_cast<std::uint16_t>((std::uint16_t{addr[static_cast<std::size_t>(i * 2)]} << 8) |
                                      std::uint16_t{addr[static_cast<std::size_t>(i * 2 + 1)]});
  }
  int best_start = -1;
  int best_len = 0;
  for (int i = 0; i < 8;) {
    if (g[i] != 0) {
      ++i;
      continue;
    }
    int j = i;
    while (j < 8 && g[j] == 0) ++j;
    const int len = j - i;
    if (len > 1 && len > best_len) {
      best_start = i;
      best_len = len;
    }
    i = j;
  }
  std::string out;
  for (int i = 0; i < 8; ++i) {
    if (i == best_start) {
      out += "::";
      i += best_len - 1;
      continue;
    }
    if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) {
      out.push_back(':');
    }
    out += format_hex16(g[i]);
  }
  return out;
}

std::uint32_t ipv4_mask(int prefix) {
  if (prefix <= 0) return 0u;
  if (prefix >= 32) return 0xffffffffu;
  return ~((std::uint32_t{1} << (32 - prefix)) - 1u);
}

bool ipv6_matches(const std::array<std::uint8_t, 16>& addr, const std::array<std::uint8_t, 16>& net,
                  int prefix_len) noexcept {
  const int full = prefix_len / 8;
  for (int i = 0; i < full; ++i) {
    if (addr[static_cast<std::size_t>(i)] != net[static_cast<std::size_t>(i)]) return false;
  }
  const int rem = prefix_len % 8;
  if (rem > 0) {
    const std::uint8_t mask = static_cast<std::uint8_t>(0xffu << (8 - rem));
    if ((addr[static_cast<std::size_t>(full)] & mask) != (net[static_cast<std::size_t>(full)] & mask)) {
      return false;
    }
  }
  return true;
}

// Parses a client IP token from X-Forwarded-For, stripping optional :port on IPv4 or [ipv6]:port.
bool parse_xff_ip(std::string_view token, std::string& canonical_out) {
  token = trim_ows(token);
  if (token.empty()) return false;
  if (token.front() == '[') {
    const auto end = token.find(']');
    if (end == std::string_view::npos || end < 2) return false;
    const std::string_view after = token.substr(end + 1);
    if (!after.empty()) {
      int port = 0;
      if (after.front() != ':' || !parse_uint_range(after.substr(1), 1, 65535, port)) return false;
    }
    return canonicalize_ip(token.substr(1, end - 1), canonical_out);
  }
  const auto first_colon = token.find(':');
  const auto last_colon = token.rfind(':');
  if (first_colon != std::string_view::npos && first_colon == last_colon) {
    int port = 0;
    if (!parse_uint_range(token.substr(first_colon + 1), 1, 65535, port)) return false;
    std::uint32_t v4 = 0;
    if (!parse_ipv4(token.substr(0, first_colon), v4)) return false;
    canonical_out = format_ipv4(v4);
    return true;
  }
  return canonicalize_ip(token, canonical_out);
}

bool valid_dns_host(std::string_view host) {
  if (host.empty() || host.size() > 253) return false;
  std::size_t label_len = 0;
  char prev = 0;
  for (std::size_t i = 0; i <= host.size(); ++i) {
    const bool at_end = i == host.size();
    const char c = at_end ? '.' : host[i];
    if (c == '.') {
      if (label_len == 0 || label_len > 63 || prev == '-') return false;
      label_len = 0;
      prev = '.';
      continue;
    }
    const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    if (!alnum && c != '-') return false;
    if (label_len == 0 && c == '-') return false;
    ++label_len;
    prev = c;
  }
  return true;
}

bool is_forwarded_header_name(std::string_view name) {
  return ascii_iequal(name, "x-forwarded-for") || ascii_iequal(name, "x-forwarded-proto") ||
         ascii_iequal(name, "x-forwarded-host") || ascii_iequal(name, "forwarded");
}

void collect_csv_tokens(const Headers& headers, std::string_view name, std::vector<std::string_view>& out) {
  for (const auto& header : headers) {
    if (!ascii_iequal(header.first, name)) continue;
    std::string_view v = header.second;
    std::size_t pos = 0;
    while (pos <= v.size()) {
      const auto comma = v.find(',', pos);
      const std::string_view part =
          trim_ows(comma == std::string_view::npos ? v.substr(pos) : v.substr(pos, comma - pos));
      if (!part.empty()) out.push_back(part);
      if (comma == std::string_view::npos) break;
      pos = comma + 1;
    }
  }
}

void split_origin(std::string_view origin, std::string& scheme, std::string& host_port) {
  const auto sep = origin.find("://");
  if (sep == std::string_view::npos) {
    scheme = "http";
    host_port = std::string(origin);
    return;
  }
  scheme = ascii_lower(origin.substr(0, sep));
  std::string_view rest = origin.substr(sep + 3);
  const auto slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);
  host_port = ascii_lower(rest);
}

}  // namespace

bool TrustedProxyList::add(std::string_view spec) {
  if (spec.empty()) return false;
  std::vector<V4Cidr> new_v4;
  std::vector<V6Cidr> new_v6;

  std::size_t pos = 0;
  while (pos <= spec.size()) {
    const auto comma = spec.find(',', pos);
    const std::string_view raw =
        trim_ows(comma == std::string_view::npos ? spec.substr(pos) : spec.substr(pos, comma - pos));
    if (raw.empty()) return false;

    const auto slash = raw.find('/');
    std::string_view addr_part = slash == std::string_view::npos ? raw : trim_ows(raw.substr(0, slash));
    const bool has_prefix = slash != std::string_view::npos;
    const std::string_view prefix_part = has_prefix ? trim_ows(raw.substr(slash + 1)) : std::string_view{};
    if (addr_part.empty()) return false;
    if (addr_part.front() == '[' && addr_part.back() == ']' && addr_part.size() >= 3) {
      addr_part = addr_part.substr(1, addr_part.size() - 2);
    }

    std::uint32_t v4 = 0;
    std::array<std::uint8_t, 16> v6{};
    if (parse_ipv4(addr_part, v4)) {
      int prefix = 32;
      if (has_prefix && !parse_uint_range(prefix_part, 0, 32, prefix)) return false;
      const std::uint32_t mask = ipv4_mask(prefix);
      new_v4.push_back(V4Cidr{v4 & mask, mask});
    } else if (parse_ipv6(addr_part, v6)) {
      int prefix = 128;
      if (has_prefix && !parse_uint_range(prefix_part, 0, 128, prefix)) return false;
      std::uint32_t mapped_v4 = 0;
      if (prefix >= 96 && is_ipv4_mapped_v6(v6, mapped_v4)) {
        const std::uint32_t mask = ipv4_mask(prefix - 96);
        new_v4.push_back(V4Cidr{mapped_v4 & mask, mask});
      }
      new_v6.push_back(V6Cidr{v6, prefix});
    } else {
      return false;
    }

    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }

  v4_.insert(v4_.end(), new_v4.begin(), new_v4.end());
  v6_.insert(v6_.end(), new_v6.begin(), new_v6.end());
  return true;
}

bool TrustedProxyList::matches(std::string_view ip) const noexcept {
  ip = trim_ows(ip);
  if (ip.empty()) return false;
  if (ip.front() == '[' && ip.back() == ']' && ip.size() >= 3) {
    ip = ip.substr(1, ip.size() - 2);
  }
  std::uint32_t v4 = 0;
  if (parse_ipv4(ip, v4)) {
    for (const V4Cidr& rule : v4_) {
      if ((v4 & rule.mask) == rule.network) return true;
    }
    return false;
  }
  std::array<std::uint8_t, 16> v6{};
  if (!parse_ipv6(ip, v6)) return false;
  for (const V6Cidr& rule : v6_) {
    if (ipv6_matches(v6, rule.network, rule.prefix_len)) return true;
  }
  std::uint32_t mapped_v4 = 0;
  if (is_ipv4_mapped_v6(v6, mapped_v4)) {
    for (const V4Cidr& rule : v4_) {
      if ((mapped_v4 & rule.mask) == rule.network) return true;
    }
  }
  return false;
}

bool canonicalize_ip(std::string_view text, std::string& out) {
  text = trim_ows(text);
  if (text.empty()) return false;
  if (text.front() == '[' && text.back() == ']' && text.size() >= 3) {
    text = text.substr(1, text.size() - 2);
  }
  std::uint32_t v4 = 0;
  if (parse_ipv4(text, v4)) {
    out = format_ipv4(v4);
    return true;
  }
  std::array<std::uint8_t, 16> v6{};
  if (!parse_ipv6(text, v6)) return false;
  std::uint32_t mapped_v4 = 0;
  if (is_ipv4_mapped_v6(v6, mapped_v4)) {
    out = format_ipv4(mapped_v4);
    return true;
  }
  out = format_ipv6(v6);
  return true;
}

bool normalize_host_port(std::string_view raw, std::string& out) {
  raw = trim_ows(raw);
  if (raw.empty() || raw.size() > 260) return false;
  for (char ch : raw) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c >= 0x7f) return false;
    if (c == '/' || c == '\\' || c == '@' || c == '?' || c == '#' || c == '%' || c == ',') {
      return false;
    }
  }

  if (raw.front() == '[') {
    const auto end = raw.find(']');
    if (end == std::string_view::npos || end < 2) return false;
    std::array<std::uint8_t, 16> v6{};
    if (!parse_ipv6(raw.substr(1, end - 1), v6)) return false;
    const std::string_view after = raw.substr(end + 1);
    std::string port_suffix;
    if (!after.empty()) {
      int port = 0;
      if (after.front() != ':' || !parse_uint_range(after.substr(1), 1, 65535, port)) return false;
      port_suffix = ":" + std::to_string(port);
    }
    out = "[" + format_ipv6(v6) + "]" + port_suffix;
    return true;
  }

  const auto first_colon = raw.find(':');
  const auto last_colon = raw.rfind(':');
  if (first_colon != last_colon) return false;  // Unbracketed IPv6 or multiple colons
  std::string_view host_part = raw;
  std::string port_suffix;
  if (first_colon != std::string_view::npos) {
    host_part = raw.substr(0, first_colon);
    int port = 0;
    if (!parse_uint_range(raw.substr(first_colon + 1), 1, 65535, port)) return false;
    port_suffix = ":" + std::to_string(port);
  }
  if (host_part.empty()) return false;
  std::string lower = ascii_lower(host_part);
  std::uint32_t v4 = 0;
  if (parse_ipv4(lower, v4)) {
    out = format_ipv4(v4) + port_suffix;
    return true;
  }
  if (!valid_dns_host(lower)) return false;
  out = std::move(lower) + port_suffix;
  return true;
}

std::string normalize_origin(std::string_view scheme, std::string_view host_port) {
  const std::string lower_scheme = ascii_lower(scheme);
  std::string authority(host_port);
  if (lower_scheme == "http" && authority.size() > 3 &&
      authority.compare(authority.size() - 3, 3, ":80") == 0) {
    authority.resize(authority.size() - 3);
  } else if (lower_scheme == "https" && authority.size() > 4 &&
             authority.compare(authority.size() - 4, 4, ":443") == 0) {
    authority.resize(authority.size() - 4);
  }
  return lower_scheme + "://" + authority;
}

ForwardedResult resolve_forwarded(std::string_view peer_ip, Headers& headers,
                                  const TrustedProxyList& trusted_proxies,
                                  std::string_view configured_public_origin) {
  ForwardedResult out;
  if (!canonicalize_ip(peer_ip, out.peer_ip)) {
    out.peer_ip.assign(peer_ip);
  }
  out.client_ip = out.peer_ip;

  std::string base_scheme;
  std::string base_host;
  split_origin(configured_public_origin, base_scheme, base_host);
  out.proto = base_scheme;
  out.host = base_host;
  out.effective_origin = std::string(configured_public_origin);

  out.trusted_peer = !trusted_proxies.empty() && !peer_ip.empty() && trusted_proxies.matches(peer_ip);
  if (!out.trusted_peer) {
    std::erase_if(headers, [](const auto& h) { return is_forwarded_header_name(h.first); });
    return out;
  }

  // 1. X-Forwarded-For: walk right-to-left past trusted proxy hops to the rightmost untrusted IP.
  std::vector<std::string_view> xff_tokens;
  collect_csv_tokens(headers, "x-forwarded-for", xff_tokens);
  if (!xff_tokens.empty()) {
    std::string fallback_trusted;
    bool picked_untrusted = false;
    for (std::size_t i = xff_tokens.size(); i-- > 0;) {
      std::string ip;
      if (!parse_xff_ip(xff_tokens[i], ip)) {
        break;
      }
      if (trusted_proxies.matches(ip)) {
        fallback_trusted = std::move(ip);
        continue;
      }
      out.client_ip = std::move(ip);
      picked_untrusted = true;
      break;
    }
    if (!picked_untrusted && !fallback_trusted.empty()) {
      out.client_ip = std::move(fallback_trusted);
    }
  }

  // 2. X-Forwarded-Proto: rightmost non-empty token, strictly "http" or "https".
  std::vector<std::string_view> proto_tokens;
  collect_csv_tokens(headers, "x-forwarded-proto", proto_tokens);
  if (!proto_tokens.empty()) {
    const std::string proto = ascii_lower(proto_tokens.back());
    if (proto == "http" || proto == "https") {
      out.proto = proto;
    } else {
      out.bad_forwarded_header = true;
    }
  }

  // 3. X-Forwarded-Host: rightmost non-empty token, strictly validated host[:port].
  std::vector<std::string_view> host_tokens;
  collect_csv_tokens(headers, "x-forwarded-host", host_tokens);
  if (!host_tokens.empty()) {
    std::string normalized;
    if (normalize_host_port(host_tokens.back(), normalized)) {
      out.host = std::move(normalized);
      out.has_forwarded_host = true;
    } else {
      out.bad_forwarded_header = true;
    }
  }

  out.effective_origin = normalize_origin(out.proto, out.host);
  const auto sep = out.effective_origin.find("://");
  if (sep != std::string::npos) {
    out.host = out.effective_origin.substr(sep + 3);
  }
  return out;
}

}  // namespace wormhole::proxy
