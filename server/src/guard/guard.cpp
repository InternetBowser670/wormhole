#include "guard.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr int hex_val(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

constexpr void ascii_tolower_inplace(std::string& text) {
  for (char& ch : text) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
}

constexpr bool parse_u64(std::string_view text, int radix, std::uint64_t& out) {
  if (text.empty() || radix < 2) return false;
  std::uint64_t value = 0;
  const auto base = static_cast<std::uint64_t>(radix);
  const auto max = std::numeric_limits<std::uint64_t>::max();
  for (char ch : text) {
    const int digit = hex_val(static_cast<unsigned char>(ch));
    if (digit < 0 || digit >= radix) return false;
    const auto d = static_cast<std::uint64_t>(digit);
    if (value > (max - d) / base) return false;
    value = value * base + d;
  }
  out = value;
  return true;
}

constexpr bool is_digits(std::string_view text) {
  if (text.empty()) return false;
  for (char ch : text) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c < '0' || c > '9') return false;
  }
  return true;
}

constexpr bool all_octal_digits(std::string_view text) {
  if (text.empty()) return false;
  for (char ch : text) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c < '0' || c > '7') return false;
  }
  return true;
}

// A leading zero is both decimal and octal. Callers refuse the literal when
// those readings differ or when any reading is a blocked address.
constexpr bool part_values(std::string_view part, std::vector<std::uint64_t>& values) {
  values.clear();
  if (part.size() >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X')) {
    std::uint64_t hex = 0;
    if (!parse_u64(part.substr(2), 16, hex)) return false;
    values.push_back(hex);
    return true;
  }
  if (!is_digits(part)) return false;
  std::uint64_t decimal = 0;
  if (!parse_u64(part, 10, decimal)) return false;
  values.push_back(decimal);
  if (part.size() >= 2 && part[0] == '0' && all_octal_digits(part)) {
    std::uint64_t octal = 0;
    if (!parse_u64(part, 8, octal)) return false;
    if (octal != decimal) values.push_back(octal);
  }
  return true;
}

constexpr bool ipv4_is_blocked(std::uint32_t ip) {
  const std::uint32_t a = (ip >> 24) & 0xffu;
  const std::uint32_t b = (ip >> 16) & 0xffu;
  if (a == 0u) return true;                // 0.0.0.0/8 unspecified
  if (a == 10u) return true;               // 10.0.0.0/8
  if (a == 127u) return true;              // 127.0.0.0/8
  if (a == 169u && b == 254u) return true; // 169.254.0.0/16
  if (a == 172u && b >= 16u && b <= 31u) return true; // 172.16.0.0/12
  if (a == 192u && b == 168u) return true; // 192.168.0.0/16
  return false;
}

// Browser-style IPv4: 1 to 4 parts, hex (0x), and decimal/octal. False means
// the text is not a numeric address. An empty list means no reading fits.
constexpr bool collect_ipv4(std::string_view host, std::vector<std::uint32_t>& ips) {
  ips.clear();
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= host.size(); ++i) {
    if (i != host.size() && host[i] != '.') continue;
    if (i == start) return false;
    parts.push_back(host.substr(start, i - start));
    start = i + 1;
  }
  if (parts.empty() || parts.size() > 4) return false;

  std::vector<std::vector<std::uint64_t>> options;
  options.reserve(parts.size());
  std::size_t total = 1;
  for (std::string_view part : parts) {
    std::vector<std::uint64_t> values;
    if (!part_values(part, values) || values.empty()) return false;
    if (total > 16 / values.size()) return false;
    total *= values.size();
    options.push_back(std::move(values));
  }

  const int n = static_cast<int>(options.size());
  const int last_bits = 8 * (5 - n);
  const std::uint64_t last_max = (std::uint64_t{1} << last_bits) - 1ull;

  for (std::size_t combo = 0; combo < total; ++combo) {
    std::uint64_t chosen[4] = {};
    std::size_t index = combo;
    for (int i = 0; i < n; ++i) {
      const std::size_t width = options[static_cast<std::size_t>(i)].size();
      chosen[i] = options[static_cast<std::size_t>(i)][index % width];
      index /= width;
    }
    bool fits = true;
    for (int i = 0; i < n - 1; ++i) {
      if (chosen[i] > 255ull) fits = false;
    }
    if (chosen[n - 1] > last_max) fits = false;
    if (!fits) continue;
    std::uint64_t acc = 0;
    for (int i = 0; i < n - 1; ++i) acc = (acc << 8) | chosen[i];
    acc = (acc << last_bits) | chosen[n - 1];
    ips.push_back(static_cast<std::uint32_t>(acc));
  }
  return true;
}

constexpr bool parse_ipv4_strict(std::string_view text, std::uint32_t& out) {
  if (text.empty()) return false;
  std::uint32_t ip = 0;
  int parts = 0;
  int digits = 0;
  std::uint32_t value = 0;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    const bool end = i == text.size();
    const unsigned char c = end ? static_cast<unsigned char>('.')
                                : static_cast<unsigned char>(text[i]);
    if (c == '.') {
      if (digits == 0 || value > 255u) return false;
      ip = (ip << 8) | value;
      ++parts;
      if (parts > 4) return false;
      digits = 0;
      value = 0;
      continue;
    }
    if (c < '0' || c > '9') return false;
    if (digits == 3) return false;
    value = value * 10u + static_cast<std::uint32_t>(c - '0');
    ++digits;
  }
  if (parts != 4) return false;
  out = ip;
  return true;
}

constexpr bool parse_side(std::string_view side, std::vector<std::uint16_t>& groups) {
  if (side.empty()) return true;
  std::size_t i = 0;
  while (i < side.size()) {
    if (groups.size() >= 8) return false;
    std::size_t j = i;
    unsigned value = 0;
    int digits = 0;
    while (j < side.size() && side[j] != ':') {
      const int digit = hex_val(static_cast<unsigned char>(side[j]));
      if (digit < 0) return false;
      value = (value << 4) | static_cast<unsigned>(digit);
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

// Hex groups only. A dotted IPv4 tail is rewritten by the caller.
constexpr bool parse_ipv6_hex(std::string_view text, std::uint8_t out[16]) {
  if (text.empty()) return false;
  for (char ch : text) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c != ':' && hex_val(c) < 0) return false;
  }
  const auto compress = text.find("::");
  if (compress != std::string_view::npos &&
      text.find("::", compress + 1) != std::string_view::npos) {
    return false;
  }

  std::vector<std::uint16_t> left;
  std::vector<std::uint16_t> right;
  if (compress == std::string_view::npos) {
    if (!parse_side(text, left) || left.size() != 8) return false;
  } else {
    if (!parse_side(text.substr(0, compress), left)) return false;
    if (!parse_side(text.substr(compress + 2), right)) return false;
    if (left.size() + right.size() > 7) return false;
  }

  std::uint16_t full[8] = {};
  std::size_t count = 0;
  for (std::uint16_t group : left) full[count++] = group;
  if (compress != std::string_view::npos) {
    const std::size_t zeros = 8 - left.size() - right.size();
    for (std::size_t z = 0; z < zeros; ++z) full[count++] = 0;
  }
  for (std::uint16_t group : right) full[count++] = group;
  if (count != 8) return false;

  for (int i = 0; i < 8; ++i) {
    out[i * 2] = static_cast<std::uint8_t>(full[i] >> 8);
    out[i * 2 + 1] = static_cast<std::uint8_t>(full[i] & 0xff);
  }
  return true;
}

constexpr std::string format_hex16(std::uint32_t value) {
  std::string out;
  if (value == 0) return "0";
  bool started = false;
  for (int shift = 12; shift >= 0; shift -= 4) {
    const unsigned digit = (value >> shift) & 0xfu;
    if (!started && digit == 0) continue;
    started = true;
    out.push_back("0123456789abcdef"[digit]);
  }
  return out;
}

constexpr std::string format_hex_groups(std::uint32_t ip) {
  return format_hex16((ip >> 16) & 0xffffu) + ":" + format_hex16(ip & 0xffffu);
}

constexpr bool expand_ipv6(std::string_view input, std::vector<std::array<std::uint8_t, 16>>& out) {
  out.clear();
  if (input.empty() || input.size() > 256) return false;
  std::string text(input);
  const auto zone = text.find('%');
  if (zone != std::string::npos) {
    if (zone == 0) return false;
    text.erase(zone);
  }
  if (text.empty()) return false;

  const auto dot = text.find('.');
  if (dot == std::string::npos) {
    std::array<std::uint8_t, 16> addr{};
    if (!parse_ipv6_hex(text, addr.data())) return false;
    out.push_back(addr);
    return true;
  }

  const auto colon = text.rfind(':');
  if (colon == std::string::npos || colon + 1 >= text.size()) return false;
  std::vector<std::uint32_t> v4s;
  if (!collect_ipv4(std::string_view(text).substr(colon + 1), v4s) || v4s.empty()) {
    return false;
  }
  const std::string prefix = text.substr(0, colon + 1);
  for (std::uint32_t ip : v4s) {
    std::array<std::uint8_t, 16> addr{};
    if (!parse_ipv6_hex(prefix + format_hex_groups(ip), addr.data())) continue;
    out.push_back(addr);
  }
  return !out.empty();
}

constexpr std::uint32_t read_v4(const std::uint8_t* bytes) {
  return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
         (std::uint32_t{bytes[2]} << 8) | std::uint32_t{bytes[3]};
}

constexpr bool prefix_zero(const std::uint8_t* bytes, int count) {
  for (int i = 0; i < count; ++i) {
    if (bytes[i] != 0) return false;
  }
  return true;
}

// Embedded IPv4 in mapped (::ffff:0:0/96), compatible (::/96), 6to4 (2002::/16),
// and NAT64 (64:ff9b::/96) uses the same blocked ranges as a native IPv4 address.
constexpr bool ipv6_is_blocked(const std::uint8_t addr[16]) {
  if (prefix_zero(addr, 10) && addr[10] == 0xff && addr[11] == 0xff) {
    return ipv4_is_blocked(read_v4(addr + 12));
  }
  if (prefix_zero(addr, 12)) {
    return ipv4_is_blocked(read_v4(addr + 12));
  }
  if ((addr[0] & 0xfe) == 0xfc) return true;                 // fc00::/7
  if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) return true; // fe80::/10
  if (addr[0] == 0x20 && addr[1] == 0x02) {
    return ipv4_is_blocked(read_v4(addr + 2));
  }
  if (addr[0] == 0x00 && addr[1] == 0x64 && addr[2] == 0xff && addr[3] == 0x9b &&
      prefix_zero(addr + 4, 8)) {
    return ipv4_is_blocked(read_v4(addr + 12));
  }
  return false;
}

enum class Tri { allow, block, bad };

constexpr void append_octet(std::string& out, unsigned octet) {
  if (octet >= 100u) out.push_back(static_cast<char>('0' + (octet / 100u)));
  if (octet >= 10u) out.push_back(static_cast<char>('0' + ((octet / 10u) % 10u)));
  out.push_back(static_cast<char>('0' + (octet % 10u)));
}

constexpr std::string format_ipv4(std::uint32_t ip) {
  std::string out;
  out.reserve(15);
  append_octet(out, (ip >> 24) & 0xffu);
  out.push_back('.');
  append_octet(out, (ip >> 16) & 0xffu);
  out.push_back('.');
  append_octet(out, (ip >> 8) & 0xffu);
  out.push_back('.');
  append_octet(out, ip & 0xffu);
  return out;
}

constexpr std::string format_ipv6(const std::uint8_t addr[16]) {
  std::string out;
  for (int i = 0; i < 8; ++i) {
    if (i > 0) out.push_back(':');
    const std::uint32_t group =
        (static_cast<std::uint32_t>(addr[i * 2]) << 8) | static_cast<std::uint32_t>(addr[i * 2 + 1]);
    out += format_hex16(group);
  }
  return out;
}

constexpr Tri judge_ipv6_text(std::string_view text, std::string* canonical_out = nullptr) {
  std::vector<std::array<std::uint8_t, 16>> addrs;
  if (!expand_ipv6(text, addrs) || addrs.empty()) return Tri::bad;
  std::sort(addrs.begin(), addrs.end());
  addrs.erase(std::unique(addrs.begin(), addrs.end()), addrs.end());
  for (const auto& addr : addrs) {
    if (ipv6_is_blocked(addr.data())) return Tri::block;
  }
  if (addrs.size() != 1) return Tri::block;
  if (canonical_out != nullptr) *canonical_out = format_ipv6(addrs[0].data());
  return Tri::allow;
}

constexpr bool is_hex_number_token(std::string_view text) {
  if (text.size() < 3 || text[0] != '0' || (text[1] != 'x' && text[1] != 'X')) return false;
  for (std::size_t i = 2; i < text.size(); ++i) {
    if (hex_val(static_cast<unsigned char>(text[i])) < 0) return false;
  }
  return true;
}

constexpr bool ends_in_a_number(std::string_view host) {
  const auto dot = host.rfind('.');
  const std::string_view last = dot == std::string_view::npos ? host : host.substr(dot + 1);
  return is_digits(last) || is_hex_number_token(last);
}

constexpr bool valid_dns_name(std::string_view host) {
  if (host.empty() || host.size() > 253) return false;
  std::size_t label_len = 0;
  unsigned char prev = 0;
  for (std::size_t i = 0; i <= host.size(); ++i) {
    const bool at_end = i == host.size();
    const unsigned char c = at_end ? static_cast<unsigned char>('.')
                                   : static_cast<unsigned char>(host[i]);
    if (c == '.') {
      if (label_len == 0 || label_len > 63) return false;
      if (prev == static_cast<unsigned char>('-')) return false;
      label_len = 0;
      prev = '.';
      continue;
    }
    const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    if (!alnum && c != '-' && c != '_' && c < 0x80) return false;
    if (label_len == 0 && c == '-') return false;
    ++label_len;
    prev = c;
  }
  return true;
}

enum class HostRoute { resolve, allow, refuse };

constexpr HostRoute route_host(std::string& host, std::string* canonical_ipv4 = nullptr) {
  if (host.empty()) return HostRoute::refuse;
  if (host.back() == '.') {
    host.pop_back();
    if (host.empty() || host.back() == '.') return HostRoute::refuse;
  }
  if (ends_in_a_number(host)) {
    std::vector<std::uint32_t> ips;
    if (!collect_ipv4(host, ips)) return HostRoute::refuse;
    std::sort(ips.begin(), ips.end());
    ips.erase(std::unique(ips.begin(), ips.end()), ips.end());
    if (ips.empty()) return HostRoute::refuse;
    for (std::uint32_t ip : ips) {
      if (ipv4_is_blocked(ip)) return HostRoute::refuse;
    }
    if (ips.size() != 1) return HostRoute::refuse;
    if (canonical_ipv4 != nullptr) *canonical_ipv4 = format_ipv4(ips[0]);
    return HostRoute::allow;
  }
  if (!valid_dns_name(host)) return HostRoute::refuse;
  return HostRoute::resolve;
}

constexpr bool percent_decode(std::string_view in, std::string& out) {
  out.clear();
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(in[i]);
    if (c == '%') {
      if (i + 2 >= in.size()) return false;
      const int hi = hex_val(static_cast<unsigned char>(in[i + 1]));
      const int lo = hex_val(static_cast<unsigned char>(in[i + 2]));
      if (hi < 0 || lo < 0) return false;
      c = static_cast<unsigned char>((hi << 4) | lo);
      i += 2;
    }
    if (c == 0 || c < 0x20 || c == 0x7f) return false;
    out.push_back(static_cast<char>(c));
  }
  return true;
}

constexpr bool valid_port(std::string_view port) {
  if (port.empty() || port.size() > 5) return false;
  unsigned value = 0;
  for (char ch : port) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c < '0' || c > '9') return false;
    value = value * 10u + static_cast<unsigned>(c - '0');
  }
  return value <= 65535u;
}

constexpr bool decoded_host_chars_ok(std::string_view host) {
  if (host.empty()) return false;
  for (char ch : host) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c == 0x7f) return false;
    switch (c) {
      case '@':
      case '/':
      case '\\':
      case '#':
      case '?':
      case '[':
      case ']':
      case ':':
      case '%':
        return false;
      default:
        break;
    }
  }
  return true;
}

struct Target {
  enum class Kind { resolve, allow, refuse } kind;
  std::string host;
  std::vector<wormhole::guard::Address> addresses;
};

constexpr Target parse_target(std::string_view url) {
  Target bad{Target::Kind::refuse, {}, {}};
  if (url.empty()) return bad;
  for (char ch : url) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c == 0x7f || c == '\\') return bad;
  }

  const auto sep = url.find("://");
  if (sep == std::string_view::npos || sep == 0) return bad;
  std::string scheme(url.substr(0, sep));
  ascii_tolower_inplace(scheme);
  if (scheme != "http" && scheme != "https") return bad;

  std::string_view rest = url.substr(sep + 3);
  const auto hash = rest.find('#');
  if (hash != std::string_view::npos) rest = rest.substr(0, hash);
  const auto query = rest.find('?');
  if (query != std::string_view::npos) rest = rest.substr(0, query);
  const auto slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);
  if (rest.empty()) return bad;

  const auto at = rest.rfind('@');
  if (at != std::string_view::npos) rest = rest.substr(at + 1);
  if (rest.empty()) return bad;

  if (rest.front() == '[') {
    const auto end = rest.find(']');
    if (end == std::string_view::npos || end < 2) return bad;
    const std::string_view after = rest.substr(end + 1);
    if (!after.empty()) {
      if (after.front() != ':' || !valid_port(after.substr(1))) return bad;
    }
    std::string inner;
    if (!percent_decode(rest.substr(1, end - 1), inner)) return bad;
    std::string canonical_v6;
    if (judge_ipv6_text(inner, &canonical_v6) != Tri::allow) return bad;
    return Target{Target::Kind::allow, {}, {wormhole::guard::Address{6, std::move(canonical_v6)}}};
  }

  std::string_view hostview = rest;
  const auto colon = rest.rfind(':');
  if (colon != std::string_view::npos) {
    const std::string_view maybe_host = rest.substr(0, colon);
    const std::string_view maybe_port = rest.substr(colon + 1);
    if (maybe_host.find(':') != std::string_view::npos || !valid_port(maybe_port)) return bad;
    hostview = maybe_host;
  }
  if (hostview.empty()) return bad;

  std::string host;
  if (!percent_decode(hostview, host) || !decoded_host_chars_ok(host)) return bad;
  ascii_tolower_inplace(host);
  std::string canonical_v4;
  const HostRoute route = route_host(host, &canonical_v4);
  if (route == HostRoute::allow) {
    return Target{Target::Kind::allow, {}, {wormhole::guard::Address{4, std::move(canonical_v4)}}};
  }
  if (route == HostRoute::refuse) return bad;
  return Target{Target::Kind::resolve, std::move(host), {}};
}

constexpr bool normalize_address(const wormhole::guard::Address& address, wormhole::guard::Address& out) {
  if (address.family == 4) {
    std::uint32_t ip = 0;
    if (!parse_ipv4_strict(address.numeric, ip)) return false;
    if (ipv4_is_blocked(ip)) return false;
    out = wormhole::guard::Address{4, format_ipv4(ip)};
    return true;
  }
  if (address.family == 6) {
    std::string canonical;
    if (judge_ipv6_text(address.numeric, &canonical) != Tri::allow) return false;
    out = wormhole::guard::Address{6, std::move(canonical)};
    return true;
  }
  return false;
}

template <class Fetch>
constexpr wormhole::guard::CheckResult evaluate(std::string_view url, Fetch&& fetch) {
  using wormhole::guard::CheckResult;
  using wormhole::guard::Verdict;
  const Target target = parse_target(url);
  if (target.kind == Target::Kind::allow) return CheckResult{Verdict::allow, target.addresses};
  if (target.kind == Target::Kind::refuse) return CheckResult{Verdict::refuse, {}};
  const auto addrs = fetch(std::string_view(target.host));
  if (addrs.empty()) return CheckResult{Verdict::refuse, {}};
  std::vector<wormhole::guard::Address> validated;
  validated.reserve(addrs.size());
  for (const auto& address : addrs) {
    wormhole::guard::Address norm{};
    if (!normalize_address(address, norm)) return CheckResult{Verdict::refuse, {}};
    validated.push_back(std::move(norm));
  }
  return CheckResult{Verdict::allow, std::move(validated)};
}

struct HostPortTarget {
  enum class Kind { resolve, allow, refuse } kind;
  std::string host;
  int port = 0;
  std::vector<wormhole::guard::Address> addresses;
};

constexpr bool parse_nonzero_port(std::string_view port_sv, int& out_port) {
  if (port_sv.empty() || port_sv.size() > 5) return false;
  unsigned value = 0;
  for (char ch : port_sv) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c < '0' || c > '9') return false;
    value = value * 10u + static_cast<unsigned>(c - '0');
  }
  if (value == 0u || value > 65535u) return false;
  out_port = static_cast<int>(value);
  return true;
}

constexpr HostPortTarget parse_host_port_target(std::string_view spec) {
  HostPortTarget bad{HostPortTarget::Kind::refuse, {}, 0, {}};
  if (spec.empty() || spec.size() > 300) return bad;
  for (char ch : spec) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c == 0x7f || c == '\\' || c == '/' || c == '?' || c == '#' || c == '@') return bad;
  }

  if (spec.front() == '[') {
    const auto end = spec.find(']');
    if (end == std::string_view::npos || end < 2) return bad;
    const std::string_view after = spec.substr(end + 1);
    if (after.size() < 2 || after.front() != ':') return bad;
    int port = 0;
    if (!parse_nonzero_port(after.substr(1), port)) return bad;
    std::string inner;
    if (!percent_decode(spec.substr(1, end - 1), inner)) return bad;
    std::string canonical_v6;
    if (judge_ipv6_text(inner, &canonical_v6) != Tri::allow) return bad;
    std::string host_copy = canonical_v6;
    return HostPortTarget{HostPortTarget::Kind::allow, std::move(host_copy), port,
                          {wormhole::guard::Address{6, std::move(canonical_v6)}}};
  }

  const auto colon = spec.rfind(':');
  if (colon == std::string_view::npos || colon == 0) return bad;
  const std::string_view hostview = spec.substr(0, colon);
  const std::string_view portview = spec.substr(colon + 1);
  if (hostview.find(':') != std::string_view::npos) return bad;
  int port = 0;
  if (!parse_nonzero_port(portview, port)) return bad;

  std::string host;
  if (!percent_decode(hostview, host) || !decoded_host_chars_ok(host)) return bad;
  ascii_tolower_inplace(host);
  std::string canonical_v4;
  const HostRoute route = route_host(host, &canonical_v4);
  if (route == HostRoute::allow) {
    std::string host_copy = canonical_v4;
    return HostPortTarget{HostPortTarget::Kind::allow, std::move(host_copy), port,
                          {wormhole::guard::Address{4, std::move(canonical_v4)}}};
  }
  if (route == HostRoute::refuse) return bad;
  return HostPortTarget{HostPortTarget::Kind::resolve, std::move(host), port, {}};
}

}  // namespace

namespace wormhole::guard {

CheckResult check_url_with_addresses(std::string_view absolute_url, const Resolver& resolver) {
  return evaluate(absolute_url, [&](std::string_view host) {
    if (!resolver) return std::vector<Address>{};
    return resolver(host);
  });
}

Verdict check_url(std::string_view absolute_url, const Resolver& resolver) {
  return check_url_with_addresses(absolute_url, resolver).verdict;
}

HostPortCheckResult check_host_port_with_addresses(std::string_view host_port, const Resolver& resolver) {
  HostPortTarget target = parse_host_port_target(host_port);
  if (target.kind == HostPortTarget::Kind::allow) {
    return HostPortCheckResult{Verdict::allow, std::move(target.host), target.port, std::move(target.addresses)};
  }
  if (target.kind == HostPortTarget::Kind::refuse) {
    return HostPortCheckResult{Verdict::refuse, {}, 0, {}};
  }
  if (!resolver) return HostPortCheckResult{Verdict::refuse, {}, 0, {}};
  const auto addrs = resolver(std::string_view(target.host));
  if (addrs.empty()) return HostPortCheckResult{Verdict::refuse, {}, 0, {}};
  std::vector<Address> validated;
  validated.reserve(addrs.size());
  for (const auto& address : addrs) {
    Address norm{};
    if (!normalize_address(address, norm)) return HostPortCheckResult{Verdict::refuse, {}, 0, {}};
    validated.push_back(std::move(norm));
  }
  return HostPortCheckResult{Verdict::allow, std::move(target.host), target.port, std::move(validated)};
}

}  // namespace wormhole::guard
