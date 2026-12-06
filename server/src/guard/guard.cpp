#include "guard.hpp"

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

constexpr char ascii_tolower_char(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
}

constexpr bool ascii_ieq(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (ascii_tolower_char(static_cast<unsigned char>(a[i])) !=
        ascii_tolower_char(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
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

struct PartValues {
  std::uint64_t vals[2]{};
  std::size_t count = 0;
};

struct Ipv4List {
  std::uint32_t data[16]{};
  std::size_t count = 0;
};

struct Ipv6List {
  std::array<std::uint8_t, 16> data[16]{};
  std::size_t count = 0;
};

// A leading zero is both decimal and octal. Callers refuse the literal when
// those readings differ or when any reading is a blocked address.
constexpr bool part_values(std::string_view part, PartValues& values) {
  values.count = 0;
  if (part.size() >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X')) {
    std::uint64_t hex = 0;
    if (!parse_u64(part.substr(2), 16, hex)) return false;
    values.vals[values.count++] = hex;
    return true;
  }
  if (!is_digits(part)) return false;
  std::uint64_t decimal = 0;
  if (!parse_u64(part, 10, decimal)) return false;
  values.vals[values.count++] = decimal;
  if (part.size() >= 2 && part[0] == '0' && all_octal_digits(part)) {
    std::uint64_t octal = 0;
    if (!parse_u64(part, 8, octal)) return false;
    if (octal != decimal) values.vals[values.count++] = octal;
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
constexpr bool collect_ipv4(std::string_view host, Ipv4List& ips) {
  ips.count = 0;
  std::string_view parts[4];
  std::size_t part_count = 0;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= host.size(); ++i) {
    if (i != host.size() && host[i] != '.') continue;
    if (i == start || part_count >= 4) return false;
    parts[part_count++] = host.substr(start, i - start);
    start = i + 1;
  }
  if (part_count == 0 || part_count > 4) return false;

  PartValues options[4];
  std::size_t total = 1;
  for (std::size_t p = 0; p < part_count; ++p) {
    if (!part_values(parts[p], options[p]) || options[p].count == 0) return false;
    if (total > 16 / options[p].count) return false;
    total *= options[p].count;
  }

  const int n = static_cast<int>(part_count);
  const int last_bits = 8 * (5 - n);
  const std::uint64_t last_max = (std::uint64_t{1} << last_bits) - 1ull;

  for (std::size_t combo = 0; combo < total; ++combo) {
    std::uint64_t chosen[4] = {};
    std::size_t index = combo;
    for (int i = 0; i < n; ++i) {
      const std::size_t width = options[i].count;
      chosen[i] = options[i].vals[index % width];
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
    ips.data[ips.count++] = static_cast<std::uint32_t>(acc);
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

constexpr bool parse_side(std::string_view side, std::uint16_t groups[8], std::size_t& count) {
  count = 0;
  if (side.empty()) return true;
  std::size_t i = 0;
  while (i < side.size()) {
    if (count >= 8) return false;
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
    groups[count++] = static_cast<std::uint16_t>(value);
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

  std::uint16_t left[8]{};
  std::size_t left_count = 0;
  std::uint16_t right[8]{};
  std::size_t right_count = 0;
  if (compress == std::string_view::npos) {
    if (!parse_side(text, left, left_count) || left_count != 8) return false;
  } else {
    if (!parse_side(text.substr(0, compress), left, left_count)) return false;
    if (!parse_side(text.substr(compress + 2), right, right_count)) return false;
    if (left_count + right_count > 7) return false;
  }

  std::uint16_t full[8] = {};
  std::size_t count = 0;
  for (std::size_t i = 0; i < left_count; ++i) full[count++] = left[i];
  if (compress != std::string_view::npos) {
    const std::size_t zeros = 8 - left_count - right_count;
    for (std::size_t z = 0; z < zeros; ++z) full[count++] = 0;
  }
  for (std::size_t i = 0; i < right_count; ++i) full[count++] = right[i];
  if (count != 8) return false;

  for (int i = 0; i < 8; ++i) {
    out[i * 2] = static_cast<std::uint8_t>(full[i] >> 8);
    out[i * 2 + 1] = static_cast<std::uint8_t>(full[i] & 0xff);
  }
  return true;
}

constexpr std::size_t write_hex16(std::uint32_t value, char* buf) {
  if (value == 0) {
    buf[0] = '0';
    return 1;
  }
  std::size_t n = 0;
  bool started = false;
  for (int shift = 12; shift >= 0; shift -= 4) {
    const unsigned digit = (value >> shift) & 0xfu;
    if (!started && digit == 0) continue;
    started = true;
    buf[n++] = "0123456789abcdef"[digit];
  }
  return n;
}

constexpr std::size_t write_hex_groups(std::uint32_t ip, char* buf) {
  std::size_t pos = write_hex16((ip >> 16) & 0xffffu, buf);
  buf[pos++] = ':';
  pos += write_hex16(ip & 0xffffu, buf + pos);
  return pos;
}

constexpr bool expand_ipv6(std::string_view input, Ipv6List& out) {
  out.count = 0;
  if (input.empty() || input.size() > 256) return false;
  std::string_view text = input;
  const auto zone = text.find('%');
  if (zone != std::string_view::npos) {
    if (zone == 0) return false;
    text = text.substr(0, zone);
  }
  if (text.empty()) return false;

  const auto dot = text.find('.');
  if (dot == std::string_view::npos) {
    std::array<std::uint8_t, 16> addr{};
    if (!parse_ipv6_hex(text, addr.data())) return false;
    out.data[out.count++] = addr;
    return true;
  }

  const auto colon = text.rfind(':');
  if (colon == std::string_view::npos || colon + 1 >= text.size()) return false;
  Ipv4List v4s;
  if (!collect_ipv4(text.substr(colon + 1), v4s) || v4s.count == 0) {
    return false;
  }
  char buf[280]{};
  const std::size_t prefix_len = colon + 1;
  for (std::size_t i = 0; i < prefix_len; ++i) buf[i] = text[i];
  for (std::size_t k = 0; k < v4s.count; ++k) {
    const std::size_t suffix_len = write_hex_groups(v4s.data[k], buf + prefix_len);
    std::array<std::uint8_t, 16> addr{};
    if (!parse_ipv6_hex(std::string_view(buf, prefix_len + suffix_len), addr.data())) continue;
    out.data[out.count++] = addr;
  }
  return out.count > 0;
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
  char buf[40]{};
  std::size_t pos = 0;
  for (int i = 0; i < 8; ++i) {
    if (i > 0) buf[pos++] = ':';
    const std::uint32_t group =
        (static_cast<std::uint32_t>(addr[i * 2]) << 8) | static_cast<std::uint32_t>(addr[i * 2 + 1]);
    pos += write_hex16(group, buf + pos);
  }
  return std::string(buf, pos);
}

constexpr Tri judge_ipv6_text(std::string_view text, std::string* canonical_out = nullptr) {
  Ipv6List addrs;
  if (!expand_ipv6(text, addrs) || addrs.count == 0) return Tri::bad;
  for (std::size_t i = 0; i < addrs.count; ++i) {
    if (ipv6_is_blocked(addrs.data[i].data())) return Tri::block;
    if (i > 0 && addrs.data[i] != addrs.data[0]) return Tri::block;
  }
  if (canonical_out != nullptr) *canonical_out = format_ipv6(addrs.data[0].data());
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

constexpr HostRoute route_host(std::string_view& host, std::string* canonical_ipv4 = nullptr) {
  if (host.empty()) return HostRoute::refuse;
  if (host.back() == '.') {
    host.remove_suffix(1);
    if (host.empty() || host.back() == '.') return HostRoute::refuse;
  }
  if (ends_in_a_number(host)) {
    Ipv4List ips;
    if (!collect_ipv4(host, ips) || ips.count == 0) return HostRoute::refuse;
    for (std::size_t i = 0; i < ips.count; ++i) {
      if (ipv4_is_blocked(ips.data[i])) return HostRoute::refuse;
      if (i > 0 && ips.data[i] != ips.data[0]) return HostRoute::refuse;
    }
    if (canonical_ipv4 != nullptr) *canonical_ipv4 = format_ipv4(ips.data[0]);
    return HostRoute::allow;
  }
  if (!valid_dns_name(host)) return HostRoute::refuse;
  return HostRoute::resolve;
}

constexpr bool percent_decode_stack(std::string_view in, char* buf, std::size_t cap, std::size_t& out_len,
                                      bool lowercase) {
  out_len = 0;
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
    if (out_len >= cap) return false;
    buf[out_len++] = lowercase ? ascii_tolower_char(c) : static_cast<char>(c);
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
  const std::string_view scheme = url.substr(0, sep);
  if (!ascii_ieq(scheme, "http") && !ascii_ieq(scheme, "https")) return bad;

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
    char inner_buf[257]{};
    std::size_t inner_len = 0;
    if (!percent_decode_stack(rest.substr(1, end - 1), inner_buf, sizeof(inner_buf), inner_len, false)) {
      return bad;
    }
    std::string canonical_v6;
    if (judge_ipv6_text(std::string_view(inner_buf, inner_len), &canonical_v6) != Tri::allow) return bad;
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

  char host_buf[256]{};
  std::size_t host_len = 0;
  if (!percent_decode_stack(hostview, host_buf, sizeof(host_buf), host_len, true)) return bad;
  std::string_view host(host_buf, host_len);
  if (!decoded_host_chars_ok(host)) return bad;
  std::string canonical_v4;
  const HostRoute route = route_host(host, &canonical_v4);
  if (route == HostRoute::allow) {
    return Target{Target::Kind::allow, {}, {wormhole::guard::Address{4, std::move(canonical_v4)}}};
  }
  if (route == HostRoute::refuse) return bad;
  return Target{Target::Kind::resolve, std::string(host), {}};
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
    char inner_buf[257]{};
    std::size_t inner_len = 0;
    if (!percent_decode_stack(spec.substr(1, end - 1), inner_buf, sizeof(inner_buf), inner_len, false)) {
      return bad;
    }
    std::string canonical_v6;
    if (judge_ipv6_text(std::string_view(inner_buf, inner_len), &canonical_v6) != Tri::allow) return bad;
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

  char host_buf[256]{};
  std::size_t host_len = 0;
  if (!percent_decode_stack(hostview, host_buf, sizeof(host_buf), host_len, true)) return bad;
  std::string_view host(host_buf, host_len);
  if (!decoded_host_chars_ok(host)) return bad;
  std::string canonical_v4;
  const HostRoute route = route_host(host, &canonical_v4);
  if (route == HostRoute::allow) {
    std::string host_copy = canonical_v4;
    return HostPortTarget{HostPortTarget::Kind::allow, std::move(host_copy), port,
                          {wormhole::guard::Address{4, std::move(canonical_v4)}}};
  }
  if (route == HostRoute::refuse) return bad;
  return HostPortTarget{HostPortTarget::Kind::resolve, std::string(host), port, {}};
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
