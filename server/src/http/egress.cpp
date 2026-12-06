#include "egress.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

constexpr std::size_t kMaxSubnetCooldownIps = 256;
constexpr std::size_t kMaxHostCooldowns = 256;
constexpr std::size_t kMaxSessionEpochs = 16384;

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

std::string percent_decode(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (std::size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '%' && i + 2 < input.size()) {
      const int hi = hex_digit(static_cast<unsigned char>(input[i + 1]));
      const int lo = hex_digit(static_cast<unsigned char>(input[i + 2]));
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(input[i]);
  }
  return out;
}

bool has_control_chars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) return true;
  }
  return false;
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

bool is_all_zero_v6(const std::array<std::uint8_t, 16>& addr) {
  for (std::uint8_t b : addr) {
    if (b != 0) return false;
  }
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

void mask_ipv6_network(std::array<std::uint8_t, 16>& addr, int prefix_len) {
  const int full = prefix_len / 8;
  const int rem = prefix_len % 8;
  if (rem > 0 && full < 16) {
    const std::uint8_t mask = static_cast<std::uint8_t>(0xffu << (8 - rem));
    addr[static_cast<std::size_t>(full)] &= mask;
  }
  for (int i = full + (rem > 0 ? 1 : 0); i < 16; ++i) {
    addr[static_cast<std::size_t>(i)] = 0;
  }
}

std::uint64_t fnv1a_64(std::string_view data, std::uint64_t seed = 14695981039346656037ULL) {
  std::uint64_t hash = seed;
  for (unsigned char ch : data) {
    hash ^= static_cast<std::uint64_t>(ch);
    hash *= 1099511628211ULL;
  }
  return hash;
}

std::uint64_t splitmix64(std::uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

std::string base64_encode(std::string_view input) {
  static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((input.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= input.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8) |
                            static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 2]));
    out.push_back(kTable[(v >> 18) & 0x3fu]);
    out.push_back(kTable[(v >> 12) & 0x3fu]);
    out.push_back(kTable[(v >> 6) & 0x3fu]);
    out.push_back(kTable[v & 0x3fu]);
    i += 3;
  }
  const std::size_t rem = input.size() - i;
  if (rem == 1) {
    const std::uint32_t v = static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16;
    out.push_back(kTable[(v >> 18) & 0x3fu]);
    out.push_back(kTable[(v >> 12) & 0x3fu]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    const std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8);
    out.push_back(kTable[(v >> 18) & 0x3fu]);
    out.push_back(kTable[(v >> 12) & 0x3fu]);
    out.push_back(kTable[(v >> 6) & 0x3fu]);
    out.push_back('=');
  }
  return out;
}

bool valid_peer_hostname(std::string_view host) {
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

bool parse_peer_url(std::string_view raw, EgressPeerProtocol& proto_out, std::string& host_out, int& port_out,
                    std::string& auth_out, std::string& user_out, std::string& pass_out,
                    std::string& label_out) {
  raw = trim_ows(raw);
  if (raw.empty() || raw.size() > 512) return false;
  for (char ch : raw) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c >= 0x7f) return false;
  }
  const auto scheme_end = raw.find("://");
  if (scheme_end == std::string_view::npos) return false;
  const std::string scheme = ascii_lower(raw.substr(0, scheme_end));

  EgressPeerProtocol proto = EgressPeerProtocol::Http;
  int default_port = 80;
  if (scheme == "http") {
    proto = EgressPeerProtocol::Http;
    default_port = 80;
  } else if (scheme == "https") {
    proto = EgressPeerProtocol::Https;
    default_port = 443;
  } else if (scheme == "socks5") {
    proto = EgressPeerProtocol::Socks5;
    default_port = 1080;
  } else if (scheme == "socks5h") {
    proto = EgressPeerProtocol::Socks5h;
    default_port = 1080;
  } else {
    return false;
  }

  std::string_view rest = raw.substr(scheme_end + 3);
  if (!rest.empty() && rest.back() == '/') rest.remove_suffix(1);
  if (rest.empty() || rest.find('/') != std::string_view::npos || rest.find('?') != std::string_view::npos ||
      rest.find('#') != std::string_view::npos) {
    return false;
  }

  auth_out.clear();
  user_out.clear();
  pass_out.clear();
  const auto at = rest.rfind('@');
  std::string_view hostport = rest;
  if (at != std::string_view::npos) {
    const std::string_view userinfo = rest.substr(0, at);
    if (userinfo.empty()) return false;
    const auto colon = userinfo.find(':');
    bool has_colon = false;
    if (colon == std::string_view::npos) {
      user_out = percent_decode(userinfo);
    } else {
      if (colon == 0) return false;
      has_colon = true;
      user_out = percent_decode(userinfo.substr(0, colon));
      pass_out = percent_decode(userinfo.substr(colon + 1));
    }
    if (user_out.empty() || has_control_chars(user_out) || has_control_chars(pass_out)) {
      return false;
    }
    if (proto == EgressPeerProtocol::Http || proto == EgressPeerProtocol::Https) {
      const std::string cred = has_colon ? (user_out + ":" + pass_out) : user_out;
      auth_out = "Basic " + base64_encode(cred);
    }
    hostport = rest.substr(at + 1);
  }
  if (hostport.empty()) return false;

  int port = default_port;
  std::string host;
  bool is_v6 = false;
  if (hostport.front() == '[') {
    const auto bracket = hostport.find(']');
    if (bracket == std::string_view::npos || bracket < 2) return false;
    std::array<std::uint8_t, 16> v6{};
    if (!parse_ipv6(hostport.substr(1, bracket - 1), v6) || is_all_zero_v6(v6)) return false;
    host = format_ipv6(v6);
    is_v6 = true;
    const std::string_view after = hostport.substr(bracket + 1);
    if (!after.empty()) {
      if (after.front() != ':' || !parse_uint_range(after.substr(1), 1, 65535, port)) return false;
    }
  } else {
    const auto first_colon = hostport.find(':');
    const auto last_colon = hostport.rfind(':');
    if (first_colon != last_colon) return false;
    std::string_view host_part = hostport;
    if (first_colon != std::string_view::npos) {
      host_part = hostport.substr(0, first_colon);
      if (!parse_uint_range(hostport.substr(first_colon + 1), 1, 65535, port)) return false;
    }
    if (host_part.empty()) return false;
    const std::string lower = ascii_lower(host_part);
    std::uint32_t v4 = 0;
    if (parse_ipv4(lower, v4)) {
      if (v4 == 0) return false;
      host = format_ipv4(v4);
    } else if (valid_peer_hostname(lower)) {
      host = lower;
    } else {
      return false;
    }
  }

  proto_out = proto;
  host_out = std::move(host);
  port_out = port;
  label_out = scheme + "://" + (is_v6 ? ("[" + host_out + "]") : host_out) + ":" + std::to_string(port_out);
  return true;
}

std::string make_sticky_key(EgressPolicy policy, std::string_view session_key, std::string_view norm_host) {
  if (policy == EgressPolicy::PerSession) {
    return std::string(session_key);
  }
  if (policy == EgressPolicy::PerHost) {
    if (session_key.empty() && norm_host.empty()) return {};
    std::string key;
    key.reserve(session_key.size() + 1 + norm_host.size());
    key.append(session_key);
    key.push_back('\0');
    key.append(norm_host);
    return key;
  }
  return {};
}

std::string_view strip_inline_comment(std::string_view line) {
  for (std::size_t i = 0; i < line.size(); ++i) {
    if (line[i] == '#' && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
      return trim_ows(line.substr(0, i));
    }
  }
  return line;
}

}  // namespace

bool parse_egress_policy(std::string_view text, EgressPolicy& out) {
  const std::string lower = ascii_lower(trim_ows(text));
  if (lower == "sticky" || lower == "per-session" || lower == "session") {
    out = EgressPolicy::PerSession;
    return true;
  }
  if (lower == "per-request" || lower == "request" || lower == "round-robin") {
    out = EgressPolicy::PerRequest;
    return true;
  }
  if (lower == "per-host" || lower == "sticky-host") {
    out = EgressPolicy::PerHost;
    return true;
  }
  return false;
}

EgressPool::EgressPool(EgressConfig config) : config_(config) {
  if (config_.cooldown_seconds < 1) config_.cooldown_seconds = 1;
  if (config_.max_failures < 1) config_.max_failures = 1;
}

bool EgressPool::add_ip_spec(std::string_view spec) {
  if (spec.empty()) return false;
  std::vector<Entry> parsed;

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

    Entry entry;
    std::uint32_t v4 = 0;
    std::array<std::uint8_t, 16> v6{};
    if (parse_ipv4(addr_part, v4)) {
      if (v4 == 0) return false;
      int prefix = 32;
      if (has_prefix && !parse_uint_range(prefix_part, 32, 32, prefix)) return false;
      entry.kind = EgressKind::LocalV4;
      entry.v4 = v4;
      entry.prefix_len = 32;
      entry.label = format_ipv4(v4);
    } else if (parse_ipv6(addr_part, v6)) {
      int prefix = 128;
      if (has_prefix && !parse_uint_range(prefix_part, 1, 128, prefix)) return false;
      std::uint32_t mapped_v4 = 0;
      if (prefix == 128 && is_ipv4_mapped_v6(v6, mapped_v4)) {
        if (mapped_v4 == 0) return false;
        entry.kind = EgressKind::LocalV4;
        entry.v4 = mapped_v4;
        entry.prefix_len = 32;
        entry.label = format_ipv4(mapped_v4);
      } else if (prefix == 128) {
        if (is_all_zero_v6(v6)) return false;
        entry.kind = EgressKind::LocalV6;
        entry.v6 = v6;
        entry.prefix_len = 128;
        entry.label = format_ipv6(v6);
      } else {
        mask_ipv6_network(v6, prefix);
        entry.kind = EgressKind::LocalV6Subnet;
        entry.v6 = v6;
        entry.prefix_len = prefix;
        entry.label = format_ipv6(v6) + "/" + std::to_string(prefix);
      }
    } else {
      return false;
    }

    parsed.push_back(std::move(entry));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }

  std::lock_guard<std::mutex> lock(mu_);
  for (Entry& entry : parsed) {
    bool duplicate = false;
    for (const Entry& existing : entries_) {
      if (existing.kind == entry.kind && existing.label == entry.label) {
        duplicate = true;
        break;
      }
    }
    if (duplicate) continue;
    entry.id = next_entry_id_++;
    entry.from_peer_file = false;
    entries_.push_back(std::move(entry));
  }
  return true;
}

bool EgressPool::add_peer_spec(std::string_view spec) {
  if (spec.empty()) return false;
  std::vector<Entry> parsed;

  std::size_t pos = 0;
  while (pos <= spec.size()) {
    const auto comma = spec.find(',', pos);
    const std::string_view raw =
        trim_ows(comma == std::string_view::npos ? spec.substr(pos) : spec.substr(pos, comma - pos));
    if (raw.empty()) return false;

    Entry entry;
    entry.kind = EgressKind::Peer;
    if (!parse_peer_url(raw, entry.peer_protocol, entry.peer_host, entry.peer_port, entry.peer_auth,
                        entry.peer_username, entry.peer_password, entry.label)) {
      return false;
    }
    parsed.push_back(std::move(entry));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }

  std::lock_guard<std::mutex> lock(mu_);
  for (Entry& entry : parsed) {
    bool duplicate = false;
    for (Entry& existing : entries_) {
      if (existing.kind == EgressKind::Peer && existing.peer_protocol == entry.peer_protocol &&
          existing.label == entry.label) {
        existing.from_peer_file = false;
        duplicate = true;
        break;
      }
    }
    if (duplicate) continue;
    entry.id = next_entry_id_++;
    entry.from_peer_file = false;
    entries_.push_back(std::move(entry));
  }
  return true;
}

bool EgressPool::set_peer_file(std::string path) {
  std::lock_guard<std::mutex> lock(mu_);
  if (path.empty()) return false;
  peer_file_path_ = std::move(path);
  peer_file_loaded_ = false;
  peer_file_mtime_ = {};
  peer_file_size_ = 0;
  return reload_peer_file_locked(true);
}

bool EgressPool::reload_peer_file(bool force) {
  std::lock_guard<std::mutex> lock(mu_);
  return reload_peer_file_locked(force);
}

void EgressPool::replace_dynamic_peers_locked(std::vector<Entry> parsed) {
  std::vector<Entry> next_entries;
  next_entries.reserve(entries_.size() + parsed.size());
  for (Entry& existing : entries_) {
    if (!existing.from_peer_file) {
      next_entries.push_back(std::move(existing));
    }
  }

  for (Entry& cand : parsed) {
    bool duplicate = false;
    for (const Entry& kept : next_entries) {
      if (kept.kind == EgressKind::Peer && kept.peer_protocol == cand.peer_protocol &&
          kept.label == cand.label) {
        duplicate = true;
        break;
      }
    }
    if (duplicate) continue;

    bool preserved = false;
    for (Entry& old : entries_) {
      if (old.from_peer_file && old.kind == EgressKind::Peer && old.peer_protocol == cand.peer_protocol &&
          old.label == cand.label) {
        old.peer_host = std::move(cand.peer_host);
        old.peer_port = cand.peer_port;
        old.peer_auth = std::move(cand.peer_auth);
        old.peer_username = std::move(cand.peer_username);
        old.peer_password = std::move(cand.peer_password);
        next_entries.push_back(std::move(old));
        preserved = true;
        break;
      }
    }
    if (!preserved) {
      cand.id = next_entry_id_++;
      cand.from_peer_file = true;
      next_entries.push_back(std::move(cand));
    }
  }

  entries_ = std::move(next_entries);
}

bool EgressPool::set_dynamic_peers(const std::vector<std::string>& specs) {
  std::vector<Entry> parsed;
  for (const std::string& line : specs) {
    std::string_view sv = strip_inline_comment(trim_ows(line));
    if (sv.empty()) continue;
    std::size_t pos = 0;
    while (pos <= sv.size()) {
      const auto comma = sv.find(',', pos);
      const std::string_view raw =
          trim_ows(comma == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, comma - pos));
      if (raw.empty()) return false;
      Entry entry;
      entry.kind = EgressKind::Peer;
      entry.from_peer_file = true;
      if (!parse_peer_url(raw, entry.peer_protocol, entry.peer_host, entry.peer_port, entry.peer_auth,
                          entry.peer_username, entry.peer_password, entry.label)) {
        return false;
      }
      parsed.push_back(std::move(entry));
      if (comma == std::string_view::npos) break;
      pos = comma + 1;
    }
  }

  std::lock_guard<std::mutex> lock(mu_);
  replace_dynamic_peers_locked(std::move(parsed));
  return true;
}

bool EgressPool::reload_peer_file_locked(bool force) {
  if (peer_file_path_.empty()) return false;

  std::error_code ec;
  const std::filesystem::path p(peer_file_path_);
  const auto mtime = std::filesystem::last_write_time(p, ec);
  if (ec) return false;
  const auto fsize = std::filesystem::file_size(p, ec);
  if (ec) return false;

  if (!force && peer_file_loaded_ && mtime == peer_file_mtime_ && fsize == peer_file_size_) {
    return true;
  }

  std::ifstream in(p, std::ios::binary);
  if (!in.is_open()) return false;

  std::vector<Entry> parsed;
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::string_view sv = strip_inline_comment(trim_ows(line));
    if (sv.empty()) continue;

    std::size_t pos = 0;
    while (pos <= sv.size()) {
      const auto comma = sv.find(',', pos);
      const std::string_view raw =
          trim_ows(comma == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, comma - pos));
      if (raw.empty()) return false;

      Entry entry;
      entry.kind = EgressKind::Peer;
      entry.from_peer_file = true;
      if (!parse_peer_url(raw, entry.peer_protocol, entry.peer_host, entry.peer_port, entry.peer_auth,
                          entry.peer_username, entry.peer_password, entry.label)) {
        return false;
      }
      parsed.push_back(std::move(entry));
      if (comma == std::string_view::npos) break;
      pos = comma + 1;
    }
  }
  if (in.bad()) return false;

  replace_dynamic_peers_locked(std::move(parsed));
  peer_file_loaded_ = true;
  peer_file_mtime_ = mtime;
  peer_file_size_ = fsize;
  return true;
}

std::string EgressPool::peer_file() const {
  std::lock_guard<std::mutex> lock(mu_);
  return peer_file_path_;
}

bool EgressPool::empty() const {
  std::lock_guard<std::mutex> lock(mu_);
  return entries_.empty();
}

std::size_t EgressPool::size() const {
  std::lock_guard<std::mutex> lock(mu_);
  return entries_.size();
}

bool EgressPool::entry_matches(const Entry& entry, int family_mask) noexcept {
  if (family_mask == 0) return false;
  switch (entry.kind) {
    case EgressKind::LocalV4:
      return (family_mask & kFamilyV4) != 0;
    case EgressKind::LocalV6:
    case EgressKind::LocalV6Subnet:
      return (family_mask & kFamilyV6) != 0;
    case EgressKind::Peer:
      return true;
  }
  return false;
}

std::string EgressPool::synthesize_subnet_ip(const Entry& entry, std::uint64_t seed) {
  std::array<std::uint8_t, 16> addr = entry.v6;
  const std::uint64_t hi = splitmix64(seed ^ (static_cast<std::uint64_t>(entry.id) * 0x9e3779b97f4a7c15ULL));
  const std::uint64_t lo = splitmix64(hi ^ 0xbf58476d1ce4e5b9ULL);

  std::array<std::uint8_t, 16> rand_bytes{};
  for (int i = 0; i < 8; ++i) {
    rand_bytes[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((hi >> (56 - i * 8)) & 0xffu);
    rand_bytes[static_cast<std::size_t>(8 + i)] = static_cast<std::uint8_t>((lo >> (56 - i * 8)) & 0xffu);
  }

  const int full = entry.prefix_len / 8;
  const int rem = entry.prefix_len % 8;
  if (rem > 0 && full < 16) {
    const std::uint8_t net_mask = static_cast<std::uint8_t>(0xffu << (8 - rem));
    const std::uint8_t host_mask = static_cast<std::uint8_t>(~net_mask);
    addr[static_cast<std::size_t>(full)] =
        static_cast<std::uint8_t>((addr[static_cast<std::size_t>(full)] & net_mask) |
                                  (rand_bytes[static_cast<std::size_t>(full)] & host_mask));
  }
  for (int i = full + (rem > 0 ? 1 : 0); i < 16; ++i) {
    addr[static_cast<std::size_t>(i)] = rand_bytes[static_cast<std::size_t>(i)];
  }

  // Avoid all-zero host bits (subnet-router anycast address) when prefix_len < 127.
  if (entry.prefix_len < 127) {
    bool host_all_zero = true;
    if (rem > 0 && full < 16) {
      const std::uint8_t host_mask = static_cast<std::uint8_t>(~(0xffu << (8 - rem)));
      if ((addr[static_cast<std::size_t>(full)] & host_mask) != 0) host_all_zero = false;
    }
    for (int i = full + (rem > 0 ? 1 : 0); i < 16; ++i) {
      if (addr[static_cast<std::size_t>(i)] != 0) {
        host_all_zero = false;
        break;
      }
    }
    if (host_all_zero) {
      addr[15] |= 1u;
    }
  }

  return format_ipv6(addr);
}

EgressPool::TimePoint EgressPool::effective_cooldown_until_locked(const Entry& entry,
                                                                  std::string_view norm_host,
                                                                  TimePoint now) {
  TimePoint until = entry.cooldown_until;
  if (!norm_host.empty()) {
    for (const HostCooldown& hc : entry.host_cooldowns) {
      if (hc.host == norm_host && now < hc.until && hc.until > until) {
        until = hc.until;
      }
    }
  }
  return until;
}

EgressPool::Entry* EgressPool::find_entry_locked(std::size_t entry_id) {
  if (entry_id < entries_.size() && entries_[entry_id].id == entry_id) {
    return &entries_[entry_id];
  }
  for (Entry& entry : entries_) {
    if (entry.id == entry_id) return &entry;
  }
  return nullptr;
}

std::string EgressPool::pick_subnet_ip_locked(Entry& entry, std::string_view session_key,
                                              std::string_view norm_host, std::uint64_t epoch,
                                              TimePoint now) {
  std::erase_if(entry.subnet_cooldowns, [&](const CooldownIp& item) { return now >= item.until; });
  auto is_ip_cooling = [&](const std::string& ip) {
    for (const CooldownIp& item : entry.subnet_cooldowns) {
      if (item.ip == ip && (item.host.empty() || (!norm_host.empty() && item.host == norm_host))) {
        return true;
      }
    }
    return false;
  };

  const std::string sticky_key = make_sticky_key(config_.policy, session_key, norm_host);
  std::uint64_t base_seed = 0;
  if (!sticky_key.empty()) {
    base_seed = fnv1a_64(sticky_key, 14695981039346656037ULL ^ (epoch * 0x9e3779b97f4a7c15ULL));
  } else {
    base_seed = splitmix64(++subnet_seq_ ^ (static_cast<std::uint64_t>(entry.id) << 32));
  }

  std::string chosen;
  for (std::uint64_t attempt = 0; attempt < 32; ++attempt) {
    std::string ip = synthesize_subnet_ip(entry, base_seed + attempt * 0x517cc1b727220a95ULL);
    if (!is_ip_cooling(ip)) {
      chosen = std::move(ip);
      break;
    }
    if (chosen.empty()) chosen = std::move(ip);
  }
  return chosen;
}

EgressCandidate EgressPool::make_candidate_locked(Entry& entry, std::string_view session_key,
                                                  std::string_view norm_host, std::uint64_t epoch,
                                                  bool in_cooldown, TimePoint now) {
  EgressCandidate cand;
  cand.entry_id = entry.id;
  cand.kind = entry.kind;
  cand.in_cooldown = in_cooldown;
  switch (entry.kind) {
    case EgressKind::LocalV4:
      cand.family = 4;
      cand.source_ip = entry.label;
      cand.freebind = config_.freebind;
      break;
    case EgressKind::LocalV6:
      cand.family = 6;
      cand.source_ip = entry.label;
      cand.freebind = config_.freebind;
      break;
    case EgressKind::LocalV6Subnet:
      cand.family = 6;
      cand.source_ip = pick_subnet_ip_locked(entry, session_key, norm_host, epoch, now);
      cand.freebind = true;  // Routed IPv6 subnets require freebind/nonlocal bind on Linux.
      break;
    case EgressKind::Peer:
      cand.family = 0;
      cand.peer_protocol = entry.peer_protocol;
      cand.peer_host = entry.peer_host;
      cand.peer_port = entry.peer_port;
      cand.peer_auth = entry.peer_auth;
      cand.peer_username = entry.peer_username;
      cand.peer_password = entry.peer_password;
      break;
  }
  return cand;
}

std::uint64_t EgressPool::session_epoch_locked(std::string_view sticky_key) const {
  if (sticky_key.empty()) return 0;
  const auto it = session_epochs_.find(std::string(sticky_key));
  return it == session_epochs_.end() ? 0 : it->second;
}

void EgressPool::bump_session_epoch_locked(std::string_view sticky_key) {
  if (sticky_key.empty()) return;
  if (session_epochs_.size() >= kMaxSessionEpochs &&
      session_epochs_.find(std::string(sticky_key)) == session_epochs_.end()) {
    session_epochs_.clear();
  }
  ++session_epochs_[std::string(sticky_key)];
}

std::vector<EgressCandidate> EgressPool::select(int family_mask, std::string_view session_key,
                                                TimePoint now, std::string_view target_host) {
  return select_impl(family_mask, session_key, target_host, now);
}

std::vector<EgressCandidate> EgressPool::select(int family_mask, std::string_view session_key,
                                                std::string_view target_host, TimePoint now) {
  return select_impl(family_mask, session_key, target_host, now);
}

std::vector<EgressCandidate> EgressPool::select_impl(int family_mask, std::string_view session_key,
                                                     std::string_view target_host, TimePoint now) {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<std::size_t> compatible;
  compatible.reserve(entries_.size());
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    if (entry_matches(entries_[i], family_mask)) {
      compatible.push_back(i);
    }
  }
  if (compatible.empty()) return {};

  const std::string norm_host = ascii_lower(trim_ows(target_host));
  const std::string sticky_key = make_sticky_key(config_.policy, session_key, norm_host);
  const std::uint64_t epoch = session_epoch_locked(sticky_key);

  std::vector<std::size_t> healthy_order;
  std::vector<std::size_t> cooling_order;
  healthy_order.reserve(compatible.size());
  cooling_order.reserve(compatible.size());

  if (!sticky_key.empty()) {
    const std::uint64_t h = fnv1a_64(sticky_key, 14695981039346656037ULL ^ (epoch * 0x9e3779b97f4a7c15ULL));
    const std::size_t start_pos = static_cast<std::size_t>(h % compatible.size());
    for (std::size_t off = 0; off < compatible.size(); ++off) {
      const std::size_t idx = compatible[(start_pos + off) % compatible.size()];
      if (now >= effective_cooldown_until_locked(entries_[idx], norm_host, now)) {
        healthy_order.push_back(idx);
      } else {
        cooling_order.push_back(idx);
      }
    }
  } else {
    const std::size_t total = entries_.size();
    const std::size_t start_idx = rr_cursor_ % total;
    for (std::size_t off = 0; off < total; ++off) {
      const std::size_t idx = (start_idx + off) % total;
      if (!entry_matches(entries_[idx], family_mask)) continue;
      if (now >= effective_cooldown_until_locked(entries_[idx], norm_host, now)) {
        healthy_order.push_back(idx);
      } else {
        cooling_order.push_back(idx);
      }
    }
    if (!healthy_order.empty()) {
      rr_cursor_ = (healthy_order.front() + 1) % total;
    } else if (!cooling_order.empty()) {
      rr_cursor_ = (cooling_order.front() + 1) % total;
    }
  }

  std::stable_sort(cooling_order.begin(), cooling_order.end(), [&](std::size_t a, std::size_t b) {
    return effective_cooldown_until_locked(entries_[a], norm_host, now) <
           effective_cooldown_until_locked(entries_[b], norm_host, now);
  });

  std::vector<EgressCandidate> result;
  result.reserve(compatible.size());
  for (std::size_t idx : healthy_order) {
    result.push_back(make_candidate_locked(entries_[idx], session_key, norm_host, epoch, false, now));
  }
  for (std::size_t idx : cooling_order) {
    result.push_back(make_candidate_locked(entries_[idx], session_key, norm_host, epoch, true, now));
  }
  if (!result.empty()) {
    if (Entry* chosen = find_entry_locked(result.front().entry_id)) {
      ++chosen->total_selected;
    }
  }
  return result;
}

void EgressPool::record_success(const EgressCandidate& candidate) {
  std::lock_guard<std::mutex> lock(mu_);
  Entry* entry = find_entry_locked(candidate.entry_id);
  if (!entry) return;
  entry->consecutive_failures = 0;
}

void EgressPool::record_connect_error(const EgressCandidate& candidate, std::string_view session_key,
                                      TimePoint now, bool immediate_cooldown) {
  std::lock_guard<std::mutex> lock(mu_);
  Entry* entry = find_entry_locked(candidate.entry_id);
  if (!entry) return;
  ++entry->total_failures;
  ++entry->consecutive_failures;
  if (immediate_cooldown || entry->consecutive_failures >= config_.max_failures) {
    const TimePoint until = now + std::chrono::seconds(config_.cooldown_seconds);
    if (until > entry->cooldown_until) entry->cooldown_until = until;
    if (entry->kind == EgressKind::LocalV6Subnet) {
      bump_session_epoch_locked(session_key);
    }
  }
}

void EgressPool::record_rate_limit(const EgressCandidate& candidate, std::string_view session_key,
                                   int retry_after_seconds, TimePoint now, std::string_view target_host) {
  record_rate_limit_impl(candidate, session_key, retry_after_seconds, target_host, now);
}

void EgressPool::record_rate_limit(const EgressCandidate& candidate, std::string_view session_key,
                                   int retry_after_seconds, std::string_view target_host, TimePoint now) {
  record_rate_limit_impl(candidate, session_key, retry_after_seconds, target_host, now);
}

void EgressPool::record_rate_limit_impl(const EgressCandidate& candidate, std::string_view session_key,
                                        int retry_after_seconds, std::string_view target_host,
                                        TimePoint now) {
  std::lock_guard<std::mutex> lock(mu_);
  Entry* entry = find_entry_locked(candidate.entry_id);
  if (!entry) return;
  ++entry->total_rate_limits;
  const int duration_s =
      retry_after_seconds > 0 ? std::clamp(retry_after_seconds, 1, 3600) : config_.cooldown_seconds;
  const TimePoint until = now + std::chrono::seconds(duration_s);
  const std::string norm_host = ascii_lower(trim_ows(target_host));

  if (entry->kind == EgressKind::LocalV6Subnet) {
    std::erase_if(entry->subnet_cooldowns, [&](const CooldownIp& item) { return now >= item.until; });
    if (!candidate.source_ip.empty()) {
      bool updated = false;
      for (CooldownIp& item : entry->subnet_cooldowns) {
        if (item.ip == candidate.source_ip && item.host == norm_host) {
          if (until > item.until) item.until = until;
          updated = true;
          break;
        }
      }
      if (!updated) {
        if (entry->subnet_cooldowns.size() >= kMaxSubnetCooldownIps) {
          entry->subnet_cooldowns.erase(entry->subnet_cooldowns.begin());
        }
        entry->subnet_cooldowns.push_back(CooldownIp{candidate.source_ip, norm_host, until});
      }
    }
    if (norm_host.empty()) {
      bump_session_epoch_locked(session_key);
    } else if (config_.policy == EgressPolicy::PerHost) {
      bump_session_epoch_locked(make_sticky_key(EgressPolicy::PerHost, session_key, norm_host));
    }
    return;
  }

  if (!norm_host.empty()) {
    std::erase_if(entry->host_cooldowns, [&](const HostCooldown& item) { return now >= item.until; });
    bool updated = false;
    for (HostCooldown& item : entry->host_cooldowns) {
      if (item.host == norm_host) {
        if (until > item.until) item.until = until;
        updated = true;
        break;
      }
    }
    if (!updated) {
      if (entry->host_cooldowns.size() >= kMaxHostCooldowns) {
        auto oldest = std::min_element(
            entry->host_cooldowns.begin(), entry->host_cooldowns.end(),
            [](const HostCooldown& a, const HostCooldown& b) { return a.until < b.until; });
        entry->host_cooldowns.erase(oldest);
      }
      entry->host_cooldowns.push_back(HostCooldown{norm_host, until});
    }
    return;
  }

  ++entry->consecutive_failures;
  if (until > entry->cooldown_until) entry->cooldown_until = until;
}

std::vector<EgressEntryStats> EgressPool::stats(TimePoint now) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<EgressEntryStats> out;
  out.reserve(entries_.size());
  for (const Entry& entry : entries_) {
    EgressEntryStats st;
    st.id = entry.id;
    st.kind = entry.kind;
    st.label = entry.label;
    st.in_cooldown = now < entry.cooldown_until;
    st.consecutive_failures = entry.consecutive_failures;
    st.total_selected = entry.total_selected;
    st.total_failures = entry.total_failures;
    st.total_rate_limits = entry.total_rate_limits;
    out.push_back(std::move(st));
  }
  return out;
}

}  // namespace wormhole::http
