#include "tunnel.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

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

std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

bool header_has_token(std::string_view value, std::string_view token) {
  std::size_t pos = 0;
  while (pos < value.size()) {
    auto comma = value.find(',', pos);
    if (comma == std::string_view::npos) comma = value.size();
    const std::string_view part = trim_ows(value.substr(pos, comma - pos));
    if (ascii_iequal(part, token)) return true;
    if (comma == value.size()) break;
    pos = comma + 1;
  }
  return false;
}

int hex_nibble(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool percent_decode_strict(std::string_view in, std::string& out) {
  out.clear();
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(in[i]);
    if (c == '%') {
      if (i + 2 >= in.size()) return false;
      const int hi = hex_nibble(in[i + 1]);
      const int lo = hex_nibble(in[i + 2]);
      if (hi < 0 || lo < 0) return false;
      const unsigned char decoded = static_cast<unsigned char>((hi << 4) | lo);
      if (decoded < 0x20 || decoded == 0x7f) return false;
      out.push_back(static_cast<char>(decoded));
      i += 2;
      continue;
    }
    if (c < 0x20 || c == 0x7f) return false;
    out.push_back(static_cast<char>(c));
  }
  return true;
}

int b64url_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool decode_base64url_unpadded(std::string_view in, std::string& out) {
  if (in.empty() || (in.size() % 4) == 1) return false;
  out.clear();
  out.reserve((in.size() * 3) / 4);
  std::uint32_t acc = 0;
  int bits = 0;
  for (char ch : in) {
    const int v = b64url_val(static_cast<unsigned char>(ch));
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      const unsigned char byte = static_cast<unsigned char>((acc >> bits) & 0xffu);
      if (byte < 0x20 || byte == 0x7f) return false;
      out.push_back(static_cast<char>(byte));
    }
  }
  // Remaining unused low bits must be zero in canonical unpadded base64url.
  if (bits > 0 && (acc & ((1u << bits) - 1u)) != 0u) return false;
  return !out.empty();
}

int b64_std_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

bool is_valid_ws_key(std::string_view key) {
  // RFC 6455 §4.1: 16-byte nonce encoded in standard base64 -> 24 chars ending with "==".
  if (key.size() != 24 || key[22] != '=' || key[23] != '=') return false;
  for (std::size_t i = 0; i < 22; ++i) {
    if (b64_std_val(static_cast<unsigned char>(key[i])) < 0) return false;
  }
  return true;
}

std::uint32_t rol32(std::uint32_t v, unsigned n) { return (v << n) | (v >> (32u - n)); }

// Pure C++20 FIPS 180-4 SHA-1 (used strictly for RFC 6455 Sec-WebSocket-Accept).
std::array<std::uint8_t, 20> sha1_bytes(std::string_view input) {
  std::uint32_t h0 = 0x67452301u;
  std::uint32_t h1 = 0xEFCDAB89u;
  std::uint32_t h2 = 0x98BADCFEu;
  std::uint32_t h3 = 0x10325476u;
  std::uint32_t h4 = 0xC3D2E1F0u;

  auto process_block = [&](const std::uint8_t* blk) {
    std::uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<std::uint32_t>(blk[i * 4]) << 24) |
             (static_cast<std::uint32_t>(blk[i * 4 + 1]) << 16) |
             (static_cast<std::uint32_t>(blk[i * 4 + 2]) << 8) |
             static_cast<std::uint32_t>(blk[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) {
      w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    std::uint32_t a = h0;
    std::uint32_t b = h1;
    std::uint32_t c = h2;
    std::uint32_t d = h3;
    std::uint32_t e = h4;
    for (int i = 0; i < 80; ++i) {
      std::uint32_t f = 0;
      std::uint32_t k = 0;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999u;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1u;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDCu;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6u;
      }
      const std::uint32_t temp = rol32(a, 5) + f + e + k + w[i];
      e = d;
      d = c;
      c = rol32(b, 30);
      b = a;
      a = temp;
    }
    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d;
    h4 += e;
  };

  const auto* p = reinterpret_cast<const std::uint8_t*>(input.data());
  std::size_t off = 0;
  while (off + 64u <= input.size()) {
    process_block(p + off);
    off += 64u;
  }

  std::uint8_t tail[128] = {};
  const std::size_t rem = input.size() - off;
  if (rem > 0) {
    std::memcpy(tail, p + off, rem);
  }
  tail[rem] = 0x80u;
  const std::size_t total_tail = (rem + 1u + 8u <= 64u) ? 64u : 128u;
  const std::uint64_t bit_len = static_cast<std::uint64_t>(input.size()) * 8ull;
  for (int i = 0; i < 8; ++i) {
    tail[total_tail - 8u + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((bit_len >> ((7 - i) * 8)) & 0xffu);
  }
  process_block(tail);
  if (total_tail == 128u) {
    process_block(tail + 64u);
  }

  std::array<std::uint8_t, 20> out{};
  const std::uint32_t hs[5] = {h0, h1, h2, h3, h4};
  for (int i = 0; i < 5; ++i) {
    out[i * 4] = static_cast<std::uint8_t>((hs[i] >> 24) & 0xffu);
    out[i * 4 + 1] = static_cast<std::uint8_t>((hs[i] >> 16) & 0xffu);
    out[i * 4 + 2] = static_cast<std::uint8_t>((hs[i] >> 8) & 0xffu);
    out[i * 4 + 3] = static_cast<std::uint8_t>(hs[i] & 0xffu);
  }
  return out;
}

std::string base64_encode(const std::uint8_t* data, std::size_t len) {
  static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (std::size_t i = 0; i < len; i += 3) {
    const std::uint32_t b0 = data[i];
    const std::uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0u;
    const std::uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0u;
    const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kAlpha[(triple >> 18) & 0x3fu]);
    out.push_back(kAlpha[(triple >> 12) & 0x3fu]);
    out.push_back((i + 1 < len) ? kAlpha[(triple >> 6) & 0x3fu] : '=');
    out.push_back((i + 2 < len) ? kAlpha[triple & 0x3fu] : '=');
  }
  return out;
}

}  // namespace

bool parse_tunnel_request_target(std::string_view request_target, std::string& token_out,
                                 std::string& host_port_out) {
  token_out.clear();
  host_port_out.clear();
  if (request_target.rfind("/t/", 0) != 0) return false;
  const auto q = request_target.find('?');
  const std::string_view path =
      q == std::string_view::npos ? request_target : request_target.substr(0, q);
  const std::string_view rest = path.substr(3);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size()) return false;
  const std::string_view raw_tok = rest.substr(0, slash);
  const std::string_view raw_dest = rest.substr(slash + 1);
  if (!percent_decode_strict(raw_tok, token_out) || token_out.empty()) return false;

  if (raw_dest.rfind("e/", 0) == 0) {
    const std::string_view encoded = raw_dest.substr(2);
    if (encoded.empty() || encoded.find('/') != std::string_view::npos) return false;
    return decode_base64url_unpadded(encoded, host_port_out);
  }
  if (raw_dest.find('/') != std::string_view::npos) return false;
  return percent_decode_strict(raw_dest, host_port_out) && !host_port_out.empty();
}

bool parse_mux_request_target(std::string_view request_target, std::string& token_out) {
  token_out.clear();
  if (request_target.rfind("/t/", 0) != 0) return false;
  const auto q = request_target.find('?');
  const std::string_view path =
      q == std::string_view::npos ? request_target : request_target.substr(0, q);
  const std::string_view rest = path.substr(3);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0 || rest.substr(slash + 1) != "mux") return false;
  return percent_decode_strict(rest.substr(0, slash), token_out) && !token_out.empty();
}

bool parse_tunnel_host_port(std::string_view spec, std::string& host_out, int& port_out) {
  host_out.clear();
  port_out = 0;
  if (spec.empty() || spec.size() > 300) return false;
  for (char ch : spec) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c == 0x7f || c == '\\' || c == '/' || c == '?' || c == '#' || c == '@') return false;
  }

  std::string_view host_sv;
  std::string_view port_sv;
  if (spec.front() == '[') {
    const auto end = spec.find(']');
    if (end == std::string_view::npos || end < 2) return false;
    if (end + 2 > spec.size() || spec[end + 1] != ':') return false;
    host_sv = spec.substr(1, end - 1);
    port_sv = spec.substr(end + 2);
  } else {
    const auto colon = spec.rfind(':');
    if (colon == std::string_view::npos || colon == 0) return false;
    host_sv = spec.substr(0, colon);
    port_sv = spec.substr(colon + 1);
    if (host_sv.find(':') != std::string_view::npos) return false;
  }

  if (host_sv.empty() || port_sv.empty() || port_sv.size() > 5) return false;
  int port = 0;
  for (char ch : port_sv) {
    if (ch < '0' || ch > '9') return false;
    port = port * 10 + (ch - '0');
  }
  if (port <= 0 || port > 65535) return false;

  host_out.assign(host_sv);
  for (char& ch : host_out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  port_out = port;
  return true;
}

std::string compute_websocket_accept(std::string_view sec_websocket_key) {
  static constexpr std::string_view kGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  char stack_buf[128];
  std::string heap_buf;
  std::string_view combined;
  if (sec_websocket_key.size() + kGuid.size() <= sizeof(stack_buf)) {
    std::memcpy(stack_buf, sec_websocket_key.data(), sec_websocket_key.size());
    std::memcpy(stack_buf + sec_websocket_key.size(), kGuid.data(), kGuid.size());
    combined = std::string_view(stack_buf, sec_websocket_key.size() + kGuid.size());
  } else {
    heap_buf.reserve(sec_websocket_key.size() + kGuid.size());
    heap_buf.append(sec_websocket_key);
    heap_buf.append(kGuid);
    combined = heap_buf;
  }
  const auto digest = sha1_bytes(combined);
  return base64_encode(digest.data(), digest.size());
}

bool validate_websocket_upgrade(const Headers& headers, std::string& accept_out, std::string& protocol_out,
                                std::string_view required_protocol) {
  accept_out.clear();
  protocol_out.clear();
  bool has_upgrade_ws = false;
  bool has_conn_upgrade = false;
  bool has_version_13 = false;
  std::string ws_key;
  bool wants_tunnel_proto = false;
  bool wants_required = required_protocol.empty();

  for (const auto& h : headers) {
    if (ascii_iequal(h.first, "upgrade")) {
      if (header_has_token(h.second, "websocket")) has_upgrade_ws = true;
    } else if (ascii_iequal(h.first, "connection")) {
      if (header_has_token(h.second, "upgrade")) has_conn_upgrade = true;
    } else if (ascii_iequal(h.first, "sec-websocket-version")) {
      if (trim_ows(h.second) == "13") has_version_13 = true;
    } else if (ascii_iequal(h.first, "sec-websocket-key")) {
      ws_key = std::string(trim_ows(h.second));
    } else if (ascii_iequal(h.first, "sec-websocket-protocol")) {
      if (!required_protocol.empty()) {
        if (header_has_token(h.second, required_protocol)) wants_required = true;
      } else if (header_has_token(h.second, k_tunnel_subprotocol)) {
        wants_tunnel_proto = true;
      }
    }
  }

  if (!has_upgrade_ws || !has_conn_upgrade || !has_version_13 || !is_valid_ws_key(ws_key) || !wants_required) {
    return false;
  }
  accept_out = compute_websocket_accept(ws_key);
  if (!required_protocol.empty()) protocol_out = std::string(required_protocol);
  else if (wants_tunnel_proto) protocol_out = std::string(k_tunnel_subprotocol);
  return true;
}

void WsFrameDecoder::feed(std::string_view chunk, std::vector<WsEvent>& out) {
  if (failed_) return;
  if (!chunk.empty()) {
    if (buf_off_ >= buf_.size()) {
      buf_.clear();
      buf_off_ = 0;
    }
    buf_.append(chunk);
  }

  std::size_t consumed = buf_off_;
  while (buf_.size() - consumed >= 2) {
    const unsigned char b0 = static_cast<unsigned char>(buf_[consumed]);
    const unsigned char b1 = static_cast<unsigned char>(buf_[consumed + 1]);
    const bool fin = (b0 & 0x80u) != 0;
    const unsigned char rsv = (b0 & 0x70u);
    const unsigned char opcode = (b0 & 0x0fu);
    const bool masked = (b1 & 0x80u) != 0;
    std::uint64_t payload_len = (b1 & 0x7fu);

    if (rsv != 0 || !masked) {
      failed_ = true;
      out.push_back(WsEvent{WsEvent::Kind::Error, "protocol error", 1002});
      break;
    }

    std::size_t header_len = 2;
    if (payload_len == 126) {
      if (buf_.size() - consumed < 4) break;
      payload_len = (static_cast<std::uint64_t>(static_cast<unsigned char>(buf_[consumed + 2])) << 8) |
                    static_cast<std::uint64_t>(static_cast<unsigned char>(buf_[consumed + 3]));
      header_len = 4;
    } else if (payload_len == 127) {
      if (buf_.size() - consumed < 10) break;
      payload_len = 0;
      for (int i = 0; i < 8; ++i) {
        payload_len = (payload_len << 8) | static_cast<unsigned char>(buf_[consumed + 2 + i]);
      }
      if ((payload_len & (1ull << 63)) != 0) {
        failed_ = true;
        out.push_back(WsEvent{WsEvent::Kind::Error, "invalid frame length", 1002});
        break;
      }
      header_len = 10;
    }

    const bool is_control = (opcode & 0x08u) != 0;
    if (is_control && (!fin || payload_len > 125)) {
      failed_ = true;
      out.push_back(WsEvent{WsEvent::Kind::Error, "invalid control frame", 1002});
      break;
    }
    if (payload_len > max_frame_bytes_) {
      failed_ = true;
      out.push_back(WsEvent{WsEvent::Kind::Error, "frame too large", 1009});
      break;
    }

    const std::size_t total_needed = header_len + 4 + static_cast<std::size_t>(payload_len);
    if (buf_.size() - consumed < total_needed) break;

    const unsigned char mask[4] = {
        static_cast<unsigned char>(buf_[consumed + header_len]),
        static_cast<unsigned char>(buf_[consumed + header_len + 1]),
        static_cast<unsigned char>(buf_[consumed + header_len + 2]),
        static_cast<unsigned char>(buf_[consumed + header_len + 3]),
    };

    const std::size_t data_off = consumed + header_len + 4;
    const std::size_t plen = static_cast<std::size_t>(payload_len);
    std::string payload;
    if (plen > 0) {
      payload.resize(plen);
      auto* dst = reinterpret_cast<unsigned char*>(payload.data());
      const auto* src = reinterpret_cast<const unsigned char*>(buf_.data() + data_off);
      const std::uint8_t mask8[8] = {mask[0], mask[1], mask[2], mask[3],
                                     mask[0], mask[1], mask[2], mask[3]};
      std::uint64_t mask64 = 0;
      std::memcpy(&mask64, mask8, 8);
      std::size_t i = 0;
      for (; i + 8 <= plen; i += 8) {
        std::uint64_t w = 0;
        std::memcpy(&w, src + i, 8);
        w ^= mask64;
        std::memcpy(dst + i, &w, 8);
      }
      for (; i < plen; ++i) {
        dst[i] = static_cast<unsigned char>(src[i] ^ mask[i & 3u]);
      }
    }
    consumed += total_needed;

    switch (opcode) {
      case static_cast<unsigned char>(WsOpcode::Binary):
        if (in_binary_message_) {
          failed_ = true;
          out.push_back(WsEvent{WsEvent::Kind::Error, "unexpected binary opcode", 1002});
          break;
        }
        in_binary_message_ = !fin;
        if (!payload.empty()) {
          out.push_back(WsEvent{WsEvent::Kind::Data, std::move(payload), 0});
        }
        break;
      case static_cast<unsigned char>(WsOpcode::Continuation):
        if (!in_binary_message_) {
          failed_ = true;
          out.push_back(WsEvent{WsEvent::Kind::Error, "unexpected continuation", 1002});
          break;
        }
        in_binary_message_ = !fin;
        if (!payload.empty()) {
          out.push_back(WsEvent{WsEvent::Kind::Data, std::move(payload), 0});
        }
        break;
      case static_cast<unsigned char>(WsOpcode::Text):
        failed_ = true;
        out.push_back(WsEvent{WsEvent::Kind::Error, "binary frames only", 1003});
        break;
      case static_cast<unsigned char>(WsOpcode::Ping):
        out.push_back(WsEvent{WsEvent::Kind::Ping, std::move(payload), 0});
        break;
      case static_cast<unsigned char>(WsOpcode::Pong):
        out.push_back(WsEvent{WsEvent::Kind::Pong, std::move(payload), 0});
        break;
      case static_cast<unsigned char>(WsOpcode::Close): {
        std::uint16_t code = 1000;
        std::string reason;
        if (payload.size() == 1) {
          failed_ = true;
          out.push_back(WsEvent{WsEvent::Kind::Error, "invalid close payload", 1002});
          break;
        }
        if (payload.size() >= 2) {
          code = static_cast<std::uint16_t>(
              (static_cast<unsigned char>(payload[0]) << 8) | static_cast<unsigned char>(payload[1]));
          reason = payload.substr(2);
        }
        out.push_back(WsEvent{WsEvent::Kind::Close, std::move(reason), code});
        break;
      }
      default:
        failed_ = true;
        out.push_back(WsEvent{WsEvent::Kind::Error, "unsupported opcode", 1002});
        break;
    }
    if (failed_) break;
  }

  buf_off_ = consumed;
  if (buf_off_ >= buf_.size()) {
    buf_.clear();
    buf_off_ = 0;
  } else if (buf_off_ >= 32768) {
    buf_.erase(0, buf_off_);
    buf_off_ = 0;
  }
}

std::size_t write_unmasked_ws_header(char* dest, WsOpcode opcode, std::size_t payload_len, bool fin) {
  dest[0] = static_cast<char>((fin ? 0x80u : 0x00u) | (static_cast<unsigned char>(opcode) & 0x0fu));
  if (payload_len <= 125) {
    dest[1] = static_cast<char>(payload_len);
    return 2;
  }
  if (payload_len <= 65535) {
    dest[1] = static_cast<char>(126);
    dest[2] = static_cast<char>((payload_len >> 8) & 0xffu);
    dest[3] = static_cast<char>(payload_len & 0xffu);
    return 4;
  }
  dest[1] = static_cast<char>(127);
  const std::uint64_t u64 = static_cast<std::uint64_t>(payload_len);
  for (int i = 0; i < 8; ++i) {
    dest[2 + i] = static_cast<char>((u64 >> ((7 - i) * 8)) & 0xffu);
  }
  return 10;
}

void append_ws_frame(std::string& out, WsOpcode opcode, std::string_view payload, bool fin) {
  const std::size_t hdr = payload.size() <= 125 ? 2 : (payload.size() <= 65535 ? 4 : 10);
  const std::size_t start = out.size();
  out.resize(start + hdr + payload.size());
  write_unmasked_ws_header(out.data() + start, opcode, payload.size(), fin);
  if (!payload.empty()) {
    std::memcpy(out.data() + start + hdr, payload.data(), payload.size());
  }
}

std::string encode_ws_frame(WsOpcode opcode, std::string_view payload, bool fin) {
  std::string out;
  out.reserve(10 + payload.size());
  append_ws_frame(out, opcode, payload, fin);
  return out;
}

namespace {

void append_be16(std::string& out, std::uint16_t v) {
  out.push_back(static_cast<char>((v >> 8) & 0xffu));
  out.push_back(static_cast<char>(v & 0xffu));
}

void append_be32(std::string& out, std::uint32_t v) {
  out.push_back(static_cast<char>((v >> 24) & 0xffu));
  out.push_back(static_cast<char>((v >> 16) & 0xffu));
  out.push_back(static_cast<char>((v >> 8) & 0xffu));
  out.push_back(static_cast<char>(v & 0xffu));
}

bool read_be16(std::string_view bytes, std::size_t off, std::uint16_t& out) {
  if (off + 2 > bytes.size()) return false;
  out = static_cast<std::uint16_t>((static_cast<unsigned char>(bytes[off]) << 8) |
                                   static_cast<unsigned char>(bytes[off + 1]));
  return true;
}

bool read_be32(std::string_view bytes, std::size_t off, std::uint32_t& out) {
  if (off + 4 > bytes.size()) return false;
  out = (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off])) << 24) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 1])) << 16) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 2])) << 8) |
        static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 3]));
  return true;
}

bool mux_host_ok(std::string_view host) {
  if (host.empty() || host.size() > k_mux_max_host) return false;
  for (char ch : host) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c == 0x7f || c == '\\' || c == '/' || c == '?' || c == '#' || c == '@') return false;
  }
  return true;
}

}  // namespace

std::string encode_mux_record(MuxType type, std::uint32_t stream_id, std::string_view payload) {
  std::string out;
  out.reserve(5 + payload.size());
  out.push_back(static_cast<char>(static_cast<unsigned char>(type)));
  append_be32(out, stream_id);
  out.append(payload);
  return out;
}

bool decode_mux_record(std::string_view bytes, MuxRecord& out) {
  out = MuxRecord{};
  if (bytes.size() < 5) return false;
  const unsigned char type = static_cast<unsigned char>(bytes[0]);
  switch (type) {
    case 1: out.type = MuxType::Open; break;
    case 2: out.type = MuxType::OpenOk; break;
    case 3: out.type = MuxType::OpenErr; break;
    case 4: out.type = MuxType::Data; break;
    case 5: out.type = MuxType::Window; break;
    case 6: out.type = MuxType::Close; break;
    case 7: out.type = MuxType::Reset; break;
    default: return false;
  }
  if (!read_be32(bytes, 1, out.stream_id)) return false;
  out.payload.assign(bytes.substr(5));
  return true;
}

std::string encode_mux_open(std::uint32_t stream_id, int port, std::string_view host) {
  std::string payload;
  payload.reserve(4 + host.size());
  append_be16(payload, static_cast<std::uint16_t>(port));
  append_be16(payload, static_cast<std::uint16_t>(host.size()));
  payload.append(host);
  return encode_mux_record(MuxType::Open, stream_id, payload);
}

bool parse_mux_open_payload(std::string_view payload, std::string& host_out, int& port_out) {
  host_out.clear();
  port_out = 0;
  std::uint16_t port = 0;
  std::uint16_t host_len = 0;
  if (!read_be16(payload, 0, port) || !read_be16(payload, 2, host_len)) return false;
  if (port == 0 || host_len == 0 || payload.size() != static_cast<std::size_t>(4 + host_len)) return false;
  const std::string_view host = payload.substr(4, host_len);
  if (!mux_host_ok(host)) return false;
  host_out.assign(host);
  for (char& ch : host_out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  port_out = port;
  return true;
}

std::string encode_mux_open_err(std::uint32_t stream_id, int http_status, std::string_view reason) {
  if (reason.size() > 180) reason = reason.substr(0, 180);
  std::string payload;
  append_be16(payload, static_cast<std::uint16_t>(http_status));
  payload.append(reason);
  return encode_mux_record(MuxType::OpenErr, stream_id, payload);
}

bool parse_mux_open_err(std::string_view payload, int& http_status_out, std::string& reason_out) {
  std::uint16_t status = 0;
  if (!read_be16(payload, 0, status)) return false;
  http_status_out = status;
  reason_out.assign(payload.substr(2));
  return true;
}

std::string encode_mux_window(std::uint32_t stream_id, std::uint32_t credit) {
  std::string payload;
  append_be32(payload, credit);
  return encode_mux_record(MuxType::Window, stream_id, payload);
}

bool parse_mux_window(std::string_view payload, std::uint32_t& credit_out) {
  return payload.size() == 4 && read_be32(payload, 0, credit_out);
}

std::string encode_mux_reset(std::uint32_t stream_id, std::uint16_t code, std::string_view reason) {
  if (reason.size() > 180) reason = reason.substr(0, 180);
  std::string payload;
  append_be16(payload, code);
  payload.append(reason);
  return encode_mux_record(MuxType::Reset, stream_id, payload);
}

bool parse_mux_reset(std::string_view payload, std::uint16_t& code_out, std::string& reason_out) {
  if (!read_be16(payload, 0, code_out)) return false;
  reason_out.assign(payload.substr(2));
  return true;
}

std::string encode_ws_close(std::uint16_t code, std::string_view reason) {
  if (reason.size() > 123) reason = reason.substr(0, 123);
  std::string payload;
  payload.reserve(2 + reason.size());
  payload.push_back(static_cast<char>((code >> 8) & 0xffu));
  payload.push_back(static_cast<char>(code & 0xffu));
  payload.append(reason);
  return encode_ws_frame(WsOpcode::Close, payload, true);
}

}  // namespace wormhole::proxy
