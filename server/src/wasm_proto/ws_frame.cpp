#include "ws_frame.hpp"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace wormhole::wasm_proto {
namespace {

constexpr std::uint32_t kEvPing = 1;
constexpr std::uint32_t kEvPong = 2;
constexpr std::uint32_t kEvClose = 3;
constexpr std::uint32_t kEvText = 4;
constexpr std::uint32_t kEvBinary = 5;
constexpr std::uint32_t kEvError = 6;

constexpr std::uint8_t kCont = 0x0;
constexpr std::uint8_t kText = 0x1;
constexpr std::uint8_t kBinary = 0x2;
constexpr std::uint8_t kClose = 0x8;
constexpr std::uint8_t kPing = 0x9;
constexpr std::uint8_t kPong = 0xA;

bool utf8_ok(const std::uint8_t* s, std::size_t n) {
  std::size_t i = 0;
  while (i < n) {
    const std::uint8_t c = s[i];
    if (c <= 0x7F) {
      ++i;
      continue;
    }
    if (c >= 0xC2 && c <= 0xDF) {
      if (i + 1 >= n || (s[i + 1] & 0xC0) != 0x80) return false;
      i += 2;
      continue;
    }
    if (c == 0xE0) {
      if (i + 2 >= n || s[i + 1] < 0xA0 || s[i + 1] > 0xBF || (s[i + 2] & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) {
      if (i + 2 >= n || (s[i + 1] & 0xC0) != 0x80 || (s[i + 2] & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if (c == 0xED) {
      if (i + 2 >= n || s[i + 1] < 0x80 || s[i + 1] > 0x9F || (s[i + 2] & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if (c == 0xF0) {
      if (i + 3 >= n || s[i + 1] < 0x90 || s[i + 1] > 0xBF || (s[i + 2] & 0xC0) != 0x80 || (s[i + 3] & 0xC0) != 0x80)
        return false;
      i += 4;
      continue;
    }
    if (c >= 0xF1 && c <= 0xF3) {
      if (i + 3 >= n || (s[i + 1] & 0xC0) != 0x80 || (s[i + 2] & 0xC0) != 0x80 || (s[i + 3] & 0xC0) != 0x80)
        return false;
      i += 4;
      continue;
    }
    if (c == 0xF4) {
      if (i + 3 >= n || s[i + 1] < 0x80 || s[i + 1] > 0x8F || (s[i + 2] & 0xC0) != 0x80 || (s[i + 3] & 0xC0) != 0x80)
        return false;
      i += 4;
      continue;
    }
    return false;
  }
  return true;
}

bool valid_close_code(int code) {
  if (code >= 1000 && code <= 1003) return true;
  if (code >= 1007 && code <= 1014) return true;
  if (code >= 3000 && code <= 4999) return true;
  return false;
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>(v));
  out.push_back(static_cast<std::uint8_t>(v >> 8));
  out.push_back(static_cast<std::uint8_t>(v >> 16));
  out.push_back(static_cast<std::uint8_t>(v >> 24));
}

struct Builder {
  std::vector<std::uint8_t> buf;
  std::uint32_t count = 0;
  explicit Builder(std::uint32_t reserve_n) {
    buf.reserve(static_cast<std::size_t>(reserve_n) + 64);
    buf.resize(4);
  }
  void add(std::uint8_t kind, std::uint16_t code, const std::uint8_t* p, std::uint32_t n) {
    ++count;
    buf.push_back(kind);
    buf.push_back(0);
    buf.push_back(static_cast<std::uint8_t>(code));
    buf.push_back(static_cast<std::uint8_t>(code >> 8));
    append_u32(buf, n);
    if (n && p) buf.insert(buf.end(), p, p + n);
  }
  void add_view(std::uint8_t kind, std::uint16_t code, std::uint32_t offset, std::uint32_t n) {
    ++count;
    buf.push_back(kind);
    buf.push_back(1);
    buf.push_back(static_cast<std::uint8_t>(code));
    buf.push_back(static_cast<std::uint8_t>(code >> 8));
    append_u32(buf, n);
    append_u32(buf, offset);
  }
  void add_error(std::uint16_t code, const char* reason) {
    const auto n = static_cast<std::uint32_t>(std::strlen(reason));
    add(kEvError, code, reinterpret_cast<const std::uint8_t*>(reason), n);
  }
  void finish(std::uint8_t** out_ptr, std::uint32_t* out_len) {
    buf[0] = static_cast<std::uint8_t>(count);
    buf[1] = static_cast<std::uint8_t>(count >> 8);
    buf[2] = static_cast<std::uint8_t>(count >> 16);
    buf[3] = static_cast<std::uint8_t>(count >> 24);
    auto* p = static_cast<std::uint8_t*>(std::malloc(buf.size()));
    if (!p) {
      *out_ptr = nullptr;
      *out_len = 0;
      return;
    }
    std::memcpy(p, buf.data(), buf.size());
    *out_ptr = p;
    *out_len = static_cast<std::uint32_t>(buf.size());
  }
};

}  // namespace

struct WsDecoder {
  std::uint32_t max_message = 16u * 1024u * 1024u;
  bool failed = false;
  std::uint8_t frag_opcode = 0;
  std::uint32_t frag_bytes = 0;
  std::vector<std::uint8_t> frag;
  std::vector<std::uint8_t> pending;

  explicit WsDecoder(std::uint32_t max_in) : max_message(max_in == 0 ? 16u * 1024u * 1024u : max_in) {}
};

WsDecoder* ws_decoder_create(std::uint32_t max_message) { return new WsDecoder(max_message); }

void ws_decoder_free(WsDecoder* dec) { delete dec; }

void ws_decoder_fail(WsDecoder* dec) {
  if (dec) dec->failed = true;
}

int ws_decoder_plain(const WsDecoder* dec) {
  if (!dec || dec->failed || dec->frag_opcode != 0 || !dec->pending.empty()) return 0;
  return 1;
}

int ws_feed(WsDecoder* dec, const std::uint8_t* data, std::uint32_t len, std::uint8_t** out_ptr, std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return -1;
  *out_ptr = nullptr;
  *out_len = 0;
  if (!dec) return -1;
  if (dec->failed) {
    Builder empty(0);
    empty.finish(out_ptr, out_len);
    return 0;
  }

  const bool direct = dec->pending.empty();
  const std::uint8_t* origin = data;
  const std::uint8_t* src = data;
  std::uint32_t n = len;
  std::vector<std::uint8_t> joined;
  if (!dec->pending.empty()) {
    joined.swap(dec->pending);
    if (len && data) joined.insert(joined.end(), data, data + len);
    src = joined.data();
    n = static_cast<std::uint32_t>(joined.size());
  } else if (!data) {
    src = reinterpret_cast<const std::uint8_t*>("");
    n = 0;
  }

  Builder builder(n);
  std::uint32_t off = 0;
  auto emit = [&](std::uint8_t kind, std::uint16_t code, const std::uint8_t* p, std::uint32_t bytes) {
    if (direct && origin && p && (p >= origin) && (p + bytes <= origin + len)) {
      builder.add_view(kind, code, static_cast<std::uint32_t>(p - origin), bytes);
    } else if (bytes == 0) {
      builder.add(kind, code, nullptr, 0);
    } else {
      builder.add(kind, code, p, bytes);
    }
  };
  while (true) {
    const std::uint32_t avail = n - off;
    if (avail < 2) break;
    const std::uint8_t b0 = src[off];
    const std::uint8_t b1 = src[off + 1];
    const bool fin = (b0 & 0x80) != 0;
    const int rsv = (b0 >> 4) & 0x07;
    const std::uint8_t opcode = static_cast<std::uint8_t>(b0 & 0x0f);
    const bool masked = (b1 & 0x80) != 0;
    const int len7 = b1 & 0x7f;
    if (rsv != 0) {
      dec->failed = true;
      builder.add_error(1002, "Unexpected reserved bits");
      break;
    }
    if (masked) {
      dec->failed = true;
      builder.add_error(1002, "Server frame must not be masked");
      break;
    }
    if (opcode != kCont && opcode != kText && opcode != kBinary && opcode != kClose && opcode != kPing && opcode != kPong) {
      dec->failed = true;
      builder.add_error(1002, "Unsupported opcode");
      break;
    }
    const bool is_control = (opcode & 0x08) != 0;
    if (is_control && (!fin || len7 > 125)) {
      dec->failed = true;
      builder.add_error(1002, "Invalid control frame");
      break;
    }

    std::uint32_t header_len = 2;
    std::uint64_t payload_len = static_cast<std::uint32_t>(len7);
    if (len7 == 126) {
      if (avail < 4) break;
      header_len = 4;
      payload_len = (static_cast<std::uint32_t>(src[off + 2]) << 8) | src[off + 3];
    } else if (len7 == 127) {
      if (avail < 10) break;
      header_len = 10;
      if ((src[off + 2] & 0x80) != 0) {
        dec->failed = true;
        builder.add_error(1002, "Invalid 64-bit length");
        break;
      }
      const std::uint32_t hi = (static_cast<std::uint32_t>(src[off + 2]) << 24) |
                               (static_cast<std::uint32_t>(src[off + 3]) << 16) |
                               (static_cast<std::uint32_t>(src[off + 4]) << 8) | src[off + 5];
      const std::uint32_t lo = (static_cast<std::uint32_t>(src[off + 6]) << 24) |
                               (static_cast<std::uint32_t>(src[off + 7]) << 16) |
                               (static_cast<std::uint32_t>(src[off + 8]) << 8) | src[off + 9];
      if (hi > 0x1FFFFFu) {
        dec->failed = true;
        builder.add_error(1009, "Frame too large");
        break;
      }
      payload_len = (static_cast<std::uint64_t>(hi) << 32) | lo;
    }
    if (payload_len > dec->max_message ||
        (!is_control && static_cast<std::uint64_t>(dec->frag_bytes) + payload_len > dec->max_message)) {
      dec->failed = true;
      builder.add_error(1009, "Message too big");
      break;
    }
    if (static_cast<std::uint64_t>(avail) < header_len + payload_len) break;

    const auto plen = static_cast<std::uint32_t>(payload_len);
    const std::uint8_t* payload = src + off + header_len;
    off += header_len + plen;

    if (opcode == kPing) {
      emit(kEvPing, 0, payload, plen);
      continue;
    }
    if (opcode == kPong) {
      emit(kEvPong, 0, payload, plen);
      continue;
    }
    if (opcode == kClose) {
      if (plen == 1) {
        dec->failed = true;
        builder.add_error(1002, "Invalid close payload length");
        break;
      }
      std::uint16_t code = 1005;
      const std::uint8_t* reason = nullptr;
      std::uint32_t reason_len = 0;
      if (plen >= 2) {
        code = static_cast<std::uint16_t>((payload[0] << 8) | payload[1]);
        if (!valid_close_code(code)) {
          dec->failed = true;
          builder.add_error(1002, "Invalid close code");
          break;
        }
        if (plen > 2) {
          reason = payload + 2;
          reason_len = plen - 2;
          if (!utf8_ok(reason, reason_len)) {
            dec->failed = true;
            builder.add_error(1007, "Invalid UTF-8 in close reason");
            break;
          }
        }
      }
      emit(kEvClose, code, reason, reason_len);
      continue;
    }

    if (opcode == kCont) {
      if (dec->frag_opcode == 0) {
        dec->failed = true;
        builder.add_error(1002, "Unexpected continuation frame");
        break;
      }
      if (plen) dec->frag.insert(dec->frag.end(), payload, payload + plen);
      dec->frag_bytes += plen;
      if (fin) {
        const std::uint8_t op = dec->frag_opcode;
        const std::uint32_t flen = static_cast<std::uint32_t>(dec->frag.size());
        const std::uint8_t* bytes = dec->frag.data();
        if (op == kText && !utf8_ok(bytes, flen)) {
          dec->failed = true;
          dec->frag.clear();
          dec->frag_bytes = 0;
          dec->frag_opcode = 0;
          builder.add_error(1007, "Invalid UTF-8 in text frame");
          break;
        }
        emit(op == kText ? kEvText : kEvBinary, 0, bytes, flen);
        dec->frag.clear();
        dec->frag_bytes = 0;
        dec->frag_opcode = 0;
      }
      continue;
    }

    if (dec->frag_opcode != 0) {
      dec->failed = true;
      builder.add_error(1002, "Expected continuation frame");
      break;
    }
    if (!fin) {
      dec->frag_opcode = opcode;
      dec->frag.assign(payload, payload + plen);
      dec->frag_bytes = plen;
      continue;
    }
    if (opcode == kText && !utf8_ok(payload, plen)) {
      dec->failed = true;
      builder.add_error(1007, "Invalid UTF-8 in text frame");
      break;
    }
    emit(opcode == kText ? kEvText : kEvBinary, 0, payload, plen);
  }

  if (!dec->failed && off < n) dec->pending.assign(src + off, src + n);
  builder.finish(out_ptr, out_len);
  return 0;
}

int ws_encode(std::uint32_t opcode,
              const std::uint8_t* data,
              std::uint32_t len,
              int fin,
              int masked,
              const std::uint8_t* mask,
              std::uint8_t** out_ptr,
              std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return -1;
  std::uint32_t header = 2;
  if (len >= 126 && len <= 65535) header += 2;
  else if (len > 65535) header += 8;
  if (masked) header += 4;
  const std::uint32_t total = header + len;
  auto* out = static_cast<std::uint8_t*>(std::malloc(total == 0 ? 1 : total));
  if (!out) return -1;
  out[0] = static_cast<std::uint8_t>((fin ? 0x80 : 0x00) | (opcode & 0x0f));
  std::uint32_t offset = 2;
  if (len < 126) {
    out[1] = static_cast<std::uint8_t>((masked ? 0x80 : 0x00) | len);
  } else if (len <= 65535) {
    out[1] = static_cast<std::uint8_t>((masked ? 0x80 : 0x00) | 126);
    out[2] = static_cast<std::uint8_t>((len >> 8) & 0xff);
    out[3] = static_cast<std::uint8_t>(len & 0xff);
    offset = 4;
  } else {
    out[1] = static_cast<std::uint8_t>((masked ? 0x80 : 0x00) | 127);
    const std::uint32_t hi = 0;
    const std::uint32_t lo = len;
    out[2] = static_cast<std::uint8_t>((hi >> 24) & 0xff);
    out[3] = static_cast<std::uint8_t>((hi >> 16) & 0xff);
    out[4] = static_cast<std::uint8_t>((hi >> 8) & 0xff);
    out[5] = static_cast<std::uint8_t>(hi & 0xff);
    out[6] = static_cast<std::uint8_t>((lo >> 24) & 0xff);
    out[7] = static_cast<std::uint8_t>((lo >> 16) & 0xff);
    out[8] = static_cast<std::uint8_t>((lo >> 8) & 0xff);
    out[9] = static_cast<std::uint8_t>(lo & 0xff);
    offset = 10;
  }
  if (masked) {
    const std::uint8_t m0 = mask ? mask[0] : 0;
    const std::uint8_t m1 = mask ? mask[1] : 0;
    const std::uint8_t m2 = mask ? mask[2] : 0;
    const std::uint8_t m3 = mask ? mask[3] : 0;
    out[offset] = m0;
    out[offset + 1] = m1;
    out[offset + 2] = m2;
    out[offset + 3] = m3;
    offset += 4;
    const std::uint8_t mk[4] = {m0, m1, m2, m3};
    for (std::uint32_t i = 0; i < len; ++i) out[offset + i] = data[i] ^ mk[i & 3];
  } else if (len > 0 && data) {
    std::memcpy(out + offset, data, len);
  }
  *out_ptr = out;
  *out_len = total;
  return 0;
}

}  // namespace wormhole::wasm_proto
