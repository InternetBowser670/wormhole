#include "http_framing.hpp"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

namespace wormhole::wasm_proto {
namespace {

constexpr std::uint64_t kMaxSafe = 9007199254740991ull;
constexpr std::uint32_t kLineLimit = 8192;

enum ErrKind { kInvalid = 1, kHeaderTooLarge = 2, kBodyTooLarge = 3, kTruncated = 4 };
enum State { kSize, kData, kCr, kLf, kTrailer, kDone, kErr };

bool is_trim(unsigned char c) {
  return c == 9 || c == 10 || c == 11 || c == 12 || c == 13 || c == 32 || c == 160;
}

std::string_view trim_bytes(std::string_view s) {
  while (!s.empty() && is_trim(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && is_trim(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

struct ByteBuf {
  std::uint8_t* data = nullptr;
  std::uint32_t size = 0;
  std::uint32_t cap = 0;

  ByteBuf() = default;
  ByteBuf(const ByteBuf&) = delete;
  ByteBuf& operator=(const ByteBuf&) = delete;
  ~ByteBuf() { std::free(data); }

  void reserve(std::uint32_t n) {
    if (n <= cap) return;
    auto* p = static_cast<std::uint8_t*>(std::realloc(data, n));
    if (!p) return;
    data = p;
    cap = n;
  }

  void append(const std::uint8_t* p, std::uint32_t n) {
    if (!n) return;
    const std::uint64_t need64 = static_cast<std::uint64_t>(size) + n;
    if (need64 > 0xffffffffu) return;
    const auto need = static_cast<std::uint32_t>(need64);
    if (need > cap) {
      std::uint64_t ncap = cap ? cap : 256u;
      while (ncap < need) {
        if (ncap > 0x7fffffffu) {
          ncap = need;
          break;
        }
        ncap *= 2u;
      }
      reserve(static_cast<std::uint32_t>(ncap));
      if (cap < need) return;
    }
    std::memcpy(data + size, p, n);
    size = need;
  }
};

void append_latin1_utf8(std::string& out, std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back(static_cast<char>(0xC0 | (c >> 6)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
  }
}

}  // namespace

struct Chunked {
  std::uint32_t max_bytes = 0;
  std::uint64_t total = 0;
  std::uint64_t data_left = 0;
  State state = kSize;
  std::string line;
  ByteBuf out;
  int err_kind = 0;
  std::string err;
  bool body_taken = false;

  explicit Chunked(std::uint32_t max_in) : max_bytes(max_in) {
    line.reserve(32);
    out.reserve(max_in < 262144u ? max_in : 262144u);
  }

  void fail(int kind, std::string message) {
    if (state == kErr || state == kDone) return;
    state = kErr;
    err_kind = kind;
    err = std::move(message);
  }

  bool parse_size() {
    const std::string_view trimmed = trim_bytes(line);
    const auto semi = trimmed.find(';');
    const std::string_view hex = trim_bytes(semi == std::string_view::npos ? trimmed : trimmed.substr(0, semi));
    if (hex.empty()) {
      std::string msg = "Invalid chunk size: \"";
      append_latin1_utf8(msg, trimmed);
      msg += "\".";
      fail(kInvalid, std::move(msg));
      return false;
    }
    std::uint64_t value = 0;
    bool overflow = false;
    for (unsigned char c : hex) {
      unsigned digit;
      if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
      else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
      else {
        std::string msg = "Invalid chunk size: \"";
        append_latin1_utf8(msg, trimmed);
        msg += "\".";
        fail(kInvalid, std::move(msg));
        return false;
      }
      if (value > (kMaxSafe >> 4)) overflow = true;
      value = value * 16u + digit;
      if (value > kMaxSafe) overflow = true;
    }
    if (overflow) {
      fail(kInvalid, "Chunk size overflow.");
      return false;
    }
    if (value == 0) {
      state = kTrailer;
      return true;
    }
    if (value > max_bytes || total > static_cast<std::uint64_t>(max_bytes) - value) {
      fail(kBodyTooLarge, "Chunked HTTP response exceeded " + std::to_string(max_bytes) + " bytes.");
      return false;
    }
    data_left = value;
    state = kData;
    return true;
  }

  std::uint32_t take_simple(const std::uint8_t* data, std::uint32_t len, std::uint32_t i) {
    while (state == kSize && i < len) {
      std::uint32_t j = i;
      std::uint64_t value = 0;
      bool any = false;
      while (j < len) {
        const unsigned char c = data[j];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
        else break;
        if ((j - i) >= kLineLimit || value > (kMaxSafe >> 4)) return i;
        value = value * 16u + digit;
        if (value > kMaxSafe) return i;
        any = true;
        ++j;
      }
      if (!any || j + 1 >= len || data[j] != '\r' || data[j + 1] != '\n') return i;
      if (value == 0 || value > max_bytes || total > static_cast<std::uint64_t>(max_bytes) - value) return i;
      const auto take = static_cast<std::uint32_t>(value);
      const std::uint32_t payload_at = j + 2;
      if (payload_at > len || len - payload_at < 2 || take > len - payload_at - 2) return i;
      const std::uint32_t cr = payload_at + take;
      if (data[cr] != '\r' || data[cr + 1] != '\n') return i;
      out.append(data + payload_at, take);
      total += take;
      i = cr + 2;
    }
    return i;
  }

  void reset() {
    total = 0;
    data_left = 0;
    state = kSize;
    line.clear();
    out.size = 0;
    err_kind = 0;
    err.clear();
    body_taken = false;
  }

  std::uint32_t feed(const std::uint8_t* data, std::uint32_t len, bool eof) {
    std::uint32_t i = 0;
    if (data && len && state == kSize && line.empty()) i = take_simple(data, len, 0);
    while (state != kDone && state != kErr) {
      if (state == kSize || state == kTrailer) {
        std::uint32_t crlf = i;
        bool found = false;
        if (!line.empty() && line.back() == '\r' && i < len && data[i] == '\n') {
          found = true;
          line.pop_back();
          ++i;
        } else {
          while (crlf + 1 < len) {
            if (data[crlf] == '\r' && data[crlf + 1] == '\n') {
              found = true;
              break;
            }
            ++crlf;
          }
          if (!found && len > 0 && data && crlf < len && data[crlf] == '\r' && crlf + 1 == len) {
            line.append(reinterpret_cast<const char*>(data + i), reinterpret_cast<const char*>(data + crlf + 1));
            i = len;
          } else if (found && data) {
            line.append(reinterpret_cast<const char*>(data + i), reinterpret_cast<const char*>(data + crlf));
            i = crlf + 2;
          } else if (len > 0 && data) {
            line.append(reinterpret_cast<const char*>(data + i), reinterpret_cast<const char*>(data + len));
            i = len;
          }
        }
        if (!found) {
          if (line.size() > kLineLimit) {
            fail(kHeaderTooLarge, "HTTP header block exceeded 8192 bytes.");
            return i;
          }
          if (eof) {
            if (state == kTrailer) {
              state = kDone;
              return i;
            }
            fail(kInvalid, "Unexpected EOF reading chunk size.");
            return i;
          }
          return i;
        }
        if (line.size() > kLineLimit && state == kSize) {
          // A CRLF was present. JS accepts the line and then rejects it as a chunk size.
        }
        if (state == kTrailer) {
          if (line.empty()) {
            state = kDone;
            line.clear();
            return i;
          }
          line.clear();
          continue;
        }
        if (!parse_size()) return i;
        line.clear();
        continue;
      }
      if (state == kData) {
        if (i >= len) {
          if (eof) {
            fail(kTruncated, "Unexpected EOF with " + std::to_string(data_left) + " bytes remaining.");
          }
          return i;
        }
        std::uint32_t take = len - i;
        if (static_cast<std::uint64_t>(take) > data_left) take = static_cast<std::uint32_t>(data_left);
        out.append(data + i, take);
        i += take;
        data_left -= take;
        total += take;
        if (data_left == 0) state = kCr;
        continue;
      }
      if (state == kCr || state == kLf) {
        if (i >= len) {
          if (eof) {
            const int remain = state == kCr ? 2 : 1;
            fail(kTruncated, "Unexpected EOF with " + std::to_string(remain) + " bytes remaining.");
          }
          return i;
        }
        const unsigned char expect = state == kCr ? '\r' : '\n';
        if (data[i] != expect) {
          fail(kInvalid, "Missing CRLF after chunk payload.");
          return i + 1;
        }
        ++i;
        state = state == kCr ? kLf : kSize;
        continue;
      }
    }
    return i;
  }
};

Chunked* chunked_create(std::uint32_t max_bytes) { return new Chunked(max_bytes); }

void chunked_free(Chunked* dec) { delete dec; }

void chunked_reset(Chunked* dec) {
  if (dec) dec->reset();
}

int chunked_feed(Chunked* dec, const std::uint8_t* data, std::uint32_t len, std::uint32_t* consumed) {
  if (!dec || !consumed) return -1;
  if (dec->state == kDone) {
    *consumed = 0;
    return 1;
  }
  if (dec->state == kErr) {
    *consumed = 0;
    return -1;
  }
  *consumed = dec->feed(data ? data : reinterpret_cast<const std::uint8_t*>(""), len, false);
  if (dec->state == kDone) return 1;
  if (dec->state == kErr) return -1;
  return 0;
}

int chunked_eof(Chunked* dec) {
  if (!dec) return -1;
  if (dec->state == kDone) return 1;
  if (dec->state == kErr) return -1;
  std::uint32_t ignored = dec->feed(nullptr, 0, true);
  (void)ignored;
  if (dec->state == kDone) return 1;
  return -1;
}

void chunked_body(Chunked* dec, std::uint8_t** out_ptr, std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return;
  *out_ptr = nullptr;
  *out_len = 0;
  if (!dec || dec->state != kDone || dec->body_taken) return;
  dec->body_taken = true;
  const auto n = dec->out.size;
  if (n == 0 || !dec->out.data) return;
  *out_ptr = dec->out.data;
  *out_len = n;
}

void chunked_err(Chunked* dec, std::uint8_t** out_ptr, std::uint32_t* out_len, std::int32_t* kind) {
  if (!out_ptr || !out_len || !kind) return;
  *out_ptr = nullptr;
  *out_len = 0;
  *kind = 0;
  if (!dec || dec->state != kErr) return;
  *kind = dec->err_kind;
  const auto n = static_cast<std::uint32_t>(dec->err.size());
  if (n == 0) return;
  auto* p = static_cast<std::uint8_t*>(std::malloc(n));
  if (!p) return;
  std::memcpy(p, dec->err.data(), n);
  *out_ptr = p;
  *out_len = n;
}

std::int32_t content_length_status(double length, double available, std::uint32_t max_bytes) {
  if (!std::isfinite(length) || length < 0) return 2;
  if (length > static_cast<double>(max_bytes)) return 1;
  if (available + 0.0 < length) return 3;
  return 0;
}

}  // namespace wormhole::wasm_proto
