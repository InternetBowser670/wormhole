#include "http/h2.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

constexpr std::uint8_t kFrameData = 0x00;
constexpr std::uint8_t kFrameHeaders = 0x01;
constexpr std::uint8_t kFramePriority = 0x02;
constexpr std::uint8_t kFrameRstStream = 0x03;
constexpr std::uint8_t kFrameSettings = 0x04;
constexpr std::uint8_t kFramePushPromise = 0x05;
constexpr std::uint8_t kFramePing = 0x06;
constexpr std::uint8_t kFrameGoaway = 0x07;
constexpr std::uint8_t kFrameWindowUpdate = 0x08;
constexpr std::uint8_t kFrameContinuation = 0x09;

constexpr std::uint8_t kFlagEndStream = 0x01;
constexpr std::uint8_t kFlagAck = 0x01;
constexpr std::uint8_t kFlagEndHeaders = 0x04;
constexpr std::uint8_t kFlagPadded = 0x08;
constexpr std::uint8_t kFlagPriority = 0x20;

constexpr std::uint32_t kDefaultMaxFrameSize = 16384;
constexpr std::uint32_t kMaxAcceptableFrameSize = 1024u * 1024u;
constexpr std::size_t kMaxHeaderBlockSize = 262144u;

constexpr std::uint32_t kInitialHeaderTableSize = 65536u;
constexpr std::uint32_t kInitialWindowSize = 6291456u;
constexpr std::uint32_t kInitialMaxHeaderListSize = 262144u;
constexpr std::uint32_t kInitialConnWindowIncrement = 15663105u;

struct StaticHeaderEntry {
  std::string_view name;
  std::string_view value;
};

// RFC 7541 Appendix A: Static Table (1-indexed; slot 0 unused).
constexpr std::array<StaticHeaderEntry, 62> kStaticTable = {{
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
}};

// RFC 7541 Appendix B: Canonical Huffman bit lengths for symbols 0..255 + EOS (256).
constexpr std::array<std::uint8_t, 257> kHuffmanLengths = {
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
     6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
     5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
    13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
     7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
    15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
     6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30,
};

struct HpackHuffmanTable {
  static constexpr int kMaxBits = 30;
  static constexpr int kLutBits = 10;
  static constexpr std::size_t kLutSize = std::size_t{1} << kLutBits;

  std::array<std::uint16_t, kMaxBits + 1> count{};
  std::array<std::uint32_t, kMaxBits + 1> first_code{};
  std::array<std::uint16_t, kMaxBits + 1> first_index{};
  std::array<std::uint16_t, 257> symbol{};
  std::array<std::uint32_t, 257> code_by_sym{};
  // Entry: (len << 9) | sym for len <= kLutBits; 0 for len > kLutBits.
  std::array<std::uint16_t, kLutSize> lut{};

  HpackHuffmanTable() {
    for (int sym = 0; sym < 257; ++sym) {
      ++count[kHuffmanLengths[static_cast<std::size_t>(sym)]];
    }
    std::array<std::uint16_t, kMaxBits + 1> offs{};
    for (int len = 1; len < kMaxBits; ++len) {
      offs[len + 1] = static_cast<std::uint16_t>(offs[len] + count[len]);
    }
    first_index = offs;
    for (int sym = 0; sym < 257; ++sym) {
      const std::uint8_t len = kHuffmanLengths[static_cast<std::size_t>(sym)];
      symbol[offs[len]++] = static_cast<std::uint16_t>(sym);
    }

    std::uint32_t code = 0;
    int idx = 0;
    for (int len = 1; len <= kMaxBits; ++len) {
      first_code[len] = code;
      const int cnt = count[len];
      for (int i = 0; i < cnt; ++i) {
        const std::uint16_t sym = symbol[static_cast<std::size_t>(idx++)];
        code_by_sym[sym] = code;
        if (len <= kLutBits) {
          const std::size_t shift = static_cast<std::size_t>(kLutBits - len);
          const std::size_t start = static_cast<std::size_t>(code) << shift;
          const std::size_t span = std::size_t{1} << shift;
          const std::uint16_t entry = static_cast<std::uint16_t>((len << 9) | sym);
          for (std::size_t j = 0; j < span; ++j) {
            lut[start + j] = entry;
          }
        }
        ++code;
      }
      code <<= 1;
    }
  }
};

const HpackHuffmanTable& hpack_huffman_table() {
  static const HpackHuffmanTable table;
  return table;
}

bool decode_hpack_int(std::string_view input, std::size_t& pos, int prefix_bits,
                      std::size_t& out_val, std::string& out_error) {
  if (pos >= input.size()) {
    out_error = "truncated HPACK integer";
    return false;
  }
  const std::uint8_t first = static_cast<std::uint8_t>(input[pos++]);
  const std::uint32_t mask = (prefix_bits == 8) ? 0xFFu : ((1u << prefix_bits) - 1u);
  std::uint64_t val = first & mask;
  if (val < mask) {
    out_val = static_cast<std::size_t>(val);
    return true;
  }

  unsigned int shift = 0;
  while (true) {
    if (pos >= input.size()) {
      out_error = "truncated HPACK multi-byte integer";
      return false;
    }
    if (shift >= 28) {
      out_error = "HPACK integer overflow";
      return false;
    }
    const std::uint8_t b = static_cast<std::uint8_t>(input[pos++]);
    val += static_cast<std::uint64_t>(b & 0x7Fu) << shift;
    if (val > std::numeric_limits<std::uint32_t>::max()) {
      out_error = "HPACK integer exceeds 32-bit limit";
      return false;
    }
    if ((b & 0x80u) == 0) {
      out_val = static_cast<std::size_t>(val);
      return true;
    }
    shift += 7;
  }
}

void encode_hpack_int(std::string& out, std::uint8_t prefix_mask, int prefix_bits,
                      std::size_t value) {
  const std::size_t max_prefix = (1u << prefix_bits) - 1u;
  if (value < max_prefix) {
    out.push_back(static_cast<char>(prefix_mask | static_cast<std::uint8_t>(value)));
    return;
  }
  out.push_back(static_cast<char>(prefix_mask | static_cast<std::uint8_t>(max_prefix)));
  value -= max_prefix;
  while (value >= 128) {
    out.push_back(static_cast<char>((value & 0x7Fu) | 0x80u));
    value >>= 7;
  }
  out.push_back(static_cast<char>(value));
}

void encode_hpack_string(std::string& out, std::string_view s) {
  const HpackHuffmanTable& table = hpack_huffman_table();
  std::size_t huff_bits = 0;
  for (unsigned char ch : s) {
    huff_bits += kHuffmanLengths[ch];
  }
  const std::size_t huff_bytes = (huff_bits + 7) >> 3;
  if (huff_bytes < s.size()) {
    encode_hpack_int(out, 0x80u, 7, huff_bytes);
    const std::size_t old_sz = out.size();
    out.resize(old_sz + huff_bytes);
    char* dst = out.data() + old_sz;
    std::uint64_t acc = 0;
    int bits = 0;
    std::size_t written = 0;
    for (unsigned char ch : s) {
      const int len = kHuffmanLengths[ch];
      const std::uint64_t code = table.code_by_sym[ch];
      acc = (acc << len) | code;
      bits += len;
      while (bits >= 8) {
        bits -= 8;
        dst[written++] = static_cast<char>((acc >> bits) & 0xFFu);
      }
    }
    if (bits > 0) {
      const int pad = 8 - bits;
      const std::uint64_t last = (acc << pad) | ((1ULL << pad) - 1ULL);
      dst[written++] = static_cast<char>(last & 0xFFu);
    }
    return;
  }
  encode_hpack_int(out, 0x00, 7, s.size());
  out.append(s);
}

bool decode_hpack_string(std::string_view input, std::size_t& pos, std::string& out,
                         std::string& out_error) {
  if (pos >= input.size()) {
    out_error = "truncated HPACK string";
    return false;
  }
  const bool huffman = (static_cast<std::uint8_t>(input[pos]) & 0x80u) != 0;
  std::size_t len = 0;
  if (!decode_hpack_int(input, pos, 7, len, out_error)) {
    return false;
  }
  if (len > input.size() - pos) {
    out_error = "HPACK string length exceeds header block";
    return false;
  }
  const std::string_view slice = input.substr(pos, len);
  pos += len;
  if (!huffman) {
    out.assign(slice);
    return true;
  }
  return HpackDecoder::decode_huffman(slice, out, out_error);
}

std::string ascii_lower(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return out;
}

std::string ascii_upper(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }
  return out;
}

bool is_skipped_request_header(std::string_view lower_name) {
  return lower_name.empty() || lower_name[0] == ':' || lower_name == "connection" ||
         lower_name == "keep-alive" || lower_name == "proxy-connection" ||
         lower_name == "transfer-encoding" || lower_name == "upgrade" || lower_name == "host";
}

std::size_t find_static_name(std::string_view name) {
  // Fast dispatch by header name length and first character instead of 61-entry linear scan.
  switch (name.size()) {
    case 3:
      if (name == "age") return 21;
      if (name == "via") return 60;
      return 0;
    case 4:
      if (name == "date") return 33;
      if (name == "etag") return 34;
      if (name == "from") return 37;
      if (name == "host") return 38;
      if (name == "link") return 45;
      if (name == "vary") return 59;
      return 0;
    case 5:
      if (name == ":path") return 4;
      if (name == "allow") return 22;
      if (name == "range") return 50;
      return 0;
    case 6:
      if (name == "accept") return 19;
      if (name == "cookie") return 32;
      if (name == "expect") return 35;
      if (name == "server") return 54;
      return 0;
    case 7:
      if (name == ":method") return 2;
      if (name == ":scheme") return 6;
      if (name == ":status") return 8;
      if (name == "expires") return 36;
      if (name == "referer") return 51;
      if (name == "refresh") return 52;
      return 0;
    case 8:
      if (name == "if-match") return 39;
      if (name == "if-range") return 42;
      if (name == "location") return 46;
      return 0;
    case 10:
      if (name == ":authority") return 1;
      if (name == "set-cookie") return 55;
      if (name == "user-agent") return 58;
      return 0;
    case 11:
      if (name == "retry-after") return 53;
      return 0;
    case 12:
      if (name == "content-type") return 31;
      if (name == "max-forwards") return 47;
      return 0;
    case 13:
      if (name == "accept-ranges") return 18;
      if (name == "authorization") return 23;
      if (name == "cache-control") return 24;
      if (name == "content-range") return 30;
      if (name == "if-none-match") return 41;
      if (name == "last-modified") return 44;
      return 0;
    case 14:
      if (name == "accept-charset") return 15;
      if (name == "content-length") return 28;
      return 0;
    case 15:
      if (name == "accept-encoding") return 16;
      if (name == "accept-language") return 17;
      return 0;
    case 16:
      if (name == "content-encoding") return 26;
      if (name == "content-language") return 27;
      if (name == "content-location") return 29;
      if (name == "www-authenticate") return 61;
      return 0;
    case 17:
      if (name == "if-modified-since") return 40;
      if (name == "transfer-encoding") return 57;
      return 0;
    case 18:
      if (name == "proxy-authenticate") return 48;
      return 0;
    case 19:
      if (name == "content-disposition") return 25;
      if (name == "if-unmodified-since") return 43;
      if (name == "proxy-authorization") return 49;
      return 0;
    case 25:
      if (name == "strict-transport-security") return 56;
      return 0;
    case 27:
      if (name == "access-control-allow-origin") return 20;
      return 0;
    default:
      return 0;
  }
}

std::size_t find_static_exact_with_name(std::string_view name, std::string_view value,
                                        std::size_t& out_name_idx) {
  out_name_idx = find_static_name(name);
  if (out_name_idx == 0) {
    return 0;
  }
  for (std::size_t i = out_name_idx; i < kStaticTable.size() && kStaticTable[i].name == name; ++i) {
    if (kStaticTable[i].value == value) {
      return i;
    }
  }
  return 0;
}

void append_frame(std::string& out, std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
                  std::string_view payload) {
  const std::uint32_t len = static_cast<std::uint32_t>(payload.size());
  out.push_back(static_cast<char>((len >> 16) & 0xFFu));
  out.push_back(static_cast<char>((len >> 8) & 0xFFu));
  out.push_back(static_cast<char>(len & 0xFFu));
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(flags));
  const std::uint32_t sid = stream_id & 0x7FFFFFFFu;
  out.push_back(static_cast<char>((sid >> 24) & 0xFFu));
  out.push_back(static_cast<char>((sid >> 16) & 0xFFu));
  out.push_back(static_cast<char>((sid >> 8) & 0xFFu));
  out.push_back(static_cast<char>(sid & 0xFFu));
  out.append(payload);
}

void append_u16_be(std::string& out, std::uint16_t val) {
  out.push_back(static_cast<char>((val >> 8) & 0xFFu));
  out.push_back(static_cast<char>(val & 0xFFu));
}

void append_u32_be(std::string& out, std::uint32_t val) {
  out.push_back(static_cast<char>((val >> 24) & 0xFFu));
  out.push_back(static_cast<char>((val >> 16) & 0xFFu));
  out.push_back(static_cast<char>((val >> 8) & 0xFFu));
  out.push_back(static_cast<char>(val & 0xFFu));
}

std::uint16_t read_u16_be(const char* p) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(static_cast<unsigned char>(p[0])) << 8) |
      static_cast<std::uint16_t>(static_cast<unsigned char>(p[1])));
}

std::uint32_t read_u32_be(const char* p) {
  return (static_cast<std::uint32_t>(static_cast<unsigned char>(p[0])) << 24) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(p[1])) << 16) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(p[2])) << 8) |
         static_cast<std::uint32_t>(static_cast<unsigned char>(p[3]));
}

class BufferedH2Reader {
 public:
  static constexpr std::size_t kBufSize = 16384;

  explicit BufferedH2Reader(H2Stream& stream) : stream_(stream) {}

  bool read_exact(char* dest, std::size_t n, std::string& error) {
    while (n > 0) {
      if (pos_ < end_) {
        const std::size_t take = std::min(n, end_ - pos_);
        std::memcpy(dest, buf_.data() + pos_, take);
        pos_ += take;
        dest += take;
        n -= take;
        continue;
      }
      if (n >= kBufSize) {
        const int cap = static_cast<int>(std::min<std::size_t>(n, 1u << 20));
        const int chunk = stream_.read_some(dest, cap);
        if (chunk < 0) {
          error = "HTTP/2 stream read error";
          return false;
        }
        if (chunk == 0) {
          error = "unexpected EOF on HTTP/2 stream";
          return false;
        }
        dest += chunk;
        n -= static_cast<std::size_t>(chunk);
        continue;
      }
      const int chunk = stream_.read_some(buf_.data(), static_cast<int>(kBufSize));
      if (chunk < 0) {
        error = "HTTP/2 stream read error";
        return false;
      }
      if (chunk == 0) {
        error = "unexpected EOF on HTTP/2 stream";
        return false;
      }
      pos_ = 0;
      end_ = static_cast<std::size_t>(chunk);
    }
    return true;
  }

 private:
  H2Stream& stream_;
  std::array<char, kBufSize> buf_{};
  std::size_t pos_ = 0;
  std::size_t end_ = 0;
};

struct FrameHeader {
  std::uint32_t length = 0;
  std::uint8_t type = 0;
  std::uint8_t flags = 0;
  std::uint32_t stream_id = 0;
};

bool read_frame_header(BufferedH2Reader& reader, FrameHeader& out, std::string& error) {
  char hdr[9];
  if (!reader.read_exact(hdr, sizeof(hdr), error)) {
    return false;
  }
  out.length = (static_cast<std::uint32_t>(static_cast<unsigned char>(hdr[0])) << 16) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(hdr[1])) << 8) |
               static_cast<std::uint32_t>(static_cast<unsigned char>(hdr[2]));
  out.type = static_cast<std::uint8_t>(hdr[3]);
  out.flags = static_cast<std::uint8_t>(hdr[4]);
  out.stream_id = read_u32_be(hdr + 5) & 0x7FFFFFFFu;
  if (out.length > kMaxAcceptableFrameSize) {
    error = "HTTP/2 frame exceeds maximum acceptable size";
    return false;
  }
  return true;
}

inline void write_frame_header_bytes(char* dst, std::uint32_t len, std::uint8_t type,
                                     std::uint8_t flags, std::uint32_t stream_id) {
  dst[0] = static_cast<char>((len >> 16) & 0xFFu);
  dst[1] = static_cast<char>((len >> 8) & 0xFFu);
  dst[2] = static_cast<char>(len & 0xFFu);
  dst[3] = static_cast<char>(type);
  dst[4] = static_cast<char>(flags);
  const std::uint32_t sid = stream_id & 0x7FFFFFFFu;
  dst[5] = static_cast<char>((sid >> 24) & 0xFFu);
  dst[6] = static_cast<char>((sid >> 16) & 0xFFu);
  dst[7] = static_cast<char>((sid >> 8) & 0xFFu);
  dst[8] = static_cast<char>(sid & 0xFFu);
}

bool send_window_updates(H2Stream& stream, std::uint32_t increment, std::string& error) {
  if (increment == 0) {
    return true;
  }
  const std::uint32_t inc = increment & 0x7FFFFFFFu;
  char frames[26];
  write_frame_header_bytes(frames, 4, kFrameWindowUpdate, 0x00, 0);
  frames[9] = static_cast<char>((inc >> 24) & 0xFFu);
  frames[10] = static_cast<char>((inc >> 16) & 0xFFu);
  frames[11] = static_cast<char>((inc >> 8) & 0xFFu);
  frames[12] = static_cast<char>(inc & 0xFFu);
  write_frame_header_bytes(frames + 13, 4, kFrameWindowUpdate, 0x00, 1);
  std::memcpy(frames + 22, frames + 9, 4);
  if (!stream.write_all(std::string_view(frames, sizeof(frames)))) {
    error = "failed to write HTTP/2 WINDOW_UPDATE";
    return false;
  }
  return true;
}

bool parse_status_code(std::string_view s, int& out_status) {
  if (s.size() != 3) {
    return false;
  }
  int val = 0;
  for (char ch : s) {
    if (ch < '0' || ch > '9') {
      return false;
    }
    val = val * 10 + (ch - '0');
  }
  if (val < 100 || val > 599) {
    return false;
  }
  out_status = val;
  return true;
}

bool strip_padding_and_priority(bool has_padded, bool has_priority, std::string_view payload,
                                std::string_view& out_slice, std::string& error) {
  std::size_t start = 0;
  std::size_t pad_len = 0;
  if (has_padded) {
    if (payload.empty()) {
      error = "padded HTTP/2 frame has empty payload";
      return false;
    }
    pad_len = static_cast<unsigned char>(payload[0]);
    start = 1;
  }
  if (has_priority) {
    if (payload.size() - start < 5) {
      error = "HEADERS PRIORITY flag set on truncated payload";
      return false;
    }
    start += 5;
  }
  if (pad_len > payload.size() - start) {
    error = "HTTP/2 frame padding exceeds payload length";
    return false;
  }
  out_slice = payload.substr(start, payload.size() - start - pad_len);
  return true;
}

}  // namespace

HpackDecoder::HpackDecoder(std::size_t max_allowed_table_size, std::size_t initial_max_table_size)
    : max_allowed_table_size_(max_allowed_table_size),
      current_max_size_(std::min(initial_max_table_size, max_allowed_table_size)) {}

void HpackDecoder::set_max_allowed_table_size(std::size_t size) {
  max_allowed_table_size_ = size;
  if (current_max_size_ > max_allowed_table_size_) {
    current_max_size_ = max_allowed_table_size_;
    evict_to(current_max_size_);
  }
}

bool HpackDecoder::lookup(std::size_t index, std::string& out_name, std::string* out_value) const {
  if (index == 0) {
    return false;
  }
  if (index < kStaticTable.size()) {
    out_name.assign(kStaticTable[index].name);
    if (out_value != nullptr) {
      out_value->assign(kStaticTable[index].value);
    }
    return true;
  }
  const std::size_t dyn_idx = index - kStaticTable.size();
  if (dyn_idx >= dyn_table_.size()) {
    return false;
  }
  out_name = dyn_table_[dyn_idx].name;
  if (out_value != nullptr) {
    *out_value = dyn_table_[dyn_idx].value;
  }
  return true;
}

void HpackDecoder::evict_to(std::size_t limit) {
  while (current_size_ > limit && !dyn_table_.empty()) {
    current_size_ -= dyn_table_.back().size();
    dyn_table_.pop_back();
  }
}

void HpackDecoder::insert_dynamic(std::string name, std::string value) {
  const std::size_t entry_size = name.size() + value.size() + 32;
  if (entry_size > current_max_size_) {
    dyn_table_.clear();
    current_size_ = 0;
    return;
  }
  evict_to(current_max_size_ - entry_size);
  dyn_table_.push_front(Entry{std::move(name), std::move(value)});
  current_size_ += entry_size;
}

bool HpackDecoder::decode_huffman(std::string_view encoded, std::string& out,
                                  std::string& out_error) {
  out.clear();
  if (encoded.empty()) {
    return true;
  }
  out.reserve(encoded.size() * 2);
  const HpackHuffmanTable& table = hpack_huffman_table();
  const auto* cur = reinterpret_cast<const unsigned char*>(encoded.data());
  const auto* const end = cur + encoded.size();
  std::uint64_t bitbuf = 0;
  int bitcount = 0;

  auto refill = [&]() {
    if (bitcount <= 32 && cur + 4 <= end) {
      const std::uint32_t word = (static_cast<std::uint32_t>(cur[0]) << 24) |
                                 (static_cast<std::uint32_t>(cur[1]) << 16) |
                                 (static_cast<std::uint32_t>(cur[2]) << 8) |
                                 static_cast<std::uint32_t>(cur[3]);
      cur += 4;
      bitbuf |= static_cast<std::uint64_t>(word) << (32 - bitcount);
      bitcount += 32;
      return;
    }
    while (bitcount <= 56 && cur < end) {
      bitbuf |= static_cast<std::uint64_t>(*cur++) << (56 - bitcount);
      bitcount += 8;
    }
  };

  while (true) {
    if (bitcount < 32 && cur < end) {
      refill();
    }
    if (bitcount == 0) {
      return true;
    }
    const std::size_t top = static_cast<std::size_t>(bitbuf >> (64 - HpackHuffmanTable::kLutBits));
    const std::uint16_t entry = table.lut[top];
    if (entry != 0) {
      const int len = entry >> 9;
      if (len <= bitcount) {
        const std::uint16_t sym = entry & 0x1FFu;
        if (sym == 256) {
          out_error = "EOS symbol encountered in HPACK huffman string";
          return false;
        }
        out.push_back(static_cast<char>(sym));
        bitbuf <<= len;
        bitcount -= len;
        continue;
      }
      break;
    }

    if (bitcount <= HpackHuffmanTable::kLutBits) {
      break;
    }

    bool matched = false;
    const int max_len = std::min(HpackHuffmanTable::kMaxBits, bitcount);
    for (int len = HpackHuffmanTable::kLutBits + 1; len <= max_len; ++len) {
      const std::uint32_t code = static_cast<std::uint32_t>(bitbuf >> (64 - len));
      const std::uint32_t first = table.first_code[len];
      const std::uint32_t cnt = table.count[len];
      if (code >= first && code - first < cnt) {
        const std::uint16_t sym =
            table.symbol[static_cast<std::size_t>(table.first_index[len] + (code - first))];
        if (sym == 256) {
          out_error = "EOS symbol encountered in HPACK huffman string";
          return false;
        }
        out.push_back(static_cast<char>(sym));
        bitbuf <<= len;
        bitcount -= len;
        matched = true;
        break;
      }
    }
    if (!matched) {
      if (bitcount > HpackHuffmanTable::kMaxBits) {
        out_error = "invalid HPACK huffman code";
        return false;
      }
      break;
    }
  }

  if (bitcount > 7) {
    out_error = "overlong HPACK huffman padding";
    return false;
  }
  if (bitcount > 0) {
    const std::uint64_t expected_ones = ((1ULL << bitcount) - 1ULL) << (64 - bitcount);
    if (bitbuf != expected_ones) {
      out_error = "non-EOS HPACK huffman padding";
      return false;
    }
  }
  return true;
}

bool HpackDecoder::decode_block(std::string_view block, proxy::Headers& out_headers,
                                std::string& out_error) {
  out_headers.clear();
  std::size_t pos = 0;
  bool allow_size_update = true;

  while (pos < block.size()) {
    const std::uint8_t b = static_cast<std::uint8_t>(block[pos]);
    if ((b & 0x80u) != 0) {
      allow_size_update = false;
      std::size_t idx = 0;
      if (!decode_hpack_int(block, pos, 7, idx, out_error)) {
        return false;
      }
      std::string name;
      std::string value;
      if (!lookup(idx, name, &value)) {
        out_error = "HPACK indexed header out of range";
        return false;
      }
      out_headers.emplace_back(std::move(name), std::move(value));
    } else if ((b & 0xC0u) == 0x40u) {
      allow_size_update = false;
      std::size_t idx = 0;
      if (!decode_hpack_int(block, pos, 6, idx, out_error)) {
        return false;
      }
      std::string name;
      if (idx > 0) {
        if (!lookup(idx, name, nullptr)) {
          out_error = "HPACK literal-indexed name index out of range";
          return false;
        }
      } else {
        if (!decode_hpack_string(block, pos, name, out_error)) {
          return false;
        }
      }
      std::string value;
      if (!decode_hpack_string(block, pos, value, out_error)) {
        return false;
      }
      insert_dynamic(name, value);
      out_headers.emplace_back(std::move(name), std::move(value));
    } else if ((b & 0xE0u) == 0x20u) {
      if (!allow_size_update) {
        out_error = "HPACK dynamic table size update after header field";
        return false;
      }
      std::size_t new_size = 0;
      if (!decode_hpack_int(block, pos, 5, new_size, out_error)) {
        return false;
      }
      if (new_size > max_allowed_table_size_) {
        out_error = "HPACK dynamic table size update exceeds SETTINGS limit";
        return false;
      }
      current_max_size_ = new_size;
      evict_to(current_max_size_);
    } else {
      allow_size_update = false;
      std::size_t idx = 0;
      if (!decode_hpack_int(block, pos, 4, idx, out_error)) {
        return false;
      }
      std::string name;
      if (idx > 0) {
        if (!lookup(idx, name, nullptr)) {
          out_error = "HPACK literal name index out of range";
          return false;
        }
      } else {
        if (!decode_hpack_string(block, pos, name, out_error)) {
          return false;
        }
      }
      std::string value;
      if (!decode_hpack_string(block, pos, value, out_error)) {
        return false;
      }
      out_headers.emplace_back(std::move(name), std::move(value));
    }
  }
  return true;
}

std::string hpack_encode_headers(const proxy::Headers& headers) {
  std::string out;
  out.reserve(headers.size() * 24);
  for (const auto& [name, value] : headers) {
    std::size_t name_idx = 0;
    const std::size_t exact = find_static_exact_with_name(name, value, name_idx);
    if (exact != 0) {
      encode_hpack_int(out, 0x80u, 7, exact);
      continue;
    }
    if (name_idx != 0) {
      encode_hpack_int(out, 0x00u, 4, name_idx);
      encode_hpack_string(out, value);
    } else {
      out.push_back(0x00);
      encode_hpack_string(out, name);
      encode_hpack_string(out, value);
    }
  }
  return out;
}

proxy::UpstreamReply fetch_h2(H2Stream& stream, const H2Request& req) {
  proxy::UpstreamReply reply;

  // 1. Write HTTP/2 client connection preface, Chromium-aligned SETTINGS, and WINDOW_UPDATE.
  std::string init_wire;
  init_wire.reserve(kClientPreface.size() + 9 + 24 + 9 + 4);
  init_wire.append(kClientPreface);

  std::string settings_payload;
  settings_payload.reserve(24);
  append_u16_be(settings_payload, 0x0001u);  // SETTINGS_HEADER_TABLE_SIZE
  append_u32_be(settings_payload, kInitialHeaderTableSize);
  append_u16_be(settings_payload, 0x0002u);  // SETTINGS_ENABLE_PUSH
  append_u32_be(settings_payload, 0u);
  append_u16_be(settings_payload, 0x0004u);  // SETTINGS_INITIAL_WINDOW_SIZE
  append_u32_be(settings_payload, kInitialWindowSize);
  append_u16_be(settings_payload, 0x0006u);  // SETTINGS_MAX_HEADER_LIST_SIZE
  append_u32_be(settings_payload, kInitialMaxHeaderListSize);
  append_frame(init_wire, kFrameSettings, 0x00, 0, settings_payload);

  std::string wu_payload;
  wu_payload.reserve(4);
  append_u32_be(wu_payload, kInitialConnWindowIncrement);
  append_frame(init_wire, kFrameWindowUpdate, 0x00, 0, wu_payload);

  if (!stream.write_all(init_wire)) {
    reply.error = "failed to write HTTP/2 connection preface";
    return reply;
  }

  // 2. Build canonical HTTP/2 request header list.
  const std::string method = req.method.empty() ? "GET" : ascii_upper(req.method);
  const std::string scheme = req.scheme.empty() ? "https" : ascii_lower(req.scheme);
  const std::string path = req.path_and_query.empty() ? "/" : req.path_and_query;

  const bool add_content_length =
      !req.body.empty() || method == "POST" || method == "PUT" || method == "PATCH";

  proxy::Headers h2_headers;
  h2_headers.reserve(4 + req.headers.size() + (add_content_length ? 1 : 0));
  h2_headers.emplace_back(":method", method);
  h2_headers.emplace_back(":authority", req.authority);
  h2_headers.emplace_back(":scheme", scheme);
  h2_headers.emplace_back(":path", path);

  for (const auto& [raw_name, val] : req.headers) {
    std::string lower = ascii_lower(raw_name);
    if (is_skipped_request_header(lower)) {
      continue;
    }
    if (add_content_length && lower == "content-length") {
      continue;
    }
    h2_headers.emplace_back(std::move(lower), val);
  }
  if (add_content_length) {
    h2_headers.emplace_back("content-length", std::to_string(req.body.size()));
  }

  // 3. Encode and send HEADERS (+ CONTINUATION if > 16 KiB) and optional DATA frames.
  const std::string encoded_headers = hpack_encode_headers(h2_headers);
  std::string req_wire;
  const std::size_t hdr_chunk_max = kDefaultMaxFrameSize;
  if (encoded_headers.size() <= hdr_chunk_max) {
    std::uint8_t flags = kFlagEndHeaders;
    if (req.body.empty()) {
      flags |= kFlagEndStream;
    }
    append_frame(req_wire, kFrameHeaders, flags, 1, encoded_headers);
  } else {
    std::size_t offset = 0;
    bool first = true;
    while (offset < encoded_headers.size()) {
      const std::size_t n = std::min(hdr_chunk_max, encoded_headers.size() - offset);
      const bool last = (offset + n == encoded_headers.size());
      std::uint8_t flags = last ? kFlagEndHeaders : 0x00;
      if (first && req.body.empty()) {
        flags |= kFlagEndStream;
      }
      append_frame(req_wire, first ? kFrameHeaders : kFrameContinuation, flags, 1,
                   std::string_view(encoded_headers).substr(offset, n));
      offset += n;
      first = false;
    }
  }

  if (!req.body.empty()) {
    std::size_t offset = 0;
    while (offset < req.body.size()) {
      const std::size_t n = std::min<std::size_t>(kDefaultMaxFrameSize, req.body.size() - offset);
      const bool last = (offset + n == req.body.size());
      append_frame(req_wire, kFrameData, last ? kFlagEndStream : 0x00, 1,
                   std::string_view(req.body).substr(offset, n));
      offset += n;
    }
  }

  if (!stream.write_all(req_wire)) {
    reply.error = "failed to write HTTP/2 request frames";
    return reply;
  }

  // 4. Frame read loop until stream 1 terminates or errors.
  BufferedH2Reader reader(stream);
  HpackDecoder hpack(kInitialHeaderTableSize, 4096);
  std::uint32_t remote_max_frame_size = kDefaultMaxFrameSize;
  std::int64_t remote_conn_window = 65535;
  std::int64_t remote_stream_window = 65535;
  (void)remote_max_frame_size;
  (void)remote_conn_window;
  (void)remote_stream_window;

  bool got_final_headers = false;
  bool stream_ended = false;
  std::string frame_payload;

  while (!stream_ended) {
    FrameHeader fh;
    if (!read_frame_header(reader, fh, reply.error)) {
      reply.body.clear();
      return reply;
    }

    // Fast path: unpadded DATA exceeding max_body can bail before buffering the frame.
    if (fh.type == kFrameData && fh.stream_id == 1 && (fh.flags & kFlagPadded) == 0 &&
        req.max_body >= 0 &&
        reply.bytes_read + static_cast<std::int64_t>(fh.length) > req.max_body) {
      reply.bytes_read += static_cast<std::int64_t>(fh.length);
      reply.too_big = true;
      reply.body.clear();
      return reply;
    }

    frame_payload.resize(fh.length);
    if (fh.length > 0 && !reader.read_exact(frame_payload.data(), fh.length, reply.error)) {
      reply.body.clear();
      return reply;
    }

    if (fh.type == kFrameSettings) {
      if (fh.stream_id != 0) {
        reply.error = "HTTP/2 SETTINGS frame on non-zero stream";
        reply.body.clear();
        return reply;
      }
      if ((fh.flags & kFlagAck) != 0) {
        if (fh.length != 0) {
          reply.error = "HTTP/2 SETTINGS ACK with non-empty payload";
          reply.body.clear();
          return reply;
        }
        continue;
      }
      if (fh.length % 6 != 0) {
        reply.error = "HTTP/2 SETTINGS payload length not divisible by 6";
        reply.body.clear();
        return reply;
      }
      for (std::size_t off = 0; off < frame_payload.size(); off += 6) {
        const std::uint16_t id = read_u16_be(frame_payload.data() + off);
        const std::uint32_t val = read_u32_be(frame_payload.data() + off + 2);
        if (id == 0x0004u) {  // SETTINGS_INITIAL_WINDOW_SIZE
          if (val > 0x7FFFFFFFu) {
            reply.error = "HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE overflow";
            reply.body.clear();
            return reply;
          }
          remote_stream_window = static_cast<std::int64_t>(val);
        } else if (id == 0x0005u) {  // SETTINGS_MAX_FRAME_SIZE
          if (val < 16384u || val > 16777215u) {
            reply.error = "HTTP/2 invalid SETTINGS_MAX_FRAME_SIZE";
            reply.body.clear();
            return reply;
          }
          remote_max_frame_size = val;
        }
      }
      char ack[9];
      write_frame_header_bytes(ack, 0, kFrameSettings, kFlagAck, 0);
      if (!stream.write_all(std::string_view(ack, sizeof(ack)))) {
        reply.error = "failed to write HTTP/2 SETTINGS ACK";
        reply.body.clear();
        return reply;
      }
      continue;
    }

    if (fh.type == kFramePing) {
      if (fh.stream_id != 0 || fh.length != 8) {
        reply.error = "invalid HTTP/2 PING frame";
        reply.body.clear();
        return reply;
      }
      if ((fh.flags & kFlagAck) == 0) {
        char ack[17];
        write_frame_header_bytes(ack, 8, kFramePing, kFlagAck, 0);
        std::memcpy(ack + 9, frame_payload.data(), 8);
        if (!stream.write_all(std::string_view(ack, sizeof(ack)))) {
          reply.error = "failed to write HTTP/2 PING ACK";
          reply.body.clear();
          return reply;
        }
      }
      continue;
    }

    if (fh.type == kFrameWindowUpdate) {
      if (fh.length != 4) {
        reply.error = "invalid HTTP/2 WINDOW_UPDATE length";
        reply.body.clear();
        return reply;
      }
      const std::uint32_t inc = read_u32_be(frame_payload.data()) & 0x7FFFFFFFu;
      if (inc == 0) {
        reply.error = "HTTP/2 zero WINDOW_UPDATE increment";
        reply.body.clear();
        return reply;
      }
      if (fh.stream_id == 0) {
        remote_conn_window += static_cast<std::int64_t>(inc);
      } else if (fh.stream_id == 1) {
        remote_stream_window += static_cast<std::int64_t>(inc);
      }
      continue;
    }

    if (fh.type == kFramePriority) {
      if (fh.length != 5) {
        reply.error = "invalid HTTP/2 PRIORITY frame length";
        reply.body.clear();
        return reply;
      }
      continue;
    }

    if (fh.type == kFrameRstStream) {
      if (fh.length != 4 || fh.stream_id == 0) {
        reply.error = "invalid HTTP/2 RST_STREAM frame";
        reply.body.clear();
        return reply;
      }
      if (fh.stream_id == 1) {
        const std::uint32_t err_code = read_u32_be(frame_payload.data());
        reply.error = "HTTP/2 stream 1 reset (error " + std::to_string(err_code) + ")";
        reply.body.clear();
        return reply;
      }
      continue;
    }

    if (fh.type == kFrameGoaway) {
      if (fh.stream_id != 0 || fh.length < 8) {
        reply.error = "invalid HTTP/2 GOAWAY frame";
        reply.body.clear();
        return reply;
      }
      const std::uint32_t last_sid = read_u32_be(frame_payload.data()) & 0x7FFFFFFFu;
      const std::uint32_t err_code = read_u32_be(frame_payload.data() + 4);
      reply.error = "HTTP/2 GOAWAY (last_stream=" + std::to_string(last_sid) +
                    ", error=" + std::to_string(err_code) + ")";
      reply.body.clear();
      return reply;
    }

    if (fh.type == kFramePushPromise) {
      reply.error = "unexpected HTTP/2 PUSH_PROMISE with ENABLE_PUSH=0";
      reply.body.clear();
      return reply;
    }

    if (fh.type == kFrameHeaders) {
      if (fh.stream_id == 0) {
        reply.error = "HTTP/2 HEADERS frame on stream 0";
        reply.body.clear();
        return reply;
      }
      if (fh.stream_id != 1) {
        continue;
      }

      std::string_view frag;
      if (!strip_padding_and_priority((fh.flags & kFlagPadded) != 0,
                                      (fh.flags & kFlagPriority) != 0, frame_payload, frag,
                                      reply.error)) {
        reply.body.clear();
        return reply;
      }

      const bool header_end_stream = (fh.flags & kFlagEndStream) != 0;
      bool end_headers = (fh.flags & kFlagEndHeaders) != 0;
      std::string header_block(frag);

      while (!end_headers) {
        FrameHeader cont_fh;
        if (!read_frame_header(reader, cont_fh, reply.error)) {
          reply.body.clear();
          return reply;
        }
        if (cont_fh.type != kFrameContinuation || cont_fh.stream_id != 1) {
          reply.error = "expected HTTP/2 CONTINUATION frame on stream 1";
          reply.body.clear();
          return reply;
        }
        if (header_block.size() + cont_fh.length > kMaxHeaderBlockSize) {
          reply.error = "HTTP/2 header block exceeds maximum size";
          reply.body.clear();
          return reply;
        }
        const std::size_t prev_sz = header_block.size();
        header_block.resize(prev_sz + cont_fh.length);
        if (cont_fh.length > 0 &&
            !reader.read_exact(header_block.data() + prev_sz, cont_fh.length, reply.error)) {
          reply.body.clear();
          return reply;
        }
        end_headers = (cont_fh.flags & kFlagEndHeaders) != 0;
      }

      proxy::Headers decoded;
      if (!hpack.decode_block(header_block, decoded, reply.error)) {
        reply.body.clear();
        return reply;
      }

      if (!got_final_headers) {
        int status = 0;
        bool seen_regular = false;
        proxy::Headers regular_headers;
        regular_headers.reserve(decoded.size());

        for (auto& [k, v] : decoded) {
          if (!k.empty() && k[0] == ':') {
            if (seen_regular) {
              reply.error = "HTTP/2 pseudo-header after regular header";
              reply.body.clear();
              return reply;
            }
            if (k == ":status") {
              if (!parse_status_code(v, status)) {
                reply.error = "invalid HTTP/2 :status pseudo-header";
                reply.body.clear();
                return reply;
              }
            } else {
              reply.error = "unexpected response pseudo-header in HTTP/2";
              reply.body.clear();
              return reply;
            }
          } else {
            seen_regular = true;
            regular_headers.emplace_back(std::move(k), std::move(v));
          }
        }
        if (status == 0) {
          reply.error = "missing HTTP/2 :status pseudo-header";
          reply.body.clear();
          return reply;
        }
        if (status >= 100 && status < 200) {
          if (header_end_stream) {
            reply.error = "HTTP/2 1xx response unexpectedly closed stream";
            reply.body.clear();
            return reply;
          }
          continue;  // Ignore 1xx informational response; wait for final headers.
        }
        got_final_headers = true;
        reply.status = status;
        reply.headers = std::move(regular_headers);
      } else {
        // Trailers: validate no pseudo-headers and end stream if flagged.
        for (const auto& [k, v] : decoded) {
          (void)v;
          if (!k.empty() && k[0] == ':') {
            reply.error = "pseudo-header in HTTP/2 trailers";
            reply.body.clear();
            return reply;
          }
        }
      }

      if (header_end_stream) {
        stream_ended = true;
      }
      continue;
    }

    if (fh.type == kFrameData) {
      if (fh.stream_id == 0) {
        reply.error = "HTTP/2 DATA frame on stream 0";
        reply.body.clear();
        return reply;
      }
      if (fh.stream_id != 1) {
        continue;
      }
      if (!got_final_headers) {
        reply.error = "HTTP/2 DATA frame received before HEADERS";
        reply.body.clear();
        return reply;
      }

      std::string_view data_slice;
      if (!strip_padding_and_priority((fh.flags & kFlagPadded) != 0, false, frame_payload,
                                      data_slice, reply.error)) {
        reply.body.clear();
        return reply;
      }

      const std::int64_t total =
          reply.bytes_read + static_cast<std::int64_t>(data_slice.size());
      if (req.max_body >= 0 && total > req.max_body) {
        reply.bytes_read = total;
        reply.too_big = true;
        reply.body.clear();
        return reply;
      }

      reply.body.append(data_slice);
      reply.bytes_read = total;

      const bool data_end_stream = (fh.flags & kFlagEndStream) != 0;
      if (!data_end_stream && fh.length > 0) {
        if (!send_window_updates(stream, fh.length, reply.error)) {
          reply.body.clear();
          return reply;
        }
      }
      if (data_end_stream) {
        stream_ended = true;
      }
      continue;
    }

    if (fh.type == kFrameContinuation) {
      reply.error = "unexpected HTTP/2 CONTINUATION frame";
      reply.body.clear();
      return reply;
    }

    // RFC 9113 §4.1: Ignore unknown extension frame types.
  }

  if (method == "HEAD" || reply.status == 204 || reply.status == 304) {
    reply.body.clear();
    reply.bytes_read = 0;
  }
  return reply;
}

}  // namespace wormhole::http
