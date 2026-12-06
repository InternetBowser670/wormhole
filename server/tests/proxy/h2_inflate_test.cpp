#include "http/h2.hpp"
#include "http/inflate.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << file << ":" << line << " FAIL: " << expr << '\n';
    ++g_failures;
  }
}

#define CHECK(cond) check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

using wormhole::http::H2Request;
using wormhole::http::H2Stream;
using wormhole::http::HpackDecoder;
using wormhole::http::InflateResult;
using wormhole::http::decompress_deflate;
using wormhole::http::decompress_gzip;
using wormhole::http::fetch_h2;
using wormhole::http::hpack_encode_headers;

std::string hex_to_bytes(std::string_view hex) {
  std::string out;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  int hi = -1;
  for (char c : hex) {
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    int v = nibble(c);
    if (v < 0) continue;
    if (hi < 0) {
      hi = v;
    } else {
      out.push_back(static_cast<char>((hi << 4) | v));
      hi = -1;
    }
  }
  return out;
}

std::uint32_t crc32_ref(std::string_view data) {
  std::uint32_t c = 0xFFFFFFFFu;
  for (unsigned char ch : data) {
    c ^= ch;
    for (int k = 0; k < 8; ++k) {
      c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
  }
  return c ^ 0xFFFFFFFFu;
}

std::uint32_t adler32_ref(std::string_view data) {
  std::uint32_t s1 = 1;
  std::uint32_t s2 = 0;
  for (unsigned char ch : data) {
    s1 = (s1 + ch) % 65521u;
    s2 = (s2 + s1) % 65521u;
  }
  return (s2 << 16) | s1;
}

void push_u16_le(std::string& s, std::uint16_t v) {
  s.push_back(static_cast<char>(v & 0xFFu));
  s.push_back(static_cast<char>((v >> 8) & 0xFFu));
}

void push_u32_le(std::string& s, std::uint32_t v) {
  s.push_back(static_cast<char>(v & 0xFFu));
  s.push_back(static_cast<char>((v >> 8) & 0xFFu));
  s.push_back(static_cast<char>((v >> 16) & 0xFFu));
  s.push_back(static_cast<char>((v >> 24) & 0xFFu));
}

void push_u32_be(std::string& s, std::uint32_t v) {
  s.push_back(static_cast<char>((v >> 24) & 0xFFu));
  s.push_back(static_cast<char>((v >> 16) & 0xFFu));
  s.push_back(static_cast<char>((v >> 8) & 0xFFu));
  s.push_back(static_cast<char>(v & 0xFFu));
}

std::string make_stored_raw_deflate(std::string_view payload, std::size_t chunk_cap = 65535) {
  std::string out;
  std::size_t pos = 0;
  do {
    const std::size_t n = std::min(chunk_cap, payload.size() - pos);
    const bool last = (pos + n == payload.size());
    out.push_back(last ? '\x01' : '\x00');
    const std::uint16_t len = static_cast<std::uint16_t>(n);
    const std::uint16_t nlen = static_cast<std::uint16_t>(len ^ 0xFFFFu);
    push_u16_le(out, len);
    push_u16_le(out, nlen);
    out.append(payload.substr(pos, n));
    pos += n;
  } while (pos < payload.size());
  return out;
}

std::string make_stored_zlib(std::string_view payload) {
  std::string out;
  out.push_back('\x78');
  out.push_back('\x01');  // 0x7801 % 31 == 0
  out.append(make_stored_raw_deflate(payload));
  push_u32_be(out, adler32_ref(payload));
  return out;
}

std::string make_frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
                       std::string_view payload) {
  std::string f;
  const std::uint32_t len = static_cast<std::uint32_t>(payload.size());
  f.push_back(static_cast<char>((len >> 16) & 0xFFu));
  f.push_back(static_cast<char>((len >> 8) & 0xFFu));
  f.push_back(static_cast<char>(len & 0xFFu));
  f.push_back(static_cast<char>(type));
  f.push_back(static_cast<char>(flags));
  push_u32_be(f, stream_id & 0x7FFFFFFFu);
  f.append(payload);
  return f;
}

struct ParsedFrame {
  std::uint8_t type = 0;
  std::uint8_t flags = 0;
  std::uint32_t stream_id = 0;
  std::string payload;
};

bool parse_all_frames(std::string_view wire, std::vector<ParsedFrame>& frames) {
  std::size_t pos = 0;
  while (pos < wire.size()) {
    if (wire.size() - pos < 9) return false;
    const auto* p = reinterpret_cast<const unsigned char*>(wire.data() + pos);
    const std::uint32_t len = (static_cast<std::uint32_t>(p[0]) << 16) |
                              (static_cast<std::uint32_t>(p[1]) << 8) |
                              static_cast<std::uint32_t>(p[2]);
    ParsedFrame pf;
    pf.type = p[3];
    pf.flags = p[4];
    pf.stream_id = ((static_cast<std::uint32_t>(p[5]) << 24) |
                    (static_cast<std::uint32_t>(p[6]) << 16) |
                    (static_cast<std::uint32_t>(p[7]) << 8) |
                    static_cast<std::uint32_t>(p[8])) &
                   0x7FFFFFFFu;
    pos += 9;
    if (wire.size() - pos < len) return false;
    pf.payload.assign(wire.substr(pos, len));
    pos += len;
    frames.push_back(std::move(pf));
  }
  return true;
}

class MockH2Stream final : public H2Stream {
 public:
  explicit MockH2Stream(std::string server_bytes, int max_read_chunk = 4096)
      : inbound_(std::move(server_bytes)), max_read_chunk_(max_read_chunk) {}

  int read_some(char* dest, int cap) override {
    if (read_pos_ >= inbound_.size()) return 0;
    const int n = std::min<int>({cap, max_read_chunk_,
                                 static_cast<int>(inbound_.size() - read_pos_)});
    std::memcpy(dest, inbound_.data() + read_pos_, static_cast<std::size_t>(n));
    read_pos_ += static_cast<std::size_t>(n);
    return n;
  }

  bool write_all(std::string_view data) override {
    if (fail_write_) return false;
    outbound_.append(data);
    return true;
  }

  const std::string& outbound() const { return outbound_; }
  void set_fail_write(bool v) { fail_write_ = v; }

 private:
  std::string inbound_;
  std::size_t read_pos_ = 0;
  int max_read_chunk_ = 4096;
  std::string outbound_;
  bool fail_write_ = false;
};

void test_inflate_stored_fixed_dynamic() {
  // 1. Stored raw DEFLATE & zlib (empty and multi-block).
  {
    std::string raw_empty = make_stored_raw_deflate("");
    InflateResult r = decompress_deflate(raw_empty, 1024);
    CHECK(r.ok && !r.too_big && r.body.empty());

    std::string msg = "Stored block payload with binary \x00\xff bytes!";
    std::string raw_multi = make_stored_raw_deflate(msg, 7);
    r = decompress_deflate(raw_multi, 1024);
    CHECK(r.ok && !r.too_big && r.body == msg);

    std::string zl_stored = make_stored_zlib(msg);
    r = decompress_deflate(zl_stored, 1024);
    CHECK(r.ok && !r.too_big && r.body == msg);
  }

  // 2. Fixed Huffman (BTYPE=1) gzip, zlib, raw DEFLATE.
  {
    std::string expected1;
    for (int i = 0; i < 40; ++i) expected1 += "Hello Wormhole HTTP/2 + DEFLATE! ";

    const std::string gz1(
        "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xf3\x48\xcd\xc9\xc9\x57\x08\xcf\x2f\xca"
        "\xcd\xc8\xcf\x49\x55\xf0\x08\x09\x09\xd0\x37\x52\xd0\x56\x70\x71\x75\xf3\x71\x0c"
        "\x71\x55\x54\xf0\x18\x55\x30\xaa\x60\x54\xc1\xa8\x82\x91\xad\x00\x00\xf5\x8e\x33"
        "\xbb\x28\x05\x00\x00",
        65);
    const std::string zl1(
        "\x78\x9c\xf3\x48\xcd\xc9\xc9\x57\x08\xcf\x2f\xca\xcd\xc8\xcf\x49\x55\xf0\x08\x09"
        "\x09\xd0\x37\x52\xd0\x56\x70\x71\x75\xf3\x71\x0c\x71\x55\x54\xf0\x18\x55\x30\xaa"
        "\x60\x54\xc1\xa8\x82\x91\xad\x00\x00\xcb\xf2\x86\x88",
        53);
    const std::string raw1(
        "\xf3\x48\xcd\xc9\xc9\x57\x08\xcf\x2f\xca\xcd\xc8\xcf\x49\x55\xf0\x08\x09\x09\xd0"
        "\x37\x52\xd0\x56\x70\x71\x75\xf3\x71\x0c\x71\x55\x54\xf0\x18\x55\x30\xaa\x60\x54"
        "\xc1\xa8\x82\x91\xad\x00\x00",
        47);

    InflateResult rg = decompress_gzip(gz1, 4096);
    CHECK(rg.ok && !rg.too_big && rg.body == expected1);

    InflateResult rz = decompress_deflate(zl1, 4096);
    CHECK(rz.ok && !rz.too_big && rz.body == expected1);

    InflateResult rr = decompress_deflate(raw1, 4096);
    CHECK(rr.ok && !rr.too_big && rr.body == expected1);
  }

  // 3. Dynamic Huffman (BTYPE=2) gzip, zlib, raw DEFLATE.
  {
    std::string expected_dyn;
    for (int rep = 0; rep < 3; ++rep) {
      for (int i = 0; i < 60; ++i) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "item-%03d:value=", i);
        expected_dyn += buf;
        expected_dyn.append(static_cast<std::size_t>(1 + (i % 5)),
                            static_cast<char>('A' + (i % 26)));
        expected_dyn.push_back(';');
      }
    }
    CHECK(expected_dyn.size() == 3420);

    const std::string gz_dyn(
        "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xed\xd4\xc1\x4e\xc2\x40\x14\x46\xe1\x27"
        "\x32\x29\x73\xef\xd0\x56\xe3\x02\xaa\x50\x05\x14\x8a\x50\x65\xe7\x82\x05\x89\xee"
        "\xd4\xe7\xb7\x8d\xf7\xcc\xcc\x33\x98\xb9\xcb\xb3\xfa\x93\x2f\x33\x97\xaf\xf3\xe7"
        "\x55\x51\x14\xd7\x3f\xef\x1f\xdf\xe7\xdb\xd9\xcd\xe5\x2f\x4c\x2c\xcc\xe7\x14\x67"
        "\xa5\x69\x1a\x92\x58\xba\x1b\x8e\xa6\xd6\xee\xc7\x23\x7a\x8b\x0b\xc2\xd4\xc2\x72"
        "\x49\x29\xad\xb4\x6d\x4b\xaa\x2c\x3d\x0c\x47\xab\xad\x3d\x8e\x67\x71\xc2\xfa\x15"
        "\x81\xf5\xeb\x35\x85\xf5\x9b\xcd\x86\xc4\xfa\xa7\xe1\x68\xac\x7f\x1e\x8f\xc8\xfa"
        "\x2d\x81\xf5\xbb\x1d\x85\xf5\x5d\xd7\x91\x58\xbf\x1f\x8e\xc6\xfa\x97\xf1\x2c\x3a"
        "\xd6\x1f\x08\xac\x3f\x1e\x29\xac\xef\xfb\x9e\xc4\xfa\xd7\xe1\x68\xac\x7f\x1b\x8f"
        "\xc8\xfa\x13\x81\xf5\x33\xb0\x5d\x19\xb0\xd1\x76\x55\xd4\x86\xdb\xd5\x09\x37\xde"
        "\xc2\x7a\xac\x85\xf5\x0b\xb0\xc5\x05\x6c\xb4\x45\xa2\x36\xdc\xa2\x09\x37\xde\xc2"
        "\x7a\xac\x85\xf5\x2b\xb0\xa5\x0c\xd8\x68\x4b\x15\xb5\xe1\x96\x3a\xe1\xc6\x5b\x59"
        "\x8f\xb5\xb2\x7e\x0b\xb6\xba\x80\x8d\xb6\x4a\xd4\x86\x5b\x35\xe1\xc6\x5b\x59\x8f"
        "\xb5\xb2\xfe\x00\xb6\x96\x01\x1b\x6d\xad\xa2\x36\xdc\x5a\x27\xdc\x78\x7b\xd6\x63"
        "\xed\x59\x7f\x02\xdb\xbb\x80\x8d\xb6\x97\xa8\x0d\xb7\xd7\x84\x1b\x6f\xcf\x7a\xac"
        "\xfd\x34\xbc\x6d\x4a\x19\xb0\xd1\xf6\x55\xd4\x86\xdb\xd7\x09\x77\x78\xde\xf9\xcf"
        "\xc9\x7f\x4e\xfe\x73\xf2\x9f\x93\xff\x9c\xfc\xe7\xe4\x3f\x27\xff\x39\xff\xee\xcf"
        "\xf9\x05\x9f\x23\xaa\x00\x5c\x0d\x00\x00",
        350);
    const std::string zl_dyn(
        "\x78\x9c\xed\xd4\x41\x4e\xc3\x30\x10\x46\xe1\x13\x21\xa5\x9e\x31\x49\x40\x2c\xda"
        "\x40\x1b\x68\x03\x6d\xa0\x0d\x74\xc7\xa2\x8b\x4a\xb0\x03\xce\x4f\x22\xe6\xd9\x3e"
        "\x03\xf2\x2c\xdf\xea\x97\x3e\xd9\xe7\xaf\xd3\xe7\x45\x51\x14\x57\x3f\xef\x1f\xdf"
        "\xa7\x9b\xf9\xf5\xf9\x2f\xcc\x2c\x2c\x16\x14\x67\xa5\x69\x1a\x92\x58\xba\x1d\x8f"
        "\xa6\xd6\xee\xa6\x23\x7a\x8b\x4b\xc2\xa5\x85\xd5\x8a\x52\x5a\x69\xdb\x96\x54\x59"
        "\xba\x1f\x8f\x56\x5b\x7b\x98\xce\xe2\x8c\xf5\x6b\x02\xeb\x37\x1b\x0a\xeb\xbb\xae"
        "\x23\xb1\xfe\x71\x3c\x1a\xeb\x9f\xa6\x23\xb2\x7e\x4b\x60\xfd\x6e\x47\x61\x7d\xdf"
        "\xf7\x24\xd6\x3f\x8f\x47\x63\xfd\xcb\x74\x16\x1d\xeb\xf7\x04\xd6\x1f\x0e\x14\xd6"
        "\x0f\xc3\x40\x62\xfd\xeb\x78\x34\xd6\xbf\x4d\x47\x64\xfd\x91\xc0\xfa\x39\xd8\xae"
        "\x0c\xd8\x68\xbb\x2a\x6a\xc3\xed\xea\x84\x1b\x6f\x61\x3d\xd6\xc2\xfa\x25\xd8\xe2"
        "\x02\x36\xda\x22\x51\x1b\x6e\xd1\x84\x1b\x6f\x61\x3d\xd6\xc2\xfa\x35\xd8\x52\x06"
        "\x6c\xb4\xa5\x8a\xda\x70\x4b\x9d\x70\xe3\xad\xac\xc7\x5a\x59\xbf\x05\x5b\x5d\xc0"
        "\x46\x5b\x25\x6a\xc3\xad\x9a\x70\xe3\xad\xac\xc7\x5a\x59\xbf\x07\x5b\xcb\x80\x8d"
        "\xb6\x56\x51\x1b\x6e\xad\x13\x6e\xbc\x3d\xeb\xb1\xf6\xac\x3f\x82\xed\x5d\xc0\x46"
        "\xdb\x4b\xd4\x86\xdb\x6b\xc2\x8d\xb7\x67\x3d\xd6\x9e\xf5\xe1\x61\xfb\x32\x60\xa3"
        "\xed\xab\xa8\x0d\xb7\xaf\x13\xee\xf0\xbc\xf3\x9f\x93\xff\x9c\xfc\xe7\xe4\x3f\x27"
        "\xff\x39\xf9\xcf\xc9\x7f\x4e\xfe\x73\xfe\xdd\x9f\xf3\x0b\x5f\x55\x53\x79",
        338);
    const std::string raw_dyn(
        "\xed\xd4\xc1\x4e\xc2\x40\x14\x46\xe1\x27\x32\x29\x73\xef\xd0\x56\xe3\x02\xaa\x50"
        "\x05\x14\x8a\x50\x65\xe7\x82\x05\x89\xee\xd4\xe7\xb7\x8d\xf7\xcc\xcc\x33\x98\xb9"
        "\xcb\xb3\xfa\x93\x2f\x33\x97\xaf\xf3\xe7\x55\x51\x14\xd7\x3f\xef\x1f\xdf\xe7\xdb"
        "\xd9\xcd\xe5\x2f\x4c\x2c\xcc\xe7\x14\x67\xa5\x69\x1a\x92\x58\xba\x1b\x8e\xa6\xd6"
        "\xee\xc7\x23\x7a\x8b\x0b\xc2\xd4\xc2\x72\x49\x29\xad\xb4\x6d\x4b\xaa\x2c\x3d\x0c"
        "\x47\xab\xad\x3d\x8e\x67\x71\xc2\xfa\x15\x81\xf5\xeb\x35\x85\xf5\x9b\xcd\x86\xc4"
        "\xfa\xa7\xe1\x68\xac\x7f\x1e\x8f\xc8\xfa\x2d\x81\xf5\xbb\x1d\x85\xf5\x5d\xd7\x91"
        "\x58\xbf\x1f\x8e\xc6\xfa\x97\xf1\x2c\x3a\xd6\x1f\x08\xac\x3f\x1e\x29\xac\xef\xfb"
        "\x9e\xc4\xfa\xd7\xe1\x68\xac\x7f\x1b\x8f\xc8\xfa\x13\x81\xf5\x33\xb0\x5d\x19\xb0"
        "\xd1\x76\x55\xd4\x86\xdb\xd5\x09\x37\xde\xc2\x7a\xac\x85\xf5\x0b\xb0\xc5\x05\x6c"
        "\xb4\x45\xa2\x36\xdc\xa2\x09\x37\xde\xc2\x7a\xac\x85\xf5\x2b\xb0\xa5\x0c\xd8\x68"
        "\x4b\x15\xb5\xe1\x96\x3a\xe1\xc6\x5b\x59\x8f\xb5\xb2\x7e\x0b\xb6\xba\x80\x8d\xb6"
        "\x4a\xd4\x86\x5b\x35\xe1\xc6\x5b\x59\x8f\xb5\xb2\xfe\x00\xb6\x96\x01\x1b\x6d\xad"
        "\xa2\x36\xdc\x5a\x27\xdc\x78\x7b\xd6\x63\xed\x59\x7f\x02\xdb\xbb\x80\x8d\xb6\x97"
        "\xa8\x0d\xb7\xd7\x84\x1b\x6f\xcf\x7a\xac\xfd\x34\xbc\x6d\x4a\x19\xb0\xd1\xf6\x55"
        "\xd4\x86\xdb\xd7\x09\x77\x78\xde\xf9\xcf\xc9\x7f\x4e\xfe\x73\xf2\x9f\x93\xff\x9c"
        "\xfc\xe7\xe4\x3f\x27\xff\x39\xff\xee\xcf\xf9\x05",
        332);

    InflateResult rg = decompress_gzip(gz_dyn, 3420);
    CHECK(rg.ok && !rg.too_big && rg.body == expected_dyn);

    InflateResult rz = decompress_deflate(zl_dyn, 3420);
    CHECK(rz.ok && !rz.too_big && rz.body == expected_dyn);

    InflateResult rr = decompress_deflate(raw_dyn, 3420);
    CHECK(rr.ok && !rr.too_big && rr.body == expected_dyn);

    // Exact cap vs cap-1 enforcement.
    InflateResult too_small = decompress_gzip(gz_dyn, 3419);
    CHECK(!too_small.ok && too_small.too_big && too_small.body.empty());
  }

  // 4. Zip bomb (>32 KiB sliding window back-reference compressed to 122 bytes).
  {
    std::string expected_35k;
    for (int i = 0; i < 2200; ++i) expected_35k += "ABCD1234efgh5678";

    const std::string gz_bomb(
        "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xed\xc7\xb9\x01\xc0\x10\x00\x00\xc0\x99"
        "\x84\xa0\xf5\xac\x22\xec\x3f\x41\xa6\xd0\xdd\x75\xd7\xfa\x98\xe1\x89\x69\x7d\xfb"
        "\xbc\xb9\xd4\xe6\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee"
        "\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee"
        "\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee"
        "\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\x7e\xf9\x3f\xfc"
        "\x0d\x93\x39\x80\x89\x00\x00",
        122);

    InflateResult ok_big = decompress_gzip(gz_bomb, 40000);
    CHECK(ok_big.ok && !ok_big.too_big && ok_big.body == expected_35k);

    InflateResult bomb = decompress_gzip(gz_bomb, 8192);
    CHECK(!bomb.ok && bomb.too_big && bomb.body.empty());
  }
}

void test_inflate_headers_and_errors() {
  // Gzip with FTEXT | FHCRC | FEXTRA | FNAME | FCOMMENT and concatenated member.
  std::string payload = "Hello flags!";
  std::string raw_def = make_stored_raw_deflate(payload);

  std::string hdr;
  hdr.push_back('\x1f');
  hdr.push_back('\x8b');
  hdr.push_back('\x08');
  hdr.push_back('\x1f');  // FTEXT(1)|FHCRC(2)|FEXTRA(4)|FNAME(8)|FCOMMENT(16)
  push_u32_le(hdr, 0x12345678u);  // MTIME
  hdr.push_back('\x02');          // XFL
  hdr.push_back('\x03');          // OS (Unix)
  push_u16_le(hdr, 4);            // XLEN
  hdr.append("EXTR");             // FEXTRA
  hdr.append("test.txt");         // FNAME
  hdr.push_back('\0');
  hdr.append("a comment");        // FCOMMENT
  hdr.push_back('\0');
  const std::uint16_t hcrc = static_cast<std::uint16_t>(crc32_ref(hdr) & 0xFFFFu);
  push_u16_le(hdr, hcrc);

  std::string gz_full = hdr + raw_def;
  push_u32_le(gz_full, crc32_ref(payload));
  push_u32_le(gz_full, static_cast<std::uint32_t>(payload.size()));

  // Concatenated second member.
  std::string payload2 = " Second!";
  std::string gz2_member("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", 10);
  gz2_member += make_stored_raw_deflate(payload2);
  push_u32_le(gz2_member, crc32_ref(payload2));
  push_u32_le(gz2_member, static_cast<std::uint32_t>(payload2.size()));

  InflateResult res = decompress_gzip(gz_full + gz2_member, 1024);
  CHECK(res.ok && res.body == "Hello flags! Second!");

  // Bad FHCRC.
  std::string bad_hcrc = gz_full;
  bad_hcrc[hdr.size() - 1] ^= 0x01;
  CHECK(!decompress_gzip(bad_hcrc, 1024).ok);

  // Bad trailer CRC32.
  std::string bad_crc = gz_full;
  bad_crc[gz_full.size() - 8] ^= 0xFF;
  CHECK(!decompress_gzip(bad_crc, 1024).ok);

  // Bad trailer ISIZE.
  std::string bad_isize = gz_full;
  bad_isize[gz_full.size() - 1] ^= 0x01;
  CHECK(!decompress_gzip(bad_isize, 1024).ok);

  // Reserved gzip flag bits.
  std::string bad_flg = gz2_member;
  bad_flg[3] = '\x20';
  CHECK(!decompress_gzip(bad_flg, 1024).ok);

  // Trailing garbage after gzip member.
  CHECK(!decompress_gzip(gz_full + "garbage", 1024).ok);

  // Empty output with max_output_bytes == 0 succeeds; non-empty fails with too_big.
  std::string gz_empty("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", 10);
  gz_empty += make_stored_raw_deflate("");
  push_u32_le(gz_empty, crc32_ref(""));
  push_u32_le(gz_empty, 0);
  InflateResult zero_ok = decompress_gzip(gz_empty, 0);
  CHECK(zero_ok.ok && !zero_ok.too_big && zero_ok.body.empty());

  InflateResult zero_big = decompress_gzip(gz_full, 0);
  CHECK(!zero_big.ok && zero_big.too_big);

  // Corrupt zlib Adler-32 & FDICT.
  std::string bad_adler = make_stored_zlib("abc");
  bad_adler.back() ^= 0x01;
  CHECK(!decompress_deflate(bad_adler, 1024).ok);

  std::string fdict_zlib("\x78\xbb\x00\x00\x00\x01", 6);  // 0x78bb % 31 == 0, FDICT=1
  CHECK(!decompress_deflate(fdict_zlib, 1024).ok);

  // Corrupt raw bitstreams: empty, BTYPE=3, bad stored NLEN, truncated, invalid back-reference.
  CHECK(!decompress_deflate("", 1024).ok);
  CHECK(!decompress_deflate("\x07", 1024).ok);  // BFINAL=1, BTYPE=3
  CHECK(!decompress_deflate(std::string("\x01\x03\x00\x00\x00" "abc", 8), 1024).ok);  // bad NLEN
  // Fixed Huffman symbol 257 (length 3, code 0000001 -> bits LSB: 1000000), dist 0 (5 bits 00000)
  // when output is empty -> invalid back-reference distance 1 > out.size() (0).
  CHECK(!decompress_deflate(std::string("\x03\x80\x00", 3), 1024).ok);
}

void test_hpack_rfc7541_vectors() {
  // RFC 7541 Appendix C.3 (without Huffman).
  {
    HpackDecoder dec(4096, 4096);
    wormhole::proxy::Headers hdrs;
    std::string err;

    // C.3.1
    CHECK(dec.decode_block(hex_to_bytes("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"),
                           hdrs, err));
    CHECK(hdrs.size() == 4);
    CHECK(hdrs[0].first == ":method" && hdrs[0].second == "GET");
    CHECK(hdrs[1].first == ":scheme" && hdrs[1].second == "http");
    CHECK(hdrs[2].first == ":path" && hdrs[2].second == "/");
    CHECK(hdrs[3].first == ":authority" && hdrs[3].second == "www.example.com");
    CHECK(dec.current_table_size() == 57);

    // C.3.2
    CHECK(dec.decode_block(hex_to_bytes("8286 84be 5808 6e6f 2d63 6163 6865"), hdrs, err));
    CHECK(hdrs.size() == 5);
    CHECK(hdrs[3].first == ":authority" && hdrs[3].second == "www.example.com");
    CHECK(hdrs[4].first == "cache-control" && hdrs[4].second == "no-cache");
    CHECK(dec.current_table_size() == 110);

    // C.3.3
    CHECK(dec.decode_block(
        hex_to_bytes("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65"),
        hdrs, err));
    CHECK(hdrs.size() == 5);
    CHECK(hdrs[2].first == ":path" && hdrs[2].second == "/index.html");
    CHECK(hdrs[4].first == "custom-key" && hdrs[4].second == "custom-value");
    CHECK(dec.current_table_size() == 164);
  }

  // RFC 7541 Appendix C.4 (with Huffman).
  {
    HpackDecoder dec(4096, 4096);
    wormhole::proxy::Headers hdrs;
    std::string err;

    // C.4.1
    CHECK(dec.decode_block(hex_to_bytes("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"),
                           hdrs, err));
    CHECK(hdrs.size() == 4 && hdrs[3].first == ":authority" &&
          hdrs[3].second == "www.example.com");
    CHECK(dec.current_table_size() == 57);

    // C.4.2
    CHECK(dec.decode_block(hex_to_bytes("8286 84be 5886 a8eb 1064 9cbf"), hdrs, err));
    CHECK(hdrs.size() == 5 && hdrs[4].first == "cache-control" && hdrs[4].second == "no-cache");
    CHECK(dec.current_table_size() == 110);

    // C.4.3
    CHECK(dec.decode_block(
        hex_to_bytes("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"),
        hdrs, err));
    CHECK(hdrs.size() == 5 && hdrs[4].first == "custom-key" &&
          hdrs[4].second == "custom-value");
    CHECK(dec.current_table_size() == 164);
  }

  // RFC 7541 Appendix C.6 (Response Examples with Huffman Coding and 256-byte table eviction).
  {
    HpackDecoder dec(256, 256);
    wormhole::proxy::Headers hdrs;
    std::string err;

    // C.6.1
    CHECK(dec.decode_block(
        hex_to_bytes("4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0"
                     "82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"),
        hdrs, err));
    CHECK(hdrs.size() == 4);
    CHECK(hdrs[0].first == ":status" && hdrs[0].second == "302");
    CHECK(hdrs[1].first == "cache-control" && hdrs[1].second == "private");
    CHECK(hdrs[2].first == "date" && hdrs[2].second == "Mon, 21 Oct 2013 20:13:21 GMT");
    CHECK(hdrs[3].first == "location" && hdrs[3].second == "https://www.example.com");
    CHECK(dec.current_table_size() == 222);

    // C.6.2
    CHECK(dec.decode_block(hex_to_bytes("4883 640e ffc1 c0bf"), hdrs, err));
    CHECK(hdrs.size() == 4);
    CHECK(hdrs[0].first == ":status" && hdrs[0].second == "307");
    CHECK(hdrs[1].first == "cache-control" && hdrs[1].second == "private");
    CHECK(hdrs[2].first == "date" && hdrs[2].second == "Mon, 21 Oct 2013 20:13:21 GMT");
    CHECK(hdrs[3].first == "location" && hdrs[3].second == "https://www.example.com");
    CHECK(dec.current_table_size() == 222);

    // C.6.3
    CHECK(dec.decode_block(
        hex_to_bytes("88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b"
                     "d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27"
                     "0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07"),
        hdrs, err));
    CHECK(hdrs.size() == 6);
    CHECK(hdrs[0].first == ":status" && hdrs[0].second == "200");
    CHECK(hdrs[1].first == "cache-control" && hdrs[1].second == "private");
    CHECK(hdrs[2].first == "date" && hdrs[2].second == "Mon, 21 Oct 2013 20:13:22 GMT");
    CHECK(hdrs[3].first == "location" && hdrs[3].second == "https://www.example.com");
    CHECK(hdrs[4].first == "content-encoding" && hdrs[4].second == "gzip");
    CHECK(hdrs[5].first == "set-cookie" &&
          hdrs[5].second == "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1");
    CHECK(dec.current_table_size() == 215);
  }

  // Dynamic table size update, eviction, self-referencing name copy, and error conditions.
  {
    HpackDecoder dec(4096, 4096);
    wormhole::proxy::Headers hdrs;
    std::string err;

    // Insert ("a", "1") -> size 34, then update max size to 0 (evicts), then back to 4096.
    CHECK(dec.decode_block(hex_to_bytes("4001 6101 31"), hdrs, err));
    CHECK(dec.current_table_size() == 34 && dec.dynamic_entry_count() == 1);
    CHECK(dec.decode_block(hex_to_bytes("203f e11f 82"), hdrs, err));  // 0, then 4096, then :method GET
    CHECK(dec.current_table_size() == 0 && dec.dynamic_entry_count() == 0);
    CHECK(dec.max_table_size() == 4096);

    // Dynamic table size update AFTER a header field must fail.
    CHECK(!dec.decode_block(hex_to_bytes("82 20"), hdrs, err));

    // Dynamic table size update exceeding SETTINGS limit (4096) must fail.
    CHECK(!dec.decode_block(hex_to_bytes("3f e2 1f"), hdrs, err));  // 4097

    // Huffman EOS / bad padding / overlong padding checks.
    std::string out;
    CHECK(!HpackDecoder::decode_huffman(hex_to_bytes("ffffffff"), out, err));  // EOS symbol
    CHECK(!HpackDecoder::decode_huffman(hex_to_bytes("ff"), out, err));        // 8 bits of 1s
    CHECK(!HpackDecoder::decode_huffman(hex_to_bytes("f1e3c2e5f23a6ba0ab90f4fe"), out, err));  // non-1 pad bit

    // Extended byte symbol 0x80 (code 0xfffe6, 20 bits) + 4 EOS pad bits (0xf) -> ff fe 6f.
    CHECK(HpackDecoder::decode_huffman(hex_to_bytes("fffe6f"), out, err));
    CHECK(out.size() == 1 && static_cast<unsigned char>(out[0]) == 0x80u);

    // Extended byte symbol 0xff (code 0x3ffffee, 26 bits) + 6 EOS pad bits (0x3f) -> ff ff fb bf.
    CHECK(HpackDecoder::decode_huffman(hex_to_bytes("fffffbbf"), out, err));
    CHECK(out.size() == 1 && static_cast<unsigned char>(out[0]) == 0xFFu);
  }
}

void test_fetch_h2_full_exchange() {
  // Server sends SETTINGS, PING, PRIORITY, WINDOW_UPDATE, 103 Early Hints,
  // 200 HEADERS + CONTINUATION, and 3 DATA frames (middle one PADDED).
  HpackDecoder srv_hpack_check;
  std::string server_wire;

  // 1. Server SETTINGS (SETTINGS_MAX_FRAME_SIZE = 16384)
  std::string srv_settings;
  srv_settings.push_back('\x00');
  srv_settings.push_back('\x05');
  push_u32_be(srv_settings, 16384);
  server_wire += make_frame(0x04, 0x00, 0, srv_settings);

  // 2. Server PING
  server_wire += make_frame(0x06, 0x00, 0, "PING1234");

  // 3. Server WINDOW_UPDATE & PRIORITY (ignored cleanly)
  std::string wu;
  push_u32_be(wu, 32768);
  server_wire += make_frame(0x08, 0x00, 0, wu);
  server_wire += make_frame(0x02, 0x00, 1, std::string(5, '\x00'));

  // 4. Server 103 Early Hints (END_HEADERS, no END_STREAM) -> skipped
  server_wire += make_frame(0x01, 0x04, 1,
                            hpack_encode_headers({{":status", "103"}, {"link", "</a.css>; rel=preload"}}));

  // 5. Server 200 HEADERS split into HEADERS + CONTINUATION
  std::string resp_block = hpack_encode_headers({
      {":status", "200"},
      {"content-type", "text/plain; charset=utf-8"},
      {"x-wormhole", "h2-ok"},
  });
  const std::size_t split = resp_block.size() / 2;
  server_wire += make_frame(0x01, 0x00, 1, std::string_view(resp_block).substr(0, split));
  server_wire += make_frame(0x09, 0x04, 1, std::string_view(resp_block).substr(split));

  // 6. Three DATA frames (second one PADDED, third has END_STREAM).
  server_wire += make_frame(0x00, 0x00, 1, "Hello ");
  std::string padded_data;
  padded_data.push_back('\x03');  // 3 bytes padding
  padded_data.append("HTTP/2 ");
  padded_data.append("PAD");
  server_wire += make_frame(0x00, 0x08, 1, padded_data);
  server_wire += make_frame(0x00, 0x01, 1, "World!");

  // Use tiny read chunks (3 bytes) to exercise partial-read handling!
  MockH2Stream stream(server_wire, 3);

  H2Request req;
  req.method = "POST";
  req.scheme = "https";
  req.authority = "example.com";
  req.path_and_query = "/submit?x=1";
  req.headers = {
      {"Host", "evil.example"},
      {"Connection", "keep-alive"},
      {"Keep-Alive", "timeout=5"},
      {"Proxy-Connection", "keep-alive"},
      {"Transfer-Encoding", "chunked"},
      {"Upgrade", "h2c"},
      {"Accept", "application/json"},
      {"X-Custom-Header", "Val"},
  };
  req.body = std::string(20000, 'Z');  // Forces 2 DATA frames (16384 + 3616)
  req.max_body = 1024;

  wormhole::proxy::UpstreamReply reply = fetch_h2(stream, req);
  CHECK(reply.error.empty());
  CHECK(!reply.too_big);
  CHECK(reply.status == 200);
  CHECK(reply.body == "Hello HTTP/2 World!");
  CHECK(reply.bytes_read == static_cast<std::int64_t>(reply.body.size()));
  CHECK(reply.headers.size() == 2);
  CHECK(reply.headers[0].first == "content-type" &&
        reply.headers[0].second == "text/plain; charset=utf-8");
  CHECK(reply.headers[1].first == "x-wormhole" && reply.headers[1].second == "h2-ok");

  // Inspect client wire output.
  const std::string& out = stream.outbound();
  const std::string_view preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  CHECK(out.size() > preface.size());
  CHECK(std::string_view(out).substr(0, preface.size()) == preface);

  std::vector<ParsedFrame> cframes;
  CHECK(parse_all_frames(std::string_view(out).substr(preface.size()), cframes));

  // Expect:
  // [0] client SETTINGS (4 settings = 24 bytes)
  // [1] connection WINDOW_UPDATE (15663105)
  // [2] stream 1 HEADERS
  // [3] stream 1 DATA (16384)
  // [4] stream 1 DATA (3616, END_STREAM)
  // [5] client SETTINGS ACK
  // [6] client PING ACK ("PING1234")
  // [7,8] WINDOW_UPDATE (0 & 1) for DATA frame 1 (6 bytes)
  // [9,10] WINDOW_UPDATE (0 & 1) for DATA frame 2 (1 + 7 + 3 = 11 bytes)
  CHECK(cframes.size() == 11);
  if (cframes.size() == 11) {
    CHECK(cframes[0].type == 0x04 && cframes[0].flags == 0x00 && cframes[0].stream_id == 0 &&
          cframes[0].payload.size() == 24);
    CHECK(cframes[1].type == 0x08 && cframes[1].stream_id == 0 &&
          cframes[1].payload == std::string("\x00\xef\x00\x01", 4));  // 15663105 == 0x00ef0001

    // Decode client HEADERS and check canonical order + stripped hop-by-hop headers.
    CHECK(cframes[2].type == 0x01 && cframes[2].flags == 0x04 && cframes[2].stream_id == 1);
    wormhole::proxy::Headers req_hdrs;
    std::string herr;
    CHECK(srv_hpack_check.decode_block(cframes[2].payload, req_hdrs, herr));
    CHECK(req_hdrs.size() == 7);
    CHECK(req_hdrs[0].first == ":method" && req_hdrs[0].second == "POST");
    CHECK(req_hdrs[1].first == ":authority" && req_hdrs[1].second == "example.com");
    CHECK(req_hdrs[2].first == ":scheme" && req_hdrs[2].second == "https");
    CHECK(req_hdrs[3].first == ":path" && req_hdrs[3].second == "/submit?x=1");
    CHECK(req_hdrs[4].first == "accept" && req_hdrs[4].second == "application/json");
    CHECK(req_hdrs[5].first == "x-custom-header" && req_hdrs[5].second == "Val");
    CHECK(req_hdrs[6].first == "content-length" && req_hdrs[6].second == "20000");

    // Chunked DATA frames.
    CHECK(cframes[3].type == 0x00 && cframes[3].flags == 0x00 && cframes[3].stream_id == 1 &&
          cframes[3].payload.size() == 16384);
    CHECK(cframes[4].type == 0x00 && cframes[4].flags == 0x01 && cframes[4].stream_id == 1 &&
          cframes[4].payload.size() == 3616);

    // SETTINGS ACK and PING ACK.
    CHECK(cframes[5].type == 0x04 && cframes[5].flags == 0x01 && cframes[5].payload.empty());
    CHECK(cframes[6].type == 0x06 && cframes[6].flags == 0x01 && cframes[6].payload == "PING1234");

    // WINDOW_UPDATEs for DATA frames 1 and 2.
    CHECK(cframes[7].type == 0x08 && cframes[7].stream_id == 0 &&
          cframes[7].payload == std::string("\x00\x00\x00\x06", 4));
    CHECK(cframes[8].type == 0x08 && cframes[8].stream_id == 1 &&
          cframes[8].payload == std::string("\x00\x00\x00\x06", 4));
    CHECK(cframes[9].type == 0x08 && cframes[9].stream_id == 0 &&
          cframes[9].payload == std::string("\x00\x00\x00\x0b", 4));
    CHECK(cframes[10].type == 0x08 && cframes[10].stream_id == 1 &&
          cframes[10].payload == std::string("\x00\x00\x00\x0b", 4));
  }
}

void test_fetch_h2_edge_cases() {
  // 1. max_body enforcement.
  {
    std::string srv;
    srv += make_frame(0x01, 0x04, 1, hpack_encode_headers({{":status", "200"}}));
    srv += make_frame(0x00, 0x00, 1, "12345");
    srv += make_frame(0x00, 0x01, 1, "67890");
    MockH2Stream stream(srv);
    H2Request req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.path_and_query = "/";
    req.max_body = 8;

    auto reply = fetch_h2(stream, req);
    CHECK(reply.too_big);
    CHECK(reply.body.empty());
    CHECK(reply.bytes_read == 10);
  }

  // 2. HEAD / 204 / 304 clean empty body.
  for (const char* code : {"204", "304"}) {
    std::string srv = make_frame(0x01, 0x05, 1, hpack_encode_headers({{":status", code}}));
    MockH2Stream stream(srv);
    H2Request req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.path_and_query = "/";
    auto reply = fetch_h2(stream, req);
    CHECK(reply.error.empty());
    CHECK(reply.status == std::stoi(code));
    CHECK(reply.body.empty() && reply.bytes_read == 0);
  }
  {
    std::string srv = make_frame(
        0x01, 0x05, 1, hpack_encode_headers({{":status", "200"}, {"content-length", "1234"}}));
    MockH2Stream stream(srv);
    H2Request req;
    req.method = "HEAD";
    req.scheme = "https";
    req.authority = "example.com";
    req.path_and_query = "/";
    auto reply = fetch_h2(stream, req);
    CHECK(reply.error.empty() && reply.status == 200);
    CHECK(reply.body.empty() && reply.bytes_read == 0);
  }

  // 3. RST_STREAM on stream 1.
  {
    std::string rst_payload;
    push_u32_be(rst_payload, 0x08);  // CANCEL
    std::string srv = make_frame(0x03, 0x00, 1, rst_payload);
    MockH2Stream stream(srv);
    H2Request req{"GET", "https", "example.com", "/", {}, "", -1};
    auto reply = fetch_h2(stream, req);
    CHECK(!reply.error.empty());
  }

  // 4. GOAWAY before stream 1 finishes.
  {
    std::string goaway;
    push_u32_be(goaway, 0);
    push_u32_be(goaway, 0x01);  // PROTOCOL_ERROR
    std::string srv = make_frame(0x07, 0x00, 0, goaway);
    MockH2Stream stream(srv);
    H2Request req{"GET", "https", "example.com", "/", {}, "", -1};
    auto reply = fetch_h2(stream, req);
    CHECK(!reply.error.empty());
  }
}

}  // namespace

int main() {
  test_inflate_stored_fixed_dynamic();
  test_inflate_headers_and_errors();
  test_hpack_rfc7541_vectors();
  test_fetch_h2_full_exchange();
  test_fetch_h2_edge_cases();
  if (g_failures == 0) {
    std::cout << "ALL h2_inflate_test CHECKS PASSED\n";
    return 0;
  }
  std::cerr << g_failures << " CHECK(S) FAILED\n";
  return 1;
}
