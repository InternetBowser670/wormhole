#include "x402/x402.hpp"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::x402 {
namespace {

constexpr std::size_t k_max_header_bytes = 65536;

// --- RAII wrappers for OpenSSL BIGNUM / EC_GROUP / EC_POINT ---
struct BnFree {
  void operator()(BIGNUM* p) const { BN_free(p); }
};
struct BnCtxFree {
  void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
struct EcGroupFree {
  void operator()(EC_GROUP* p) const { EC_GROUP_free(p); }
};
struct EcPointFree {
  void operator()(EC_POINT* p) const { EC_POINT_free(p); }
};

using BnPtr = std::unique_ptr<BIGNUM, BnFree>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxFree>;
using EcGroupPtr = std::unique_ptr<EC_GROUP, EcGroupFree>;
using EcPointPtr = std::unique_ptr<EC_POINT, EcPointFree>;

// --- Pure C++20 Keccak-256 (original Ethereum padding 0x01) ---
constexpr std::uint64_t rotl64(std::uint64_t x, unsigned n) noexcept {
  return (x << n) | (x >> (64u - n));
}

inline std::uint64_t load_le64(const std::uint8_t* p) noexcept {
  std::uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  if constexpr (std::endian::native == std::endian::big) {
    v = ((v & 0x00000000000000FFULL) << 56) | ((v & 0x000000000000FF00ULL) << 40) |
        ((v & 0x0000000000FF0000ULL) << 24) | ((v & 0x00000000FF000000ULL) << 8) |
        ((v & 0x000000FF00000000ULL) >> 8)  | ((v & 0x0000FF0000000000ULL) >> 24) |
        ((v & 0x00FF000000000000ULL) >> 40) | ((v & 0xFF00000000000000ULL) >> 56);
  }
  return v;
}

inline void store_le64(std::uint8_t* p, std::uint64_t v) noexcept {
  if constexpr (std::endian::native == std::endian::big) {
    v = ((v & 0x00000000000000FFULL) << 56) | ((v & 0x000000000000FF00ULL) << 40) |
        ((v & 0x0000000000FF0000ULL) << 24) | ((v & 0x00000000FF000000ULL) << 8) |
        ((v & 0x000000FF00000000ULL) >> 8)  | ((v & 0x0000FF0000000000ULL) >> 24) |
        ((v & 0x00FF000000000000ULL) >> 40) | ((v & 0xFF00000000000000ULL) >> 56);
  }
  std::memcpy(p, &v, sizeof(v));
}

void keccak_f1600(std::uint64_t st[25]) noexcept {
  static constexpr std::uint64_t rc[24] = {
      0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
      0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
      0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
      0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
      0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
      0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
  };

  std::uint64_t a0 = st[0],   a1 = st[1],   a2 = st[2],   a3 = st[3],   a4 = st[4];
  std::uint64_t a5 = st[5],   a6 = st[6],   a7 = st[7],   a8 = st[8],   a9 = st[9];
  std::uint64_t a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14];
  std::uint64_t a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18], a19 = st[19];
  std::uint64_t a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];

  for (int round = 0; round < 24; ++round) {
    const std::uint64_t c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
    const std::uint64_t c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
    const std::uint64_t c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
    const std::uint64_t c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
    const std::uint64_t c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;

    const std::uint64_t d0 = c4 ^ rotl64(c1, 1);
    const std::uint64_t d1 = c0 ^ rotl64(c2, 1);
    const std::uint64_t d2 = c1 ^ rotl64(c3, 1);
    const std::uint64_t d3 = c2 ^ rotl64(c4, 1);
    const std::uint64_t d4 = c3 ^ rotl64(c0, 1);

    const std::uint64_t b0  = a0 ^ d0;
    const std::uint64_t b1  = rotl64(a6  ^ d1, 44);
    const std::uint64_t b2  = rotl64(a12 ^ d2, 43);
    const std::uint64_t b3  = rotl64(a18 ^ d3, 21);
    const std::uint64_t b4  = rotl64(a24 ^ d4, 14);
    const std::uint64_t b5  = rotl64(a3  ^ d3, 28);
    const std::uint64_t b6  = rotl64(a9  ^ d4, 20);
    const std::uint64_t b7  = rotl64(a10 ^ d0, 3);
    const std::uint64_t b8  = rotl64(a16 ^ d1, 45);
    const std::uint64_t b9  = rotl64(a22 ^ d2, 61);
    const std::uint64_t b10 = rotl64(a1  ^ d1, 1);
    const std::uint64_t b11 = rotl64(a7  ^ d2, 6);
    const std::uint64_t b12 = rotl64(a13 ^ d3, 25);
    const std::uint64_t b13 = rotl64(a19 ^ d4, 8);
    const std::uint64_t b14 = rotl64(a20 ^ d0, 18);
    const std::uint64_t b15 = rotl64(a4  ^ d4, 27);
    const std::uint64_t b16 = rotl64(a5  ^ d0, 36);
    const std::uint64_t b17 = rotl64(a11 ^ d1, 10);
    const std::uint64_t b18 = rotl64(a17 ^ d2, 15);
    const std::uint64_t b19 = rotl64(a23 ^ d3, 56);
    const std::uint64_t b20 = rotl64(a2  ^ d2, 62);
    const std::uint64_t b21 = rotl64(a8  ^ d3, 55);
    const std::uint64_t b22 = rotl64(a14 ^ d4, 39);
    const std::uint64_t b23 = rotl64(a15 ^ d0, 41);
    const std::uint64_t b24 = rotl64(a21 ^ d1, 2);

    a0  = b0  ^ ((~b1)  & b2)  ^ rc[round];
    a1  = b1  ^ ((~b2)  & b3);
    a2  = b2  ^ ((~b3)  & b4);
    a3  = b3  ^ ((~b4)  & b0);
    a4  = b4  ^ ((~b0)  & b1);
    a5  = b5  ^ ((~b6)  & b7);
    a6  = b6  ^ ((~b7)  & b8);
    a7  = b7  ^ ((~b8)  & b9);
    a8  = b8  ^ ((~b9)  & b5);
    a9  = b9  ^ ((~b5)  & b6);
    a10 = b10 ^ ((~b11) & b12);
    a11 = b11 ^ ((~b12) & b13);
    a12 = b12 ^ ((~b13) & b14);
    a13 = b13 ^ ((~b14) & b10);
    a14 = b14 ^ ((~b10) & b11);
    a15 = b15 ^ ((~b16) & b17);
    a16 = b16 ^ ((~b17) & b18);
    a17 = b17 ^ ((~b18) & b19);
    a18 = b18 ^ ((~b19) & b15);
    a19 = b19 ^ ((~b15) & b16);
    a20 = b20 ^ ((~b21) & b22);
    a21 = b21 ^ ((~b22) & b23);
    a22 = b22 ^ ((~b23) & b24);
    a23 = b23 ^ ((~b24) & b20);
    a24 = b24 ^ ((~b20) & b21);
  }

  st[0] = a0;   st[1] = a1;   st[2] = a2;   st[3] = a3;   st[4] = a4;
  st[5] = a5;   st[6] = a6;   st[7] = a7;   st[8] = a8;   st[9] = a9;
  st[10] = a10; st[11] = a11; st[12] = a12; st[13] = a13; st[14] = a14;
  st[15] = a15; st[16] = a16; st[17] = a17; st[18] = a18; st[19] = a19;
  st[20] = a20; st[21] = a21; st[22] = a22; st[23] = a23; st[24] = a24;
}

struct Secp256k1Curve {
  EcGroupPtr group;
  BnPtr order;
  BnPtr half_order;
  Secp256k1Curve() {
    group.reset(EC_GROUP_new_by_curve_name(NID_secp256k1));
    if (!group) return;
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    EC_GROUP_precompute_mult(group.get(), nullptr);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    order.reset(BN_new());
    half_order.reset(BN_new());
    BnCtxPtr ctx(BN_CTX_new());
    if (!order || !half_order || !ctx ||
        EC_GROUP_get_order(group.get(), order.get(), ctx.get()) != 1 ||
        BN_rshift1(half_order.get(), order.get()) != 1) {
      group.reset();
      order.reset();
      half_order.reset();
    }
  }
};

const Secp256k1Curve* secp256k1_curve() {
  static const Secp256k1Curve k_curve;
  return k_curve.group ? &k_curve : nullptr;
}

BN_CTX* thread_bn_ctx() {
  thread_local BnCtxPtr ctx(BN_CTX_new());
  return ctx.get();
}

struct BnCtxScope {
  BN_CTX* ctx;
  explicit BnCtxScope(BN_CTX* c) : ctx(c) { BN_CTX_start(ctx); }
  ~BnCtxScope() { BN_CTX_end(ctx); }
  BnCtxScope(const BnCtxScope&) = delete;
  BnCtxScope& operator=(const BnCtxScope&) = delete;
};

std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

int hex_nibble(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool hex_decode_fixed(std::string_view hex, std::uint8_t* out, std::size_t expected_bytes) {
  if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
    hex.remove_prefix(2);
  } else {
    return false;
  }
  if (hex.size() != expected_bytes * 2) return false;
  for (std::size_t i = 0; i < expected_bytes; ++i) {
    const int hi = hex_nibble(hex[i * 2]);
    const int lo = hex_nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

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

std::string json_quote(std::string_view text) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 2);
  out.push_back('"');
  for (unsigned char ch : text) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(ch));
    } else if (ch == '\b') {
      out += "\\b";
    } else if (ch == '\f') {
      out += "\\f";
    } else if (ch == '\n') {
      out += "\\n";
    } else if (ch == '\r') {
      out += "\\r";
    } else if (ch == '\t') {
      out += "\\t";
    } else if (ch < 0x20u) {
      out += "\\u00";
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 0x0Fu]);
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  out.push_back('"');
  return out;
}

// --- Minimal strict RFC 8259 JSON parser ---
struct Json {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;
  std::vector<Json> array;
  std::vector<std::pair<std::string, Json>> object;

  const Json* find(std::string_view key) const {
    if (type != Type::Object) return nullptr;
    const Json* found = nullptr;
    for (const auto& item : object) {
      if (item.first == key) found = &item.second;
    }
    return found;
  }
};

class JsonParser {
 public:
  explicit JsonParser(std::string_view input) : in_(input) {}

  bool parse(Json& out) {
    skip_ws();
    if (!parse_value(out, 0)) return false;
    skip_ws();
    return pos_ == in_.size();
  }

 private:
  void skip_ws() {
    while (pos_ < in_.size()) {
      const char ch = in_[pos_];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') ++pos_;
      else break;
    }
  }

  static void append_utf8(std::uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4 > in_.size()) return false;
    out = 0;
    for (int i = 0; i < 4; ++i) {
      const int d = hex_nibble(in_[pos_++]);
      if (d < 0) return false;
      out = (out << 4) | static_cast<std::uint32_t>(d);
    }
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= in_.size() || in_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < in_.size()) {
      const unsigned char ch = static_cast<unsigned char>(in_[pos_++]);
      if (ch == '"') return true;
      if (ch < 0x20u) return false;
      if (ch != '\\') {
        out.push_back(static_cast<char>(ch));
        continue;
      }
      if (pos_ >= in_.size()) return false;
      const char esc = in_[pos_++];
      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          std::uint32_t cp = 0;
          if (!parse_hex4(cp)) return false;
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (pos_ + 2 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') return false;
            pos_ += 2;
            std::uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) return false;
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return false;
          }
          append_utf8(cp, out);
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool parse_number(std::string& out) {
    const std::size_t start = pos_;
    if (pos_ < in_.size() && in_[pos_] == '-') ++pos_;
    if (pos_ >= in_.size()) return false;
    if (in_[pos_] == '0') {
      ++pos_;
    } else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    } else {
      return false;
    }
    if (pos_ < in_.size() && in_[pos_] == '.') {
      ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    if (pos_ < in_.size() && (in_[pos_] == 'e' || in_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < in_.size() && (in_[pos_] == '+' || in_[pos_] == '-')) ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    out.assign(in_.substr(start, pos_ - start));
    return true;
  }

  bool parse_value(Json& out, int depth) {
    if (depth > 24) return false;
    skip_ws();
    if (pos_ >= in_.size()) return false;
    const char ch = in_[pos_];
    if (ch == '{') {
      out = Json{};
      out.type = Json::Type::Object;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == '}') {
        ++pos_;
        return true;
      }
      for (;;) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return false;
        skip_ws();
        if (pos_ >= in_.size() || in_[pos_] != ':') return false;
        ++pos_;
        Json val;
        if (!parse_value(val, depth + 1)) return false;
        out.object.emplace_back(std::move(key), std::move(val));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == '}') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '[') {
      out = Json{};
      out.type = Json::Type::Array;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == ']') {
        ++pos_;
        return true;
      }
      for (;;) {
        Json elem;
        if (!parse_value(elem, depth + 1)) return false;
        out.array.push_back(std::move(elem));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == ']') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '"') {
      out = Json{};
      out.type = Json::Type::String;
      return parse_string(out.text);
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
      out = Json{};
      out.type = Json::Type::Number;
      return parse_number(out.text);
    }
    if (in_.substr(pos_, 4) == "true") {
      pos_ += 4;
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = true;
      return true;
    }
    if (in_.substr(pos_, 5) == "false") {
      pos_ += 5;
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = false;
      return true;
    }
    if (in_.substr(pos_, 4) == "null") {
      pos_ += 4;
      out = Json{};
      out.type = Json::Type::Null;
      return true;
    }
    return false;
  }

  std::string_view in_;
  std::size_t pos_ = 0;
};

bool parse_u64_strict(std::string_view text, std::uint64_t& out) {
  if (text.empty()) return false;
  if (text.size() > 1 && text.front() == '0') return false;
  std::uint64_t val = 0;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    const std::uint64_t d = static_cast<std::uint64_t>(ch - '0');
    if (val > (std::numeric_limits<std::uint64_t>::max() - d) / 10ULL) return false;
    val = val * 10ULL + d;
  }
  out = val;
  return true;
}

bool parse_decimal_u256_be(std::string_view text, std::array<std::uint8_t, 32>& out) {
  out.fill(0);
  if (text.empty()) return false;
  if (text.size() > 1 && text.front() == '0') return false;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    std::uint32_t carry = static_cast<std::uint32_t>(ch - '0');
    for (int i = 31; i >= 0; --i) {
      const std::uint32_t cur = static_cast<std::uint32_t>(out[static_cast<std::size_t>(i)]) * 10u + carry;
      out[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(cur & 0xFFu);
      carry = cur >> 8;
    }
    if (carry != 0) return false;
  }
  return true;
}

void write_u64_u256_be(std::uint64_t val, std::uint8_t out[32]) {
  std::memset(out, 0, 24);
  for (int i = 0; i < 8; ++i) {
    out[24 + i] = static_cast<std::uint8_t>((val >> (56 - 8 * i)) & 0xFFu);
  }
}

bool parse_requirements_json(const Json& obj, PaymentRequirements& out, std::string& error) {
  if (obj.type != Json::Type::Object) {
    error = "payment requirements must be a JSON object";
    return false;
  }
  auto req_str = [&](std::string_view key, std::string& dest) -> bool {
    const Json* f = obj.find(key);
    if (f == nullptr || f->type != Json::Type::String || f->text.empty()) {
      error = "missing or invalid field '" + std::string(key) + "'";
      return false;
    }
    dest = f->text;
    return true;
  };
  if (!req_str("scheme", out.scheme)) return false;
  if (!req_str("network", out.network)) return false;
  if (!req_str("amount", out.amount)) return false;
  if (!req_str("asset", out.asset)) return false;
  if (!req_str("payTo", out.pay_to)) return false;

  if (const Json* timeout = obj.find("maxTimeoutSeconds"); timeout != nullptr && timeout->type == Json::Type::Number) {
    std::uint64_t v = 0;
    if (parse_u64_strict(timeout->text, v) && v <= 86400ULL) {
      out.max_timeout_seconds = static_cast<int>(v);
    }
  }
  if (const Json* extra = obj.find("extra"); extra != nullptr && extra->type == Json::Type::Object) {
    if (const Json* n = extra->find("name"); n != nullptr && n->type == Json::Type::String && !n->text.empty()) {
      out.extra_name = n->text;
    }
    if (const Json* v = extra->find("version"); v != nullptr && v->type == Json::Type::String && !v->text.empty()) {
      out.extra_version = v->text;
    }
    if (const Json* p = extra->find("plan"); p != nullptr && p->type == Json::Type::String && !p->text.empty()) {
      out.plan = p->text;
    }
    if (const Json* bpu = extra->find("bytesPerUnit"); bpu != nullptr && bpu->type == Json::Type::Number) {
      std::uint64_t v = 0;
      if (parse_u64_strict(bpu->text, v)) out.bytes_per_unit = v;
    }
    if (const Json* cb = extra->find("creditBytes"); cb != nullptr && cb->type == Json::Type::Number) {
      std::uint64_t v = 0;
      if (parse_u64_strict(cb->text, v)) out.credit_bytes = v;
    }
  }
  return true;
}

bool derive_address_from_point(const EC_GROUP* group, const EC_POINT* pub_point, BN_CTX* ctx, std::string& out_addr) {
  unsigned char uncompressed[65] = {};
  const std::size_t n = EC_POINT_point2oct(group, pub_point, POINT_CONVERSION_UNCOMPRESSED, uncompressed,
                                           sizeof uncompressed, ctx);
  if (n != 65 || uncompressed[0] != 0x04u) return false;
  const auto hash = keccak256(std::string_view(reinterpret_cast<const char*>(uncompressed + 1), 64));
  out_addr = hex_encode(hash.data() + 12, 20, true);
  return true;
}

}  // namespace

std::array<std::uint8_t, 32> keccak256(std::string_view data) {
  constexpr std::size_t k_rate = 136;
  std::uint64_t st[25]{};

  const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
  std::size_t len = data.size();
  while (len >= k_rate) {
    for (std::size_t i = 0; i < k_rate / 8; ++i) {
      st[i] ^= load_le64(bytes + i * 8);
    }
    keccak_f1600(st);
    bytes += k_rate;
    len -= k_rate;
  }

  std::uint8_t block[k_rate]{};
  if (len > 0) std::memcpy(block, bytes, len);
  block[len] ^= 0x01u;  // Original Keccak-256 domain separator (Ethereum)
  block[k_rate - 1] ^= 0x80u;
  for (std::size_t i = 0; i < k_rate / 8; ++i) {
    st[i] ^= load_le64(block + i * 8);
  }
  keccak_f1600(st);

  std::array<std::uint8_t, 32> out{};
  for (std::size_t i = 0; i < 4; ++i) {
    store_le64(out.data() + i * 8, st[i]);
  }
  return out;
}

std::string hex_encode(const std::uint8_t* data, std::size_t len, bool prefix_0x) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2 + (prefix_0x ? 2 : 0));
  if (prefix_0x) out += "0x";
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(hex[data[i] >> 4]);
    out.push_back(hex[data[i] & 0x0Fu]);
  }
  return out;
}

std::string normalize_hex_lower(std::string_view hex) {
  std::string out;
  out.reserve(hex.size());
  for (char ch : hex) {
    if (ch >= 'A' && ch <= 'F') out.push_back(static_cast<char>(ch - 'A' + 'a'));
    else if (ch == 'X') out.push_back('x');
    else out.push_back(ch);
  }
  return out;
}

bool parse_chain_id(std::string_view network, std::uint64_t& chain_id) {
  if (network.rfind("eip155:", 0) != 0) return false;
  const std::string_view digits = network.substr(7);
  if (!parse_u64_strict(digits, chain_id) || chain_id == 0) return false;
  return true;
}

bool is_valid_evm_address(std::string_view addr) {
  std::uint8_t raw[20];
  return hex_decode_fixed(addr, raw, sizeof raw);
}

bool is_valid_bytes32_hex(std::string_view hex) {
  std::uint8_t raw[32];
  return hex_decode_fixed(hex, raw, sizeof raw);
}

std::string make_nonce_key(std::string_view network, std::string_view asset, std::string_view nonce_hex) {
  std::string key;
  key.reserve(network.size() + asset.size() + nonce_hex.size() + 2);
  key += network;
  key.push_back(':');
  key += normalize_hex_lower(asset);
  key.push_back(':');
  key += normalize_hex_lower(nonce_hex);
  return key;
}

bool validate_billing_config(const BillingConfig& cfg, std::string& error) {
  error.clear();
  std::uint64_t chain_id = 0;
  if (!parse_chain_id(cfg.network, chain_id)) {
    error = "x402 network must be an eip155:<chainId> CAIP-2 identifier";
    return false;
  }
  if (!is_valid_evm_address(cfg.asset)) {
    error = "x402 asset must be a valid 20-byte 0x EVM address";
    return false;
  }
  if (!is_valid_evm_address(cfg.pay_to)) {
    error = "x402 payTo must be a valid 20-byte 0x EVM address";
    return false;
  }
  if (cfg.asset_name.empty() || cfg.asset_version.empty()) {
    error = "x402 asset name and version must be non-empty";
    return false;
  }
  if (cfg.max_timeout_seconds < 10 || cfg.max_timeout_seconds > 86400) {
    error = "x402 maxTimeoutSeconds must be in 10..86400";
    return false;
  }
  if (cfg.amount == 0 || cfg.bytes_per_unit == 0) {
    error = "x402 amount and bytesPerUnit must be positive integers";
    return false;
  }
  std::int64_t credit = 0;
  if (!compute_credit_bytes(cfg.amount, cfg.bytes_per_unit, credit)) {
    error = "x402 amount * bytesPerUnit overflows 64-bit byte balance";
    return false;
  }
  if (cfg.overage_amount == 0 || cfg.overage_bytes_per_unit == 0) {
    error = "x402 overageAmount and overageBytesPerUnit must be positive integers";
    return false;
  }
  if (!compute_credit_bytes(cfg.overage_amount, cfg.overage_bytes_per_unit, credit)) {
    error = "x402 overageAmount * overageBytesPerUnit overflows 64-bit byte balance";
    return false;
  }
  if (cfg.trial_duration_seconds < 0 || cfg.trial_bytes < 0) {
    error = "trial duration and byte limits must be non-negative";
    return false;
  }
  if (!cfg.facilitator_url.empty() &&
      cfg.facilitator_url.rfind("http://", 0) != 0 &&
      cfg.facilitator_url.rfind("https://", 0) != 0) {
    error = "x402 facilitator URL must start with http:// or https://";
    return false;
  }
  return true;
}

bool compute_credit_bytes(std::uint64_t amount, std::uint64_t bytes_per_unit, std::int64_t& out_bytes) {
  if (amount == 0 || bytes_per_unit == 0) return false;
  constexpr std::uint64_t k_max = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  if (amount > k_max / bytes_per_unit) return false;
  out_bytes = static_cast<std::int64_t>(amount * bytes_per_unit);
  return out_bytes > 0;
}

std::string base64_encode(std::string_view input) {
  static constexpr char k_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((input.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= input.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8) |
                            static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 2]));
    out.push_back(k_table[(v >> 18) & 0x3Fu]);
    out.push_back(k_table[(v >> 12) & 0x3Fu]);
    out.push_back(k_table[(v >> 6) & 0x3Fu]);
    out.push_back(k_table[v & 0x3Fu]);
    i += 3;
  }
  const std::size_t rem = input.size() - i;
  if (rem == 1) {
    const std::uint32_t v = static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16;
    out.push_back(k_table[(v >> 18) & 0x3Fu]);
    out.push_back(k_table[(v >> 12) & 0x3Fu]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    const std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8);
    out.push_back(k_table[(v >> 18) & 0x3Fu]);
    out.push_back(k_table[(v >> 12) & 0x3Fu]);
    out.push_back(k_table[(v >> 6) & 0x3Fu]);
    out.push_back('=');
  }
  return out;
}

bool base64_decode(std::string_view input, std::string& out) {
  out.clear();
  input = trim_ows(input);
  if (input.empty() || input.size() > k_max_header_bytes || (input.size() % 4) != 0) return false;

  auto decode_char = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };

  out.reserve((input.size() / 4) * 3);
  for (std::size_t i = 0; i < input.size(); i += 4) {
    const bool pad2 = input[i + 2] == '=';
    const bool pad3 = input[i + 3] == '=';
    if ((pad2 || pad3) && i + 4 != input.size()) return false;
    if (pad2 && !pad3) return false;
    const int a = decode_char(input[i]);
    const int b = decode_char(input[i + 1]);
    const int c = pad2 ? 0 : decode_char(input[i + 2]);
    const int d = pad3 ? 0 : decode_char(input[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0) return false;
    if (pad2 && (b & 0x0F) != 0) return false;
    if (pad3 && !pad2 && (c & 0x03) != 0) return false;
    const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18) | (static_cast<std::uint32_t>(b) << 12) |
                            (static_cast<std::uint32_t>(c) << 6) | static_cast<std::uint32_t>(d);
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    if (!pad2) out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    if (!pad3) out.push_back(static_cast<char>(v & 0xFFu));
  }
  return true;
}

std::string encode_payment_requirements_json(const PaymentRequirements& req) {
  std::string out = "{\"scheme\":";
  out += json_quote(req.scheme);
  out += ",\"network\":";
  out += json_quote(req.network);
  out += ",\"amount\":";
  out += json_quote(req.amount);
  out += ",\"asset\":";
  out += json_quote(req.asset);
  out += ",\"payTo\":";
  out += json_quote(req.pay_to);
  out += ",\"maxTimeoutSeconds\":";
  out += std::to_string(req.max_timeout_seconds);
  out += ",\"extra\":{\"name\":";
  out += json_quote(req.extra_name);
  out += ",\"version\":";
  out += json_quote(req.extra_version);
  if (!req.plan.empty()) {
    out += ",\"plan\":";
    out += json_quote(req.plan);
  }
  if (req.bytes_per_unit > 0) {
    out += ",\"bytesPerUnit\":";
    out += std::to_string(req.bytes_per_unit);
  }
  if (req.credit_bytes > 0) {
    out += ",\"creditBytes\":";
    out += std::to_string(req.credit_bytes);
  }
  out += "}}";
  return out;
}

std::string encode_payment_required_json(const PaymentRequired& req) {
  std::string out = "{\"x402Version\":";
  out += std::to_string(req.x402_version);
  if (!req.error.empty()) {
    out += ",\"error\":";
    out += json_quote(req.error);
  }
  if (!req.resource_url.empty()) {
    out += ",\"resource\":{\"url\":";
    out += json_quote(req.resource_url);
    out += ",\"description\":";
    out += json_quote(req.resource_description);
    out += ",\"mimeType\":";
    out += json_quote(req.resource_mime_type);
    out += "}";
  }
  out += ",\"accepts\":[";
  for (std::size_t i = 0; i < req.accepts.size(); ++i) {
    if (i > 0) out.push_back(',');
    out += encode_payment_requirements_json(req.accepts[i]);
  }
  out += "]}";
  return out;
}

std::string encode_payment_required_header(const PaymentRequired& req) {
  return base64_encode(encode_payment_required_json(req));
}

bool decode_payment_required_header(std::string_view header, PaymentRequired& out, std::string& error) {
  out = PaymentRequired{};
  std::string decoded;
  if (!base64_decode(header, decoded)) {
    error = "PAYMENT-REQUIRED header is not valid base64";
    return false;
  }
  Json root;
  JsonParser parser(decoded);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    error = "PAYMENT-REQUIRED payload is not a valid JSON object";
    return false;
  }
  const Json* ver = root.find("x402Version");
  std::uint64_t ver_num = 0;
  if (ver == nullptr || ver->type != Json::Type::Number || !parse_u64_strict(ver->text, ver_num)) {
    error = "PAYMENT-REQUIRED missing integer x402Version";
    return false;
  }
  out.x402_version = static_cast<int>(ver_num);
  if (const Json* err = root.find("error"); err != nullptr && err->type == Json::Type::String) {
    out.error = err->text;
  }
  if (const Json* res = root.find("resource"); res != nullptr && res->type == Json::Type::Object) {
    if (const Json* u = res->find("url"); u != nullptr && u->type == Json::Type::String) out.resource_url = u->text;
    if (const Json* d = res->find("description"); d != nullptr && d->type == Json::Type::String) {
      out.resource_description = d->text;
    }
    if (const Json* m = res->find("mimeType"); m != nullptr && m->type == Json::Type::String) {
      out.resource_mime_type = m->text;
    }
  }
  const Json* accepts = root.find("accepts");
  if (accepts == nullptr || accepts->type != Json::Type::Array || accepts->array.empty()) {
    error = "PAYMENT-REQUIRED accepts must be a non-empty array";
    return false;
  }
  out.accepts.clear();
  for (const Json& elem : accepts->array) {
    PaymentRequirements item;
    if (!parse_requirements_json(elem, item, error)) return false;
    out.accepts.push_back(std::move(item));
  }
  return true;
}

std::string encode_payment_payload_json(const PaymentPayload& payload) {
  std::string out = "{\"x402Version\":";
  out += std::to_string(payload.x402_version);
  out += ",\"accepted\":";
  out += encode_payment_requirements_json(payload.accepted);
  out += ",\"payload\":{\"signature\":";
  out += json_quote(payload.signature);
  out += ",\"authorization\":{\"from\":";
  out += json_quote(payload.authorization.from);
  out += ",\"to\":";
  out += json_quote(payload.authorization.to);
  out += ",\"value\":";
  out += json_quote(payload.authorization.value);
  out += ",\"validAfter\":";
  out += json_quote(payload.authorization.valid_after);
  out += ",\"validBefore\":";
  out += json_quote(payload.authorization.valid_before);
  out += ",\"nonce\":";
  out += json_quote(payload.authorization.nonce);
  out += "}}}";
  return out;
}

std::string encode_payment_payload_header(const PaymentPayload& payload) {
  return base64_encode(encode_payment_payload_json(payload));
}

bool decode_payment_payload_header(std::string_view header, PaymentPayload& out, std::string& error) {
  out = PaymentPayload{};
  std::string decoded;
  if (!base64_decode(header, decoded)) {
    error = "PAYMENT-SIGNATURE header is not valid base64";
    return false;
  }
  Json root;
  JsonParser parser(decoded);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    error = "PAYMENT-SIGNATURE must decode to a JSON object";
    return false;
  }
  const Json* ver = root.find("x402Version");
  std::uint64_t ver_num = 0;
  if (ver == nullptr || ver->type != Json::Type::Number || !parse_u64_strict(ver->text, ver_num)) {
    error = "PAYMENT-SIGNATURE missing integer x402Version";
    return false;
  }
  out.x402_version = static_cast<int>(ver_num);

  const Json* accepted = root.find("accepted");
  if (accepted == nullptr || !parse_requirements_json(*accepted, out.accepted, error)) {
    if (error.empty()) error = "PAYMENT-SIGNATURE missing accepted requirements";
    return false;
  }

  const Json* payload_obj = root.find("payload");
  if (payload_obj == nullptr || payload_obj->type != Json::Type::Object) {
    error = "PAYMENT-SIGNATURE missing payload object";
    return false;
  }
  const Json* sig = payload_obj->find("signature");
  if (sig == nullptr || sig->type != Json::Type::String || sig->text.empty()) {
    error = "PAYMENT-SIGNATURE missing signature";
    return false;
  }
  out.signature = sig->text;

  const Json* auth = payload_obj->find("authorization");
  if (auth == nullptr || auth->type != Json::Type::Object) {
    error = "PAYMENT-SIGNATURE missing authorization object";
    return false;
  }
  auto req_auth_str = [&](std::string_view key, std::string& dest) -> bool {
    const Json* f = auth->find(key);
    if (f == nullptr || f->type != Json::Type::String || f->text.empty()) {
      error = "PAYMENT-SIGNATURE authorization missing '" + std::string(key) + "'";
      return false;
    }
    dest = f->text;
    return true;
  };
  if (!req_auth_str("from", out.authorization.from)) return false;
  if (!req_auth_str("to", out.authorization.to)) return false;
  if (!req_auth_str("value", out.authorization.value)) return false;
  if (!req_auth_str("validAfter", out.authorization.valid_after)) return false;
  if (!req_auth_str("validBefore", out.authorization.valid_before)) return false;
  if (!req_auth_str("nonce", out.authorization.nonce)) return false;

  if (!is_valid_evm_address(out.authorization.from) || !is_valid_evm_address(out.authorization.to)) {
    error = "authorization from/to must be valid 20-byte 0x EVM addresses";
    return false;
  }
  if (!is_valid_bytes32_hex(out.authorization.nonce)) {
    error = "authorization nonce must be a 32-byte 0x hex string";
    return false;
  }
  std::array<std::uint8_t, 32> dummy{};
  if (!parse_decimal_u256_be(out.authorization.value, dummy) ||
      !parse_decimal_u256_be(out.authorization.valid_after, dummy) ||
      !parse_decimal_u256_be(out.authorization.valid_before, dummy)) {
    error = "authorization value/validAfter/validBefore must be unsigned decimal integers";
    return false;
  }
  return true;
}

std::string encode_payment_response_json(const PaymentResponse& res) {
  std::string out = "{\"success\":";
  out += res.success ? "true" : "false";
  out += ",\"transaction\":";
  out += json_quote(res.transaction);
  out += ",\"network\":";
  out += json_quote(res.network);
  if (!res.payer.empty()) {
    out += ",\"payer\":";
    out += json_quote(res.payer);
  }
  if (!res.error_reason.empty()) {
    out += ",\"errorReason\":";
    out += json_quote(res.error_reason);
  }
  out += "}";
  return out;
}

std::string encode_payment_response_header(const PaymentResponse& res) {
  return base64_encode(encode_payment_response_json(res));
}

bool decode_payment_response_header(std::string_view header, PaymentResponse& out, std::string& error) {
  out = PaymentResponse{};
  std::string decoded;
  if (!base64_decode(header, decoded)) {
    error = "PAYMENT-RESPONSE header is not valid base64";
    return false;
  }
  Json root;
  JsonParser parser(decoded);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    error = "PAYMENT-RESPONSE must decode to a JSON object";
    return false;
  }
  const Json* ok = root.find("success");
  if (ok == nullptr || ok->type != Json::Type::Bool) {
    error = "PAYMENT-RESPONSE missing boolean success";
    return false;
  }
  out.success = ok->boolean;
  if (const Json* tx = root.find("transaction"); tx != nullptr && tx->type == Json::Type::String) {
    out.transaction = tx->text;
  }
  if (const Json* net = root.find("network"); net != nullptr && net->type == Json::Type::String) {
    out.network = net->text;
  }
  if (const Json* payer = root.find("payer"); payer != nullptr && payer->type == Json::Type::String) {
    out.payer = payer->text;
  }
  if (const Json* err = root.find("errorReason"); err != nullptr && err->type == Json::Type::String) {
    out.error_reason = err->text;
  }
  return true;
}

bool build_quote(const BillingConfig& cfg, std::string_view resource_url, std::string_view plan,
                 std::uint64_t overage_gb, PaymentRequired& out, std::string& error) {
  out = PaymentRequired{};
  if (!validate_billing_config(cfg, error)) return false;

  PaymentRequirements req;
  req.scheme = "exact";
  req.network = cfg.network;
  req.asset = cfg.asset;
  req.pay_to = cfg.pay_to;
  req.max_timeout_seconds = cfg.max_timeout_seconds;
  req.extra_name = cfg.asset_name;
  req.extra_version = cfg.asset_version;

  std::uint64_t quote_amount = cfg.amount;
  std::uint64_t bpu = cfg.bytes_per_unit;
  if (plan.empty() || plan == "operator") {
    req.plan = "operator";
  } else if (plan == "overage") {
    if (overage_gb == 0 || overage_gb > 10000ULL) {
      error = "overage gigabytes must be in 1..10000";
      return false;
    }
    if (cfg.overage_amount > std::numeric_limits<std::uint64_t>::max() / overage_gb) {
      error = "overage amount overflow";
      return false;
    }
    quote_amount = cfg.overage_amount * overage_gb;
    bpu = cfg.overage_bytes_per_unit;
    req.plan = "overage";
  } else {
    error = "plan must be 'operator' or 'overage'";
    return false;
  }

  std::int64_t credit = 0;
  if (!compute_credit_bytes(quote_amount, bpu, credit)) {
    error = "quote credit bytes overflow";
    return false;
  }
  req.amount = std::to_string(quote_amount);
  req.bytes_per_unit = bpu;
  req.credit_bytes = static_cast<std::uint64_t>(credit);

  out.x402_version = 2;
  out.error = "Payment required";
  out.resource_url = std::string(resource_url);
  out.resource_description = req.plan == "overage" ? "Wormhole overage bandwidth top-up ($0.03/GB)"
                                                   : "Wormhole operator bandwidth invoice ($12 / 200 GB)";
  out.resource_mime_type = "application/json";
  out.accepts = {std::move(req)};
  return true;
}

bool compute_eip712_digest(const PaymentRequirements& req, const Authorization& auth,
                           std::array<std::uint8_t, 32>& out_digest, std::string& error) {
  std::uint64_t chain_id = 0;
  if (!parse_chain_id(req.network, chain_id)) {
    error = "invalid eip155 network";
    return false;
  }
  std::uint8_t verifying_contract[20]{};
  std::uint8_t from_bytes[20]{};
  std::uint8_t to_bytes[20]{};
  std::uint8_t nonce_bytes[32]{};
  if (!hex_decode_fixed(req.asset, verifying_contract, sizeof verifying_contract) ||
      !hex_decode_fixed(auth.from, from_bytes, sizeof from_bytes) ||
      !hex_decode_fixed(auth.to, to_bytes, sizeof to_bytes) ||
      !hex_decode_fixed(auth.nonce, nonce_bytes, sizeof nonce_bytes)) {
    error = "invalid address or nonce hex encoding";
    return false;
  }
  std::array<std::uint8_t, 32> value_be{};
  std::array<std::uint8_t, 32> valid_after_be{};
  std::array<std::uint8_t, 32> valid_before_be{};
  if (!parse_decimal_u256_be(auth.value, value_be) ||
      !parse_decimal_u256_be(auth.valid_after, valid_after_be) ||
      !parse_decimal_u256_be(auth.valid_before, valid_before_be)) {
    error = "invalid uint256 decimal encoding";
    return false;
  }

  // EIP-712 Domain Separator:
  // EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
  static const auto k_domain_typehash =
      keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
  const auto name_hash = keccak256(req.extra_name.empty() ? std::string_view("USDC") : std::string_view(req.extra_name));
  const auto version_hash =
      keccak256(req.extra_version.empty() ? std::string_view("2") : std::string_view(req.extra_version));

  std::uint8_t domain_buf[5 * 32]{};
  std::memcpy(domain_buf + 0, k_domain_typehash.data(), 32);
  std::memcpy(domain_buf + 32, name_hash.data(), 32);
  std::memcpy(domain_buf + 64, version_hash.data(), 32);
  write_u64_u256_be(chain_id, domain_buf + 96);
  std::memcpy(domain_buf + 128 + 12, verifying_contract, 20);
  const auto domain_separator = keccak256(std::string_view(reinterpret_cast<const char*>(domain_buf), sizeof domain_buf));

  // ERC-3009 TransferWithAuthorization struct hash:
  // TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)
  static const auto k_transfer_typehash = keccak256(
      "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");

  std::uint8_t struct_buf[7 * 32]{};
  std::memcpy(struct_buf + 0, k_transfer_typehash.data(), 32);
  std::memcpy(struct_buf + 32 + 12, from_bytes, 20);
  std::memcpy(struct_buf + 64 + 12, to_bytes, 20);
  std::memcpy(struct_buf + 96, value_be.data(), 32);
  std::memcpy(struct_buf + 128, valid_after_be.data(), 32);
  std::memcpy(struct_buf + 160, valid_before_be.data(), 32);
  std::memcpy(struct_buf + 192, nonce_bytes, 32);
  const auto struct_hash = keccak256(std::string_view(reinterpret_cast<const char*>(struct_buf), sizeof struct_buf));

  std::uint8_t final_buf[66]{};
  final_buf[0] = 0x19u;
  final_buf[1] = 0x01u;
  std::memcpy(final_buf + 2, domain_separator.data(), 32);
  std::memcpy(final_buf + 34, struct_hash.data(), 32);
  out_digest = keccak256(std::string_view(reinterpret_cast<const char*>(final_buf), sizeof final_buf));
  return true;
}

bool recover_signer_address(const std::array<std::uint8_t, 32>& digest, std::string_view signature_hex,
                            std::string& out_address, std::string& error) {
  out_address.clear();
  std::uint8_t sig[65]{};
  if (!hex_decode_fixed(signature_hex, sig, sizeof sig)) {
    error = "signature must be 65 bytes (0x + 130 hex characters)";
    return false;
  }
  const std::uint8_t v = sig[64];
  int recid = -1;
  if (v == 27u || v == 28u) recid = static_cast<int>(v - 27u);
  else if (v == 0u || v == 1u) recid = static_cast<int>(v);
  else {
    error = "signature recovery id v must be 27/28 (or 0/1)";
    return false;
  }

  const Secp256k1Curve* curve = secp256k1_curve();
  BN_CTX* ctx = thread_bn_ctx();
  if (curve == nullptr || ctx == nullptr) {
    error = "OpenSSL secp256k1 initialization failed";
    return false;
  }
  const EC_GROUP* group = curve->group.get();
  const BIGNUM* n = curve->order.get();
  const BIGNUM* half_n = curve->half_order.get();
  BnCtxScope bn_scope(ctx);

  BIGNUM* r = BN_CTX_get(ctx);
  BIGNUM* s = BN_CTX_get(ctx);
  BIGNUM* e = BN_CTX_get(ctx);
  BIGNUM* e_mod = BN_CTX_get(ctx);
  BIGNUM* neg_e = BN_CTX_get(ctx);
  BIGNUM* u1 = BN_CTX_get(ctx);
  BIGNUM* u2 = BN_CTX_get(ctx);
  BIGNUM* r_inv = BN_CTX_get(ctx);
  if (!r || !s || !e || !e_mod || !neg_e || !u1 || !u2 || !r_inv) {
    error = "OpenSSL BIGNUM allocation failed";
    return false;
  }
  if (BN_bin2bn(sig, 32, r) == nullptr || BN_bin2bn(sig + 32, 32, s) == nullptr ||
      BN_bin2bn(digest.data(), 32, e) == nullptr) {
    error = "OpenSSL BIGNUM conversion failed";
    return false;
  }
  // Enforce 1 <= r < n and EIP-2 canonical low-S: 1 <= s <= n/2.
  if (BN_is_zero(r) || BN_cmp(r, n) >= 0 || BN_is_zero(s) || BN_cmp(s, half_n) > 0) {
    error = "signature scalar r or s out of canonical range";
    return false;
  }

  EcPointPtr R(EC_POINT_new(group));
  EcPointPtr Q(EC_POINT_new(group));
  if (!R || !Q) {
    error = "OpenSSL EC_POINT allocation failed";
    return false;
  }
  if (EC_POINT_set_compressed_coordinates(group, R.get(), r, recid, ctx) != 1) {
    error = "signature point recovery failed";
    return false;
  }

  if (BN_mod_inverse(r_inv, r, n, ctx) == nullptr) {
    error = "OpenSSL modular inversion failed";
    return false;
  }
  if (BN_nnmod(e_mod, e, n, ctx) != 1) {
    error = "OpenSSL digest reduction failed";
    return false;
  }
  if (BN_is_zero(e_mod)) {
    BN_zero(neg_e);
  } else if (BN_sub(neg_e, n, e_mod) != 1) {
    error = "OpenSSL negation failed";
    return false;
  }
  if (BN_mod_mul(u1, neg_e, r_inv, n, ctx) != 1 ||
      BN_mod_mul(u2, s, r_inv, n, ctx) != 1) {
    error = "OpenSSL scalar multiplication prep failed";
    return false;
  }
  if (EC_POINT_mul(group, Q.get(), u1, R.get(), u2, ctx) != 1) {
    error = "ECDSA public key recovery failed";
    return false;
  }
  if (EC_POINT_is_at_infinity(group, Q.get()) != 0 ||
      EC_POINT_is_on_curve(group, Q.get(), ctx) != 1) {
    error = "recovered public key is invalid";
    return false;
  }
  if (!derive_address_from_point(group, Q.get(), ctx, out_address)) {
    error = "could not derive EVM address from recovered key";
    return false;
  }
  return true;
}

std::optional<DevSigner> dev_signer_from_private_key_hex(std::string_view hex) {
  DevSigner signer;
  if (!hex_decode_fixed(hex, signer.private_key.data(), signer.private_key.size())) return std::nullopt;

  const Secp256k1Curve* curve = secp256k1_curve();
  BN_CTX* ctx = thread_bn_ctx();
  if (curve == nullptr || ctx == nullptr) return std::nullopt;
  const EC_GROUP* group = curve->group.get();
  const BIGNUM* n = curve->order.get();
  BnCtxScope bn_scope(ctx);

  BIGNUM* priv = BN_CTX_get(ctx);
  if (!priv || BN_bin2bn(signer.private_key.data(), 32, priv) == nullptr) return std::nullopt;
  if (BN_is_zero(priv) || BN_cmp(priv, n) >= 0) return std::nullopt;

  EcPointPtr pub(EC_POINT_new(group));
  if (!pub || EC_POINT_mul(group, pub.get(), priv, nullptr, nullptr, ctx) != 1) return std::nullopt;
  if (!derive_address_from_point(group, pub.get(), ctx, signer.address)) return std::nullopt;
  return signer;
}

DevSigner generate_dev_signer() {
  for (int attempt = 0; attempt < 64; ++attempt) {
    std::array<std::uint8_t, 32> raw{};
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
      throw std::runtime_error("RAND_bytes failed generating dev signer");
    }
    const std::string hex = hex_encode(raw.data(), raw.size(), true);
    if (auto signer = dev_signer_from_private_key_hex(hex)) return *signer;
  }
  throw std::runtime_error("could not generate secp256k1 dev signer");
}

std::string generate_random_nonce() {
  std::array<std::uint8_t, 32> raw{};
  if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
    throw std::runtime_error("RAND_bytes failed generating nonce");
  }
  return hex_encode(raw.data(), raw.size(), true);
}

bool sign_eip712_authorization(const DevSigner& signer, const PaymentRequirements& req, const Authorization& auth,
                               std::string& out_signature_hex, std::string& error) {
  out_signature_hex.clear();
  std::array<std::uint8_t, 32> digest{};
  if (!compute_eip712_digest(req, auth, digest, error)) return false;

  const Secp256k1Curve* curve = secp256k1_curve();
  BN_CTX* ctx = thread_bn_ctx();
  if (curve == nullptr || ctx == nullptr) {
    error = "OpenSSL signing setup failed";
    return false;
  }
  const EC_GROUP* group = curve->group.get();
  const BIGNUM* n = curve->order.get();
  const BIGNUM* half_n = curve->half_order.get();
  BnCtxScope bn_scope(ctx);

  BIGNUM* priv = BN_CTX_get(ctx);
  BIGNUM* e = BN_CTX_get(ctx);
  BIGNUM* rx = BN_CTX_get(ctx);
  BIGNUM* ry = BN_CTX_get(ctx);
  BIGNUM* k = BN_CTX_get(ctx);
  BIGNUM* r = BN_CTX_get(ctx);
  BIGNUM* s = BN_CTX_get(ctx);
  BIGNUM* tmp = BN_CTX_get(ctx);
  BIGNUM* k_inv = BN_CTX_get(ctx);
  if (!priv || !e || !rx || !ry || !k || !r || !s || !tmp || !k_inv ||
      BN_bin2bn(signer.private_key.data(), 32, priv) == nullptr ||
      BN_bin2bn(digest.data(), 32, e) == nullptr) {
    error = "OpenSSL signing setup failed";
    return false;
  }
  if (BN_is_zero(priv) || BN_cmp(priv, n) >= 0) {
    error = "invalid signing private key";
    return false;
  }

  EcPointPtr R(EC_POINT_new(group));
  if (!R) {
    error = "OpenSSL signing allocation failed";
    return false;
  }

  for (int attempt = 0; attempt < 64; ++attempt) {
    std::uint8_t k_bytes[32]{};
    if (RAND_bytes(k_bytes, sizeof k_bytes) != 1) {
      error = "RAND_bytes failed";
      return false;
    }
    if (BN_bin2bn(k_bytes, sizeof k_bytes, k) == nullptr) return false;
    if (BN_is_zero(k) || BN_cmp(k, n) >= 0) continue;

    if (EC_POINT_mul(group, R.get(), k, nullptr, nullptr, ctx) != 1) continue;
    if (EC_POINT_get_affine_coordinates(group, R.get(), rx, ry, ctx) != 1) continue;
    if (BN_cmp(rx, n) >= 0) continue;  // Keep recid strictly 0 or 1.
    if (BN_copy(r, rx) == nullptr || BN_is_zero(r)) continue;

    int recid = BN_is_odd(ry) ? 1 : 0;
    if (BN_mod_inverse(k_inv, k, n, ctx) == nullptr) continue;

    if (BN_mod_mul(tmp, r, priv, n, ctx) != 1) continue;
    if (BN_mod_add(tmp, tmp, e, n, ctx) != 1) continue;
    if (BN_mod_mul(s, k_inv, tmp, n, ctx) != 1) continue;
    if (BN_is_zero(s)) continue;

    // EIP-2 low-S canonicalization.
    if (BN_cmp(s, half_n) > 0) {
      if (BN_sub(s, n, s) != 1) continue;
      recid ^= 1;
    }

    std::uint8_t sig[65]{};
    if (BN_bn2binpad(r, sig, 32) != 32 || BN_bn2binpad(s, sig + 32, 32) != 32) continue;
    sig[64] = static_cast<std::uint8_t>(27 + recid);
    out_signature_hex = hex_encode(sig, sizeof sig, true);
    return true;
  }

  error = "could not generate valid ECDSA signature";
  return false;
}

PaymentPayload build_signed_payload(const DevSigner& signer, const PaymentRequirements& req, std::int64_t now_epoch_sec,
                                    std::string_view nonce_hex) {
  PaymentPayload payload;
  payload.x402_version = 2;
  payload.accepted = req;
  payload.authorization.from = signer.address;
  payload.authorization.to = req.pay_to;
  payload.authorization.value = req.amount;
  const std::int64_t valid_after = now_epoch_sec > 60 ? now_epoch_sec - 60 : 0;
  const std::int64_t valid_before = now_epoch_sec + (req.max_timeout_seconds > 0 ? req.max_timeout_seconds : 300);
  payload.authorization.valid_after = std::to_string(valid_after);
  payload.authorization.valid_before = std::to_string(valid_before);
  payload.authorization.nonce = nonce_hex.empty() ? generate_random_nonce() : std::string(nonce_hex);

  std::string err;
  if (!sign_eip712_authorization(signer, req, payload.authorization, payload.signature, err)) {
    throw std::runtime_error("sign_eip712_authorization failed: " + err);
  }
  return payload;
}

const char* verify_error_code(VerifyError err) {
  switch (err) {
    case VerifyError::ok: return "OK";
    case VerifyError::malformed: return "MALFORMED_PAYMENT_PAYLOAD";
    case VerifyError::wrong_version: return "UNSUPPORTED_X402_VERSION";
    case VerifyError::wrong_scheme: return "UNSUPPORTED_PAYMENT_SCHEME";
    case VerifyError::wrong_network: return "PAYMENT_NETWORK_MISMATCH";
    case VerifyError::wrong_asset: return "PAYMENT_ASSET_MISMATCH";
    case VerifyError::wrong_payee: return "PAYMENT_PAYEE_MISMATCH";
    case VerifyError::wrong_amount: return "PAYMENT_AMOUNT_MISMATCH";
    case VerifyError::not_yet_valid: return "PAYMENT_NOT_YET_VALID";
    case VerifyError::expired: return "PAYMENT_EXPIRED";
    case VerifyError::bad_signature: return "INVALID_PAYMENT_SIGNATURE";
    case VerifyError::replayed_nonce: return "REPLAYED_PAYMENT_NONCE";
    case VerifyError::facilitator_rejected: return "FACILITATOR_VERIFICATION_FAILED";
    case VerifyError::settlement_failed: return "PAYMENT_SETTLEMENT_FAILED";
    case VerifyError::overflow: return "CREDIT_OVERFLOW";
    case VerifyError::unknown_embedder: return "EMBEDDER_NOT_FOUND";
  }
  return "PAYMENT_VERIFICATION_FAILED";
}

VerifyError validate_payload_against_quote(const PaymentPayload& payload, const PaymentRequirements& quote,
                                           std::int64_t now_epoch_sec, std::string& reason) {
  if (payload.x402_version != 2) {
    reason = "x402Version must be 2";
    return VerifyError::wrong_version;
  }
  if (payload.accepted.scheme != "exact" || payload.accepted.scheme != quote.scheme) {
    reason = "payment scheme must be exact";
    return VerifyError::wrong_scheme;
  }
  if (payload.accepted.network != quote.network) {
    reason = "payment network does not match quote";
    return VerifyError::wrong_network;
  }
  if (!ascii_iequal(payload.accepted.asset, quote.asset)) {
    reason = "payment asset does not match quote";
    return VerifyError::wrong_asset;
  }
  if (!ascii_iequal(payload.accepted.pay_to, quote.pay_to) ||
      !ascii_iequal(payload.authorization.to, quote.pay_to)) {
    reason = "payment payee does not match quote payTo";
    return VerifyError::wrong_payee;
  }
  if (payload.accepted.amount != quote.amount || payload.authorization.value != quote.amount) {
    reason = "payment amount does not match quote amount";
    return VerifyError::wrong_amount;
  }

  std::uint64_t valid_after = 0;
  std::uint64_t valid_before = 0;
  if (!parse_u64_strict(payload.authorization.valid_after, valid_after) ||
      !parse_u64_strict(payload.authorization.valid_before, valid_before)) {
    reason = "authorization validity timestamps are unreadable";
    return VerifyError::malformed;
  }
  const std::uint64_t now_u = now_epoch_sec < 0 ? 0ULL : static_cast<std::uint64_t>(now_epoch_sec);
  if (valid_after > now_u) {
    reason = "payment authorization is not yet valid";
    return VerifyError::not_yet_valid;
  }
  if (valid_before <= now_u) {
    reason = "payment authorization has expired";
    return VerifyError::expired;
  }
  return VerifyError::ok;
}

namespace {

struct CachedEip712Digest {
  bool valid = false;
  std::string network;
  std::string asset;
  std::string extra_name;
  std::string extra_version;
  std::string from;
  std::string to;
  std::string value;
  std::string valid_after;
  std::string valid_before;
  std::string nonce;
  std::array<std::uint8_t, 32> digest{};

  bool matches(const PaymentRequirements& req, const Authorization& auth) const {
    return valid && network == req.network && asset == req.asset && extra_name == req.extra_name &&
           extra_version == req.extra_version && from == auth.from && to == auth.to &&
           value == auth.value && valid_after == auth.valid_after &&
           valid_before == auth.valid_before && nonce == auth.nonce;
  }

  void store(const PaymentRequirements& req, const Authorization& auth,
             const std::array<std::uint8_t, 32>& d) {
    valid = true;
    network = req.network;
    asset = req.asset;
    extra_name = req.extra_name;
    extra_version = req.extra_version;
    from = auth.from;
    to = auth.to;
    value = auth.value;
    valid_after = auth.valid_after;
    valid_before = auth.valid_before;
    nonce = auth.nonce;
    digest = d;
  }
};

CachedEip712Digest& thread_last_digest() {
  thread_local CachedEip712Digest cache;
  return cache;
}

}  // namespace

FacilitatorVerifyResult InProcessDevFacilitator::verify(const PaymentPayload& payload, const PaymentRequirements& req,
                                                        std::int64_t now_epoch_sec) {
  FacilitatorVerifyResult out;
  const VerifyError quote_err = validate_payload_against_quote(payload, req, now_epoch_sec, out.reason);
  if (quote_err != VerifyError::ok) {
    out.valid = false;
    out.code = quote_err;
    return out;
  }

  std::array<std::uint8_t, 32> digest{};
  if (!compute_eip712_digest(req, payload.authorization, digest, out.reason)) {
    out.valid = false;
    out.code = VerifyError::bad_signature;
    return out;
  }
  thread_last_digest().store(req, payload.authorization, digest);

  std::string recovered;
  if (!recover_signer_address(digest, payload.signature, recovered, out.reason)) {
    out.valid = false;
    out.code = VerifyError::bad_signature;
    return out;
  }

  if (!ascii_iequal(recovered, payload.authorization.from)) {
    out.valid = false;
    out.code = VerifyError::bad_signature;
    out.reason = "recovered EIP-712 signer does not match authorization.from";
    return out;
  }

  out.valid = true;
  out.code = VerifyError::ok;
  out.payer = normalize_hex_lower(recovered);
  return out;
}

FacilitatorSettleResult InProcessDevFacilitator::settle(const PaymentPayload& payload, const PaymentRequirements& req) {
  FacilitatorSettleResult out;
  out.network = req.network;
  out.payer = normalize_hex_lower(payload.authorization.from);
  if (force_settle_fail_) {
    out.success = false;
    out.reason = "in-process facilitator configured to fail settlement";
    return out;
  }
  std::array<std::uint8_t, 32> digest{};
  auto& cache = thread_last_digest();
  if (cache.matches(req, payload.authorization)) {
    digest = cache.digest;
  } else {
    std::string err;
    if (!compute_eip712_digest(req, payload.authorization, digest, err)) {
      out.success = false;
      out.reason = "settlement digest failed: " + err;
      return out;
    }
  }
  std::string tx_preimage(reinterpret_cast<const char*>(digest.data()), digest.size());
  tx_preimage += normalize_hex_lower(payload.signature);
  const auto tx_hash = keccak256(tx_preimage);
  out.success = true;
  out.transaction = hex_encode(tx_hash.data(), tx_hash.size(), true);
  return out;
}

TopupResult process_topup(std::string_view embedder_id, std::string_view payment_signature_header,
                          const PaymentRequirements& quote, std::int64_t now_epoch_sec, Facilitator& facilitator,
                          NonceLedger& ledger) {
  TopupResult res;

  // 1. Decode PAYMENT-SIGNATURE header. Malformed base64/JSON or missing signature -> HTTP 400.
  PaymentPayload payload;
  std::string decode_err;
  if (!decode_payment_payload_header(payment_signature_header, payload, decode_err)) {
    res.http_status = 400;
    res.code = VerifyError::malformed;
    res.message = decode_err;
    return res;
  }

  // 2. Validate exact-scheme fields against quoted amount, payTo, network, asset, and validity window.
  std::string val_err;
  const VerifyError quote_err = validate_payload_against_quote(payload, quote, now_epoch_sec, val_err);
  if (quote_err != VerifyError::ok) {
    res.http_status = 402;
    res.code = quote_err;
    res.message = val_err;
    return res;
  }

  // 3. Compute credit = amount * bytesPerUnit.
  std::uint64_t amount_units = 0;
  std::int64_t credit_bytes = 0;
  if (!parse_u64_strict(quote.amount, amount_units) ||
      !compute_credit_bytes(amount_units, quote.bytes_per_unit, credit_bytes)) {
    res.http_status = 402;
    res.code = VerifyError::overflow;
    res.message = "quoted credit bytes overflow";
    return res;
  }

  const std::string nonce_key = make_nonce_key(quote.network, quote.asset, payload.authorization.nonce);

  // 4. Facilitator verify (real cryptographic EIP-712 + secp256k1 check or remote facilitator /verify).
  const FacilitatorVerifyResult ver = facilitator.verify(payload, quote, now_epoch_sec);
  if (!ver.valid) {
    res.http_status = 402;
    res.code = ver.code == VerifyError::ok ? VerifyError::facilitator_rejected : ver.code;
    res.message = ver.reason.empty() ? "payment signature verification failed" : ver.reason;
    return res;
  }
  const std::string payer = ver.payer.empty() ? normalize_hex_lower(payload.authorization.from) : ver.payer;

  // 5. Strict ordering: atomically reserve single-use nonce AND credit bytes BEFORE settling.
  const std::int64_t now_ns = now_epoch_sec * 1000000000LL;
  std::int64_t updated_balance = 0;
  const NonceReserveStatus reserve =
      ledger.reserve_and_credit(nonce_key, embedder_id, payer, quote.network, quote.amount, credit_bytes, now_ns,
                                updated_balance);
  if (reserve == NonceReserveStatus::replayed) {
    res.http_status = 402;
    res.code = VerifyError::replayed_nonce;
    res.message = "payment nonce has already been used";
    return res;
  }
  if (reserve == NonceReserveStatus::unknown_embedder) {
    res.http_status = 404;
    res.code = VerifyError::unknown_embedder;
    res.message = "embedder account does not exist";
    return res;
  }
  if (reserve == NonceReserveStatus::overflow) {
    res.http_status = 402;
    res.code = VerifyError::overflow;
    res.message = "embedder balance would overflow";
    return res;
  }

  // 7. Settle payment. If settlement fails, atomically roll back the credited bytes and return HTTP 402.
  const FacilitatorSettleResult settle = facilitator.settle(payload, quote);
  if (!settle.success) {
    ledger.rollback_credit(nonce_key, embedder_id, credit_bytes);
    res.http_status = 402;
    res.code = VerifyError::settlement_failed;
    res.message = settle.reason.empty() ? "payment settlement failed" : settle.reason;
    return res;
  }

  // 8. Finalize settled nonce record and return HTTP 200 with PAYMENT-RESPONSE.
  ledger.mark_settled(nonce_key, settle.transaction);
  res.http_status = 200;
  res.code = VerifyError::ok;
  res.credited_bytes = credit_bytes;
  res.new_balance = updated_balance;
  res.payment_response.success = true;
  res.payment_response.transaction = settle.transaction;
  res.payment_response.network = settle.network.empty() ? quote.network : settle.network;
  res.payment_response.payer = settle.payer.empty() ? payer : settle.payer;
  return res;
}

}  // namespace wormhole::x402
