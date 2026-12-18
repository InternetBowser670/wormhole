#include "auth.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace wormhole::auth {
namespace {

constexpr std::size_t k_max_jwt = 16384;
constexpr std::size_t k_max_jwks = 1024 * 1024;
constexpr std::string_view k_google_issuer = "https://accounts.google.com";

struct Json {
  enum class Type { null, boolean, number, string, array, object };
  Type type = Type::null;
  bool boolean = false;
  std::string text;
  std::vector<Json> array;
  std::vector<std::pair<std::string, Json>> fields;

  const Json* find(std::string_view key) const {
    if (type != Type::object) return nullptr;
    for (const auto& field : fields) {
      if (field.first == key) return &field.second;
    }
    return nullptr;
  }
};

class Parser {
 public:
  explicit Parser(std::string_view input) : input_(input) {}

  bool parse(Json& out) {
    if (!parse_value(out, 0)) return false;
    skip_ws();
    return pos_ == input_.size();
  }

 private:
  std::string_view input_;
  std::size_t pos_ = 0;

  void skip_ws() {
    while (pos_ < input_.size()) {
      const unsigned char ch = static_cast<unsigned char>(input_[pos_]);
      if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') break;
      ++pos_;
    }
  }

  bool parse_value(Json& out, int depth) {
    if (depth > 64) return false;
    skip_ws();
    if (pos_ >= input_.size()) return false;
    const char ch = input_[pos_];
    if (ch == '{') return parse_object(out, depth);
    if (ch == '[') return parse_array(out, depth);
    if (ch == '"') return parse_string(out);
    if (ch == 't') return parse_lit(out, "true", Json::Type::boolean, true);
    if (ch == 'f') return parse_lit(out, "false", Json::Type::boolean, false);
    if (ch == 'n') return parse_lit(out, "null", Json::Type::null, false);
    if (ch == '-' || (ch >= '0' && ch <= '9')) return parse_number(out);
    return false;
  }

  bool parse_lit(Json& out, std::string_view lit, Json::Type type, bool boolean) {
    if (input_.substr(pos_, lit.size()) != lit) return false;
    pos_ += lit.size();
    out = Json{};
    out.type = type;
    out.boolean = boolean;
    return true;
  }

  bool parse_object(Json& out, int depth) {
    ++pos_;
    out = Json{};
    out.type = Json::Type::object;
    skip_ws();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      Json key;
      if (!parse_string(key)) return false;
      skip_ws();
      if (pos_ >= input_.size() || input_[pos_] != ':') return false;
      ++pos_;
      Json value;
      if (!parse_value(value, depth + 1)) return false;
      out.fields.emplace_back(std::move(key.text), std::move(value));
      skip_ws();
      if (pos_ >= input_.size()) return false;
      if (input_[pos_] == ',') {
        ++pos_;
        skip_ws();
        continue;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return false;
    }
    return false;
  }

  bool parse_array(Json& out, int depth) {
    ++pos_;
    out = Json{};
    out.type = Json::Type::array;
    skip_ws();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      Json value;
      if (!parse_value(value, depth + 1)) return false;
      out.array.push_back(std::move(value));
      skip_ws();
      if (pos_ >= input_.size()) return false;
      if (input_[pos_] == ',') {
        ++pos_;
        skip_ws();
        continue;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      return false;
    }
    return false;
  }

  bool parse_string(Json& out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') return false;
    ++pos_;
    std::string text;
    while (pos_ < input_.size()) {
      const unsigned char ch = static_cast<unsigned char>(input_[pos_]);
      if (ch == '"') {
        ++pos_;
        out = Json{};
        out.type = Json::Type::string;
        out.text = std::move(text);
        return true;
      }
      if (ch < 0x20) return false;
      if (ch != '\\') {
        text.push_back(static_cast<char>(ch));
        ++pos_;
        continue;
      }
      ++pos_;
      if (pos_ >= input_.size()) return false;
      const char esc = input_[pos_++];
      if (esc == '"' || esc == '\\' || esc == '/') {
        text.push_back(esc);
      } else if (esc == 'b') {
        text.push_back('\b');
      } else if (esc == 'f') {
        text.push_back('\f');
      } else if (esc == 'n') {
        text.push_back('\n');
      } else if (esc == 'r') {
        text.push_back('\r');
      } else if (esc == 't') {
        text.push_back('\t');
      } else if (esc == 'u') {
        if (!append_u_escape(text)) return false;
      } else {
        return false;
      }
    }
    return false;
  }

  static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  }

  bool read_hex4(char32_t& cp) {
    if (pos_ + 4 > input_.size()) return false;
    char32_t value = 0;
    for (int i = 0; i < 4; ++i) {
      const int nibble = hex_nibble(input_[pos_ + static_cast<std::size_t>(i)]);
      if (nibble < 0) return false;
      value = (value << 4) | static_cast<char32_t>(nibble);
    }
    pos_ += 4;
    cp = value;
    return true;
  }

  static bool append_utf8(std::string& out, char32_t cp) {
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    if (cp <= 0x7F) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    return true;
  }

  bool append_u_escape(std::string& out) {
    char32_t cp = 0;
    if (!read_hex4(cp)) return false;
    if (cp >= 0xDC00 && cp <= 0xDFFF) return false;
    if (cp >= 0xD800 && cp <= 0xDBFF) {
      if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') return false;
      pos_ += 2;
      char32_t low = 0;
      if (!read_hex4(low) || low < 0xDC00 || low > 0xDFFF) return false;
      cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
    }
    return append_utf8(out, cp);
  }

  bool parse_number(Json& out) {
    const std::size_t start = pos_;
    if (input_[pos_] == '-') {
      ++pos_;
      if (pos_ >= input_.size()) return false;
    }
    if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') return false;
    if (input_[pos_] == '0') {
      ++pos_;
    } else {
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    }
    if (pos_ < input_.size() && input_[pos_] == '.') {
      ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') return false;
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') return false;
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    }
    out = Json{};
    out.type = Json::Type::number;
    out.text = std::string(input_.substr(start, pos_ - start));
    return true;
  }
};

bool parse_json(std::string_view text, Json& out) {
  Parser parser(text);
  return parser.parse(out);
}

constexpr std::array<std::int8_t, 256> make_b64url_lut() {
  std::array<std::int8_t, 256> t{};
  t.fill(-1);
  for (int i = 'A'; i <= 'Z'; ++i) t[static_cast<std::size_t>(i)] = static_cast<std::int8_t>(i - 'A');
  for (int i = 'a'; i <= 'z'; ++i) t[static_cast<std::size_t>(i)] = static_cast<std::int8_t>(i - 'a' + 26);
  for (int i = '0'; i <= '9'; ++i) t[static_cast<std::size_t>(i)] = static_cast<std::int8_t>(i - '0' + 52);
  t[static_cast<std::size_t>('-')] = 62;
  t[static_cast<std::size_t>('_')] = 63;
  return t;
}

constexpr auto kB64UrlLut = make_b64url_lut();

std::optional<std::string> base64url_decode(std::string_view in) {
  std::size_t len = in.size();
  if (len > 0 && in[len - 1] == '=') {
    --len;
    if (len > 0 && in[len - 1] == '=') --len;
  }
  const std::size_t rem = len % 4;
  if (rem == 1) return std::nullopt;

  std::string out;
  out.reserve((len / 4) * 3 + (rem == 0 ? 0 : rem - 1));
  std::size_t i = 0;
  while (i + 4 <= len) {
    const int a = kB64UrlLut[static_cast<unsigned char>(in[i])];
    const int b = kB64UrlLut[static_cast<unsigned char>(in[i + 1])];
    const int c = kB64UrlLut[static_cast<unsigned char>(in[i + 2])];
    const int d = kB64UrlLut[static_cast<unsigned char>(in[i + 3])];
    if ((a | b | c | d) < 0) return std::nullopt;
    const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18) | (static_cast<std::uint32_t>(b) << 12) |
                            (static_cast<std::uint32_t>(c) << 6) | static_cast<std::uint32_t>(d);
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
    i += 4;
  }
  if (rem == 2) {
    const int a = kB64UrlLut[static_cast<unsigned char>(in[i])];
    const int b = kB64UrlLut[static_cast<unsigned char>(in[i + 1])];
    if ((a | b) < 0 || (b & 0x0F) != 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
  } else if (rem == 3) {
    const int a = kB64UrlLut[static_cast<unsigned char>(in[i])];
    const int b = kB64UrlLut[static_cast<unsigned char>(in[i + 1])];
    const int c = kB64UrlLut[static_cast<unsigned char>(in[i + 2])];
    if ((a | b | c) < 0 || (c & 0x03) != 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
    out.push_back(static_cast<char>(((b & 0x0F) << 4) | (c >> 2)));
  }
  return out;
}

std::string base64url_encode(const unsigned char* data, std::size_t len) {
  static constexpr char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve((len + 2) / 3 * 4);
  std::size_t i = 0;
  while (i + 3 <= len) {
    const std::uint32_t n = (std::uint32_t(data[i]) << 16) | (std::uint32_t(data[i + 1]) << 8) | std::uint32_t(data[i + 2]);
    out.push_back(table[(n >> 18) & 63]);
    out.push_back(table[(n >> 12) & 63]);
    out.push_back(table[(n >> 6) & 63]);
    out.push_back(table[n & 63]);
    i += 3;
  }
  if (i < len) {
    std::uint32_t n = std::uint32_t(data[i]) << 16;
    if (i + 1 < len) n |= std::uint32_t(data[i + 1]) << 8;
    out.push_back(table[(n >> 18) & 63]);
    out.push_back(table[(n >> 12) & 63]);
    if (i + 1 < len) out.push_back(table[(n >> 6) & 63]);
  }
  return out;
}

std::string random_token() {
  unsigned char bytes[32];
  if (RAND_bytes(bytes, static_cast<int>(sizeof bytes)) != 1) {
    throw std::runtime_error("random bytes failed");
  }
  return base64url_encode(bytes, sizeof bytes);
}

std::string percent_encode(std::string_view text) {
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(text.size());
  for (unsigned char ch : text) {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
        ch == '.' || ch == '~') {
      out.push_back(static_cast<char>(ch));
    } else {
      out.push_back('%');
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 0x0F]);
    }
  }
  return out;
}

struct BnFree {
  void operator()(BIGNUM* p) const { BN_free(p); }
};
struct ParamBldFree {
  void operator()(OSSL_PARAM_BLD* p) const { OSSL_PARAM_BLD_free(p); }
};
struct ParamFree {
  void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};
struct PkeyCtxFree {
  void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
struct PkeyFree {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct MdCtxFree {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};

using PKeyPtr = std::shared_ptr<EVP_PKEY>;

struct JwksKeyEntry {
  std::array<std::uint8_t, 32> jwks_hash{};
  std::string kid;
  std::vector<PKeyPtr> pkeys;
  std::uint64_t stamp = 0;
};

class JwksKeyCache {
 public:
  bool lookup(const std::array<std::uint8_t, 32>& jwks_hash, std::string_view kid,
              std::vector<PKeyPtr>& out) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& entry : entries_) {
      if (entry.jwks_hash == jwks_hash && entry.kid == kid) {
        entry.stamp = ++clock_;
        out = entry.pkeys;
        return true;
      }
    }
    return false;
  }

  void insert(const std::array<std::uint8_t, 32>& jwks_hash, std::string_view kid,
              std::vector<PKeyPtr> pkeys) {
    if (pkeys.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& entry : entries_) {
      if (entry.jwks_hash == jwks_hash && entry.kid == kid) {
        entry.pkeys = std::move(pkeys);
        entry.stamp = ++clock_;
        return;
      }
    }
    if (entries_.size() >= kMaxEntries) {
      auto oldest = entries_.begin();
      for (auto it = entries_.begin() + 1; it != entries_.end(); ++it) {
        if (it->stamp < oldest->stamp) oldest = it;
      }
      entries_.erase(oldest);
    }
    entries_.push_back(JwksKeyEntry{jwks_hash, std::string(kid), std::move(pkeys), ++clock_});
  }

 private:
  static constexpr std::size_t kMaxEntries = 64;
  std::mutex mu_;
  std::vector<JwksKeyEntry> entries_;
  std::uint64_t clock_ = 0;
};

JwksKeyCache& jwks_key_cache() {
  static JwksKeyCache cache;
  return cache;
}

bool sha256_bytes(std::string_view data, std::array<std::uint8_t, 32>& out) {
  unsigned int out_len = 0;
  return EVP_Digest(data.data(), data.size(), out.data(), &out_len, EVP_sha256(), nullptr) == 1 &&
         out_len == out.size();
}

PKeyPtr rsa_public_from(std::string_view n_bytes, std::string_view e_bytes) {
  if (n_bytes.empty() || e_bytes.empty()) return nullptr;
  if (n_bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
      e_bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return nullptr;
  }
  std::unique_ptr<BIGNUM, BnFree> n(
      BN_bin2bn(reinterpret_cast<const unsigned char*>(n_bytes.data()), static_cast<int>(n_bytes.size()), nullptr));
  std::unique_ptr<BIGNUM, BnFree> e(
      BN_bin2bn(reinterpret_cast<const unsigned char*>(e_bytes.data()), static_cast<int>(e_bytes.size()), nullptr));
  if (!n || !e) return nullptr;
  std::unique_ptr<OSSL_PARAM_BLD, ParamBldFree> bld(OSSL_PARAM_BLD_new());
  if (!bld) return nullptr;
  if (OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) != 1) return nullptr;
  if (OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) != 1) return nullptr;
  std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld.get()));
  if (!params) return nullptr;
  n.reset();
  e.reset();
  std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
  if (!ctx) return nullptr;
  if (EVP_PKEY_fromdata_init(ctx.get()) != 1) return nullptr;
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
    EVP_PKEY_free(raw);
    return nullptr;
  }
  return PKeyPtr(raw, PkeyFree{});
}

bool rs256_verify(EVP_PKEY* key, std::string_view signing_input, std::string_view signature) {
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  if (!ctx) return false;
  if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1) return false;
  if (EVP_DigestVerifyUpdate(ctx.get(), signing_input.data(), signing_input.size()) != 1) return false;
  const int rc = EVP_DigestVerifyFinal(ctx.get(), reinterpret_cast<const unsigned char*>(signature.data()),
                                       signature.size());
  return rc == 1;
}

VerifyResult malformed_result() {
  VerifyResult result;
  result.code = Code::malformed;
  return result;
}

VerifyResult signature_result() {
  VerifyResult result;
  result.code = Code::bad_signature;
  return result;
}

// Integer JSON numbers compare exactly. Other JSON numbers use double, which is exact for
// the timestamps an ID token carries.
Code check_exp(std::string_view text, std::int64_t now_seconds) {
  const bool simple = text.find_first_of(".eE") == std::string_view::npos;
  if (simple) {
    errno = 0;
    const std::string tmp(text);
    char* end = nullptr;
    const long long value = std::strtoll(tmp.c_str(), &end, 10);
    if (end == tmp.c_str() + tmp.size()) {
      if (errno == ERANGE) {
        if (!text.empty() && text.front() == '-') return Code::expired;
        return Code::ok;
      }
      if (value <= now_seconds) return Code::expired;
      return Code::ok;
    }
  }
  const std::string tmp(text);
  char* end = nullptr;
  const double value = std::strtod(tmp.c_str(), &end);
  if (end != tmp.c_str() + tmp.size()) return Code::malformed;
  if (value != value || value > 1e300 || value < -1e300) return Code::malformed;
  if (value <= static_cast<double>(now_seconds)) return Code::expired;
  return Code::ok;
}

std::string html_escape(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (unsigned char ch : text) {
    switch (ch) {
      case '&':
        out += "&amp;";
        break;
      case '<':
        out += "&lt;";
        break;
      case '>':
        out += "&gt;";
        break;
      case '"':
        out += "&quot;";
        break;
      case '\'':
        out += "&#39;";
        break;
      default:
        out.push_back(static_cast<char>(ch));
        break;
    }
  }
  return out;
}

}  // namespace

const char* code_name(Code code) {
  switch (code) {
    case Code::ok:
      return "ok";
    case Code::state_mismatch:
      return "state_mismatch";
    case Code::bad_signature:
      return "bad_signature";
    case Code::bad_issuer:
      return "bad_issuer";
    case Code::bad_audience:
      return "bad_audience";
    case Code::expired:
      return "expired";
    case Code::malformed:
      return "malformed";
  }
  return "malformed";
}

VerifyResult verify_id_token(const VerifyInput& input) {
  if (input.jwt.size() > k_max_jwt || input.jwks_json.size() > k_max_jwks) return malformed_result();
  const auto first = input.jwt.find('.');
  if (first == std::string::npos || first == 0) return malformed_result();
  const auto second = input.jwt.find('.', first + 1);
  if (second == std::string::npos || second == first + 1) return malformed_result();
  if (input.jwt.find('.', second + 1) != std::string::npos) return malformed_result();
  if (second + 1 >= input.jwt.size()) return malformed_result();
  const std::string_view header_b64(input.jwt.data(), first);
  const std::string_view payload_b64(input.jwt.data() + first + 1, second - first - 1);
  const std::string_view sig_b64(input.jwt.data() + second + 1, input.jwt.size() - second - 1);
  if (header_b64.empty() || payload_b64.empty() || sig_b64.empty()) return malformed_result();

  const auto header_raw = base64url_decode(header_b64);
  if (!header_raw) return malformed_result();
  Json header;
  if (!parse_json(*header_raw, header) || header.type != Json::Type::object) return malformed_result();
  const Json* alg = header.find("alg");
  if (alg == nullptr || alg->type != Json::Type::string || alg->text != "RS256") return signature_result();

  bool header_has_kid = false;
  std::string header_kid;
  if (const Json* kid = header.find("kid")) {
    header_has_kid = true;
    if (kid->type != Json::Type::string) return signature_result();
    header_kid = kid->text;
  }

  const auto signature = base64url_decode(sig_b64);
  if (!signature) return malformed_result();

  const std::string_view signing_input(input.jwt.data(), second);
  bool matched = false;
  std::array<std::uint8_t, 32> jwks_hash{};
  const bool have_jwks_hash = sha256_bytes(input.jwks_json, jwks_hash);

  if (header_has_kid && have_jwks_hash) {
    std::vector<PKeyPtr> cached;
    if (jwks_key_cache().lookup(jwks_hash, header_kid, cached)) {
      for (const PKeyPtr& pkey : cached) {
        if (rs256_verify(pkey.get(), signing_input, *signature)) {
          matched = true;
          break;
        }
      }
      if (!matched) return signature_result();
    }
  }

  if (!matched) {
    Json jwks;
    if (!parse_json(input.jwks_json, jwks) || jwks.type != Json::Type::object) return malformed_result();
    const Json* keys = jwks.find("keys");
    if (keys == nullptr || keys->type != Json::Type::array) return signature_result();

    std::vector<PKeyPtr> matched_kid_pkeys;
    for (const Json& key : keys->array) {
      if (key.type != Json::Type::object) continue;
      const Json* kty = key.find("kty");
      if (kty == nullptr || kty->type != Json::Type::string || kty->text != "RSA") continue;
      const Json* n = key.find("n");
      const Json* e = key.find("e");
      if (n == nullptr || e == nullptr || n->type != Json::Type::string || e->type != Json::Type::string ||
          n->text.empty() || e->text.empty()) {
        continue;
      }
      bool has_kid = false;
      std::string kid;
      if (const Json* key_kid = key.find("kid")) {
        if (key_kid->type != Json::Type::string) continue;
        has_kid = true;
        kid = key_kid->text;
      }
      if (header_has_kid && (!has_kid || kid != header_kid)) continue;
      const auto n_bytes = base64url_decode(n->text);
      const auto e_bytes = base64url_decode(e->text);
      if (!n_bytes || !e_bytes || n_bytes->empty() || e_bytes->empty()) continue;
      const PKeyPtr pkey = rsa_public_from(*n_bytes, *e_bytes);
      if (!pkey) continue;
      if (header_has_kid) matched_kid_pkeys.push_back(pkey);
      if (!matched && rs256_verify(pkey.get(), signing_input, *signature)) {
        matched = true;
        if (!header_has_kid) break;
      }
    }
    if (header_has_kid && have_jwks_hash && !matched_kid_pkeys.empty()) {
      jwks_key_cache().insert(jwks_hash, header_kid, std::move(matched_kid_pkeys));
    }
  }
  if (!matched) return signature_result();

  const auto payload_raw = base64url_decode(payload_b64);
  if (!payload_raw) return malformed_result();
  Json payload;
  if (!parse_json(*payload_raw, payload) || payload.type != Json::Type::object) return malformed_result();

  const std::string_view expected_iss = input.issuer.empty() ? k_google_issuer : std::string_view(input.issuer);
  const Json* iss = payload.find("iss");
  if (iss == nullptr || iss->type != Json::Type::string || iss->text != expected_iss) {
    VerifyResult result;
    result.code = Code::bad_issuer;
    return result;
  }
  const Json* aud = payload.find("aud");
  bool aud_ok = false;
  if (aud != nullptr && aud->type == Json::Type::string) {
    aud_ok = aud->text == input.audience;
  } else if (aud != nullptr && aud->type == Json::Type::array) {
    for (const Json& item : aud->array) {
      if (item.type == Json::Type::string && item.text == input.audience) aud_ok = true;
    }
  }
  if (!aud_ok) {
    VerifyResult result;
    result.code = Code::bad_audience;
    return result;
  }
  const Json* exp = payload.find("exp");
  if (exp == nullptr || exp->type != Json::Type::number) return malformed_result();
  const auto now_seconds =
      std::chrono::duration_cast<std::chrono::seconds>(input.now.time_since_epoch()).count();
  const Code exp_code = check_exp(exp->text, now_seconds);
  if (exp_code != Code::ok) {
    VerifyResult result;
    result.code = exp_code;
    return result;
  }
  const Json* sub = payload.find("sub");
  const Json* email = payload.find("email");
  if (sub == nullptr || sub->type != Json::Type::string || sub->text.empty() || email == nullptr ||
      email->type != Json::Type::string || email->text.empty()) {
    return malformed_result();
  }
  std::string name;
  if (const Json* name_field = payload.find("name")) {
    if (name_field->type != Json::Type::string) return malformed_result();
    name = name_field->text;
  }
  VerifyResult result;
  result.code = Code::ok;
  result.identity.subject = sub->text;
  result.identity.email = email->text;
  result.identity.name = std::move(name);
  return result;
}

BeginResult begin_sign_in(store::Db& db, const Config& config, std::chrono::system_clock::time_point now) {
  BeginResult result;
  result.state = random_token();
  db.insert_oauth_state(result.state, now + std::chrono::minutes(10), now);
  result.location = "https://accounts.google.com/o/oauth2/v2/auth?client_id=";
  result.location += percent_encode(config.client_id);
  result.location += "&redirect_uri=";
  result.location += percent_encode(config.redirect_uri);
  result.location += "&response_type=";
  result.location += percent_encode("code");
  result.location += "&scope=";
  result.location += percent_encode("openid email profile");
  result.location += "&prompt=";
  result.location += percent_encode("select_account");
  result.location += "&state=";
  result.location += percent_encode(result.state);
  return result;
}

FinishResult finish_sign_in(store::Db& db, const Config& config, std::string_view cookie_state,
                            std::string_view query_state, std::string_view id_token, std::string_view jwks_json,
                            std::chrono::system_clock::time_point now) {
  FinishResult result;
  result.code = Code::state_mismatch;
  if (cookie_state.empty() || cookie_state != query_state) return result;
  if (!db.consume_oauth_state(cookie_state, now)) return result;

  VerifyInput input;
  input.jwt = std::string(id_token);
  input.jwks_json = std::string(jwks_json);
  input.issuer = config.issuer;
  input.audience = config.client_id;
  input.now = now;
  const VerifyResult verified = verify_id_token(input);
  if (verified.code != Code::ok) {
    result.code = verified.code;
    return result;
  }
  const auto existing = db.get_embedder(verified.identity.subject);
  const bool listed = db.is_saved_admin(verified.identity.subject, verified.identity.email) ||
                      (existing.has_value() && db.is_saved_admin(existing->subject, existing->email));
  result.embedder =
      db.upsert_google_embedder(verified.identity.subject, verified.identity.email, verified.identity.name);
  if (listed) db.remember_admin(verified.identity.subject);
  db.set_admin_bit(verified.identity.subject, listed);
  if (const auto stored = db.get_embedder(verified.identity.subject)) result.embedder = *stored;
  result.session_token = random_token();
  result.csrf = random_token();
  db.insert_dashboard_session(result.session_token, verified.identity.subject, result.csrf,
                              now + std::chrono::hours(12), now);
  result.code = Code::ok;
  return result;
}

bool is_admin(const store::Db& db, std::string_view subject) {
  const std::optional<store::EmbedderIdentity> row = db.get_embedder(subject);
  return row.has_value() && row->admin;
}

GrantCode grant_unlimited(store::Db& db, std::string_view actor_subject, std::string_view target_subject,
                          bool unlimited) {
  if (!is_admin(db, actor_subject)) return GrantCode::forbidden;
  if (!db.set_unlimited(target_subject, unlimited)) return GrantCode::missing;
  return GrantCode::applied;
}

GrantCode grant_admin(store::Db& db, std::string_view actor_subject, std::string_view target_subject, bool admin) {
  if (!is_admin(db, actor_subject)) return GrantCode::forbidden;
  if (!db.set_admin(target_subject, admin)) return GrantCode::missing;
  return GrantCode::applied;
}

std::string render_logged_out() {
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title>"
         "<link rel=\"stylesheet\" href=\"dashboard.css\"></head><body>"
         "<h1>Embedder dashboard</h1>"
         "<p><a href=\"/auth/google\">Sign in with Google</a></p>"
         "<script src=\"dashboard.js\"></script>"
         "</body></html>";
}

std::string admin_list(const std::vector<std::string>& admins) {
  std::string html = "<section id=\"admin-list\"><h2 id=\"admin-list-heading\">Admins</h2>";
  if (admins.empty()) {
    html += "<p>No admins are stored yet.</p></section>";
    return html;
  }
  html += "<ul>";
  for (const std::string& entry : admins) html += "<li>" + html_escape(entry) + "</li>";
  html += "</ul></section>";
  return html;
}

std::string embedder_directory(const std::vector<store::EmbedderIdentity>& embedders, const std::string& csrf_esc) {
  std::string html = "<section id=\"account-directory\">";
  html += "<h2 id=\"embedder-directory-heading\">Embedder accounts</h2>";
  if (embedders.empty()) {
    html += "<p>No embedder accounts are stored yet.</p></section>";
    return html;
  }
  html += "<div class=\"table-wrap\" role=\"region\" tabindex=\"0\" aria-labelledby=\"embedder-directory-caption\">";
  html += "<table><caption id=\"embedder-directory-caption\">Saved embedder accounts</caption><thead><tr>";
  html += "<th>Name</th><th>Email</th><th>Subject</th><th>Admin</th><th>Unlimited</th><th>Balance</th><th>Access</th>";
  html += "</tr></thead><tbody>";
  for (std::size_t i = 0; i < embedders.size(); ++i) {
    const store::EmbedderIdentity& row = embedders[i];
    const std::string name = html_escape(row.name);
    const std::string email = html_escape(row.email);
    const std::string subject = html_escape(row.subject);
    const std::string row_id = "embedder-row-" + std::to_string(i);
    const std::string balance_id = "embedder-balance-" + std::to_string(i);
    html += "<tr><th id=\"" + row_id + "\" scope=\"row\">" + name + "</th>";
    html += "<td>" + email + "</td><td>" + subject + "</td><td>";
    html += row.admin ? "On" : "Off";
    html += "<form method=\"post\" action=\"/dashboard/admin\" aria-labelledby=\"" + row_id + "\">";
    html += "<input type=\"hidden\" name=\"subject\" value=\"" + subject + "\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\" name=\"admin\" value=\"1\">Grant admin</button>";
    html += "<button type=\"submit\" name=\"admin\" value=\"0\">Revoke admin</button>";
    html += "<p class=\"row-status\" aria-live=\"polite\"></p></form></td><td>";
    html += row.unlimited ? "On" : "Off";
    html += "</td><td>";
    html += "<form method=\"post\" action=\"/dashboard/balance\" aria-labelledby=\"" + row_id + "\">";
    html += "<label for=\"" + balance_id + "\">Balance bytes</label>";
    html += "<input id=\"" + balance_id + "\" name=\"balance\" type=\"number\" min=\"0\" step=\"1\" inputmode=\"numeric\" required value=\"";
    html += std::to_string(row.balance) + "\">";
    html += "<input type=\"hidden\" name=\"subject\" value=\"" + subject + "\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\">Save balance</button>";
    html += "<p class=\"row-status\" aria-live=\"polite\"></p></form></td><td>";
    html += "<form method=\"post\" action=\"/dashboard/grant\" aria-labelledby=\"" + row_id + "\">";
    html += "<input type=\"hidden\" name=\"subject\" value=\"" + subject + "\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\" name=\"unlimited\" value=\"1\">Grant unlimited access</button>";
    html += "<button type=\"submit\" name=\"unlimited\" value=\"0\">Revoke unlimited access</button>";
    html += "<p class=\"row-status\" aria-live=\"polite\"></p></form></td></tr>";
  }
  html += "</tbody></table></div></section>";
  return html;
}

std::string user_directory(const std::vector<store::UserAccount>& users, const std::string& csrf_esc) {
  std::string html = "<section id=\"user-directory\">";
  html += "<h2 id=\"user-directory-heading\">End users</h2>";
  if (users.empty()) {
    html += "<p>No end users are stored yet.</p></section>";
    return html;
  }
  html += "<div class=\"table-wrap\" role=\"region\" tabindex=\"0\" aria-labelledby=\"user-directory-caption\">";
  html += "<table><caption id=\"user-directory-caption\">Saved end users</caption><thead><tr>";
  html += "<th>User</th><th>Embedder</th><th>Consumed</th><th>Remaining</th>";
  html += "</tr></thead><tbody>";
  for (std::size_t i = 0; i < users.size(); ++i) {
    const store::UserAccount& row = users[i];
    const std::string id = html_escape(row.id);
    const std::string embedder = html_escape(row.embedder_id);
    const std::string row_id = "user-row-" + std::to_string(i);
    const std::string input_id = "user-remaining-" + std::to_string(i);
    html += "<tr><th id=\"" + row_id + "\" scope=\"row\">" + id + "</th>";
    html += "<td>" + embedder + "</td><td>" + std::to_string(row.consumed) + "</td><td>";
    html += "<form method=\"post\" action=\"/dashboard/users\" aria-labelledby=\"" + row_id + "\">";
    html += "<label for=\"" + input_id + "\">Remaining bytes</label>";
    html += "<input id=\"" + input_id + "\" name=\"remaining\" type=\"number\" min=\"0\" step=\"1\" inputmode=\"numeric\" required value=\"";
    html += std::to_string(row.remaining) + "\">";
    html += "<input type=\"hidden\" name=\"user\" value=\"" + id + "\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\">Save remaining bytes</button>";
    html += "<p class=\"row-status\" aria-live=\"polite\"></p></form></td></tr>";
  }
  html += "</tbody></table></div></section>";
  return html;
}

std::string render_signed_in(const store::EmbedderIdentity& who, bool admin, std::string_view csrf,
                             const std::vector<store::EmbedderIdentity>& embedders,
                             const std::vector<store::UserAccount>& users, const std::vector<std::string>& admins,
                             bool topup_enabled, int trial_duration_seconds, std::int64_t trial_bytes,
                             bool trial_media_blocked, std::chrono::system_clock::time_point now) {
  const std::string email = html_escape(who.email);
  const std::string name = html_escape(who.name);
  const std::string subject = html_escape(who.subject);
  const std::string csrf_esc = html_escape(csrf);
  std::string html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">";
  html += "<meta name=\"csrf\" content=\"" + csrf_esc + "\">";
  html += "<title>Wormhole</title><link rel=\"stylesheet\" href=\"/dashboard/dashboard.css\"></head><body><main>";
  html += "<h1>Embedder dashboard</h1>";
  html += "<p id=\"embedder-email\">" + email + "</p>";
  html += "<p id=\"embedder-name\">" + name + "</p>";
  html += "<p id=\"embedder-subject\">" + subject + "</p>";
  html += "<p id=\"embedder-balance\">Balance: " + std::to_string(who.balance) + " B</p>";
  html += "<section id=\"trial\"><h2 id=\"trial-heading\">Operator trial</h2>";
  const bool trial_configured = trial_duration_seconds > 0 && trial_bytes > 0;
  if (who.admin || who.unlimited) {
    html += "<p id=\"trial-status\">Exempt (admin or unlimited account).</p>";
  } else if (who.balance > 0) {
    html += "<p id=\"trial-status\">Paid balance active.</p>";
  } else if (!trial_configured) {
    html += "<p id=\"trial-status\">Disabled on this server.</p>";
  } else if (who.trial_started_ns <= 0 && !who.trial_ended) {
    html += "<p id=\"trial-status\">Eligible (" + std::to_string(trial_duration_seconds) + "s or " +
            std::to_string(trial_bytes) + " B, once per account" +
            (trial_media_blocked ? ", audio/video blocked on v1" : "") + ").</p>";
    html += "<form id=\"trial-start\" method=\"post\" action=\"/dashboard/trial\" aria-labelledby=\"trial-heading\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\">Start free trial</button>";
    html += "<p id=\"trial-action-status\" aria-live=\"polite\"></p></form>";
  } else {
    const std::int64_t now_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    const std::int64_t dur_ns = static_cast<std::int64_t>(trial_duration_seconds) * 1000000000LL;
    const std::int64_t exp_ns =
        who.trial_started_ns > std::numeric_limits<std::int64_t>::max() - dur_ns
            ? std::numeric_limits<std::int64_t>::max()
            : who.trial_started_ns + dur_ns;
    if (!who.trial_ended && who.trial_remaining_bytes > 0 && now_ns < exp_ns) {
      const std::int64_t rem_sec = (exp_ns - now_ns + 999999999LL) / 1000000000LL;
      html += "<p id=\"trial-status\">Active: " + std::to_string(who.trial_remaining_bytes) + " B remaining, " +
              std::to_string(rem_sec) + "s remaining" +
              (trial_media_blocked ? " (audio/video blocked on v1)" : "") + ".</p>";
    } else if (who.trial_remaining_bytes <= 0) {
      html += "<p id=\"trial-status\">Exhausted (once-per-account trial byte cap reached).</p>";
    } else {
      html += "<p id=\"trial-status\">Expired (once-per-account trial time limit reached).</p>";
    }
  }
  html += "</section>";
  if (topup_enabled) {
    html += "<section id=\"topup\"><h2 id=\"topup-heading\">Bandwidth top-up (x402)</h2>";
    html += "<p>Trial: 10 minutes or 40 MB (video/audio off, once per account). Operator: $12 / month (200 GB included), then $0.03 / GB overage.</p>";
    html += "<div id=\"topup-controls\">";
    html += "<label for=\"topup-plan\">Plan</label>";
    html += "<select id=\"topup-plan\" name=\"plan\">";
    html += "<option value=\"operator\">Operator invoice ($12 / 200 GB)</option>";
    html += "<option value=\"overage\">Overage top-up ($0.03 / GB)</option></select>";
    html += "<label for=\"topup-gb\">Overage GB</label>";
    html += "<input id=\"topup-gb\" name=\"gigabytes\" type=\"number\" min=\"1\" max=\"10000\" step=\"1\" value=\"1\">";
    html += "<button id=\"topup-wallet-btn\" type=\"button\">Pay with browser wallet (x402)</button>";
    html += "<button id=\"topup-dev-btn\" type=\"button\">Top up with local dev signer</button>";
    html += "<p id=\"topup-status\" aria-live=\"polite\"></p></div></section>";
  }
  html += "<section id=\"api-secret\"><h2 id=\"api-secret-heading\">API secret</h2>";
  if (who.has_secret) {
    html += "<p id=\"api-secret-prefix\">Configured: <code>" + html_escape(who.secret_prefix) + "...</code></p>";
  } else {
    html += "<p id=\"api-secret-prefix\">Not generated yet.</p>";
  }
  html += "<form id=\"secret-rotate\" method=\"post\" action=\"/dashboard/secret\" aria-labelledby=\"api-secret-heading\">";
  html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
  html += "<button type=\"submit\">";
  html += who.has_secret ? "Rotate API secret" : "Generate API secret";
  html += "</button>";
  html += "<p id=\"secret-status\" aria-live=\"polite\"></p></form></section>";
  html += "<section id=\"custom-domain\"><h2 id=\"custom-domain-heading\">Custom domains</h2>";
  std::vector<store::CustomDomain> domains = who.custom_domains;
  if (domains.empty() && who.custom_domain.configured()) {
    domains.push_back(who.custom_domain);
  }
  if (!domains.empty()) {
    html += "<ul id=\"custom-domain-list\">";
    for (const store::CustomDomain& cd : domains) {
      const std::string mode_label =
          cd.mode == "path_rewrite" ? "Path rewrite" : "Dedicated subdomain";
      const std::string host_esc = html_escape(cd.host);
      html += "<li><p><strong>" + host_esc + "</strong> · Mode: " + mode_label + " · Base: <code>" +
              html_escape(cd.public_base()) + "</code> · Status: " +
              (cd.verified ? "Verified" : "Pending verification") +
              (cd.is_default ? " · <strong>Default</strong>" : "") + "</p>";
      if (!cd.verified && !cd.verify_token.empty()) {
        std::string bare = cd.host;
        const auto colon = bare.rfind(':');
        if (colon != std::string::npos && bare.find(':') == colon) bare.resize(colon);
        html += "<p>Verify ownership by adding DNS TXT record <code>_wormhole-verify." + html_escape(bare) +
                "</code> = <code>wormhole-verify=" + html_escape(cd.verify_token) +
                "</code> or serving <code>wormhole-verify=" + html_escape(cd.verify_token) +
                "</code> at <code>" + html_escape(cd.origin()) +
                "/.well-known/wormhole-verify.txt</code>.</p>";
        html += "<form method=\"post\" action=\"/dashboard/domain/verify\">";
        html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
        html += "<input type=\"hidden\" name=\"host\" value=\"" + host_esc + "\">";
        html += "<button type=\"submit\" name=\"method\" value=\"auto\">Verify</button></form>";
      }
      if (cd.verified && !cd.is_default) {
        html += "<form method=\"post\" action=\"/dashboard/domain/default\">";
        html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
        html += "<input type=\"hidden\" name=\"host\" value=\"" + host_esc + "\">";
        html += "<button type=\"submit\">Set default</button></form>";
      }
      html += "<form method=\"post\" action=\"/dashboard/domain\">";
      html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
      html += "<input type=\"hidden\" name=\"host\" value=\"" + host_esc + "\">";
      html += "<button type=\"submit\" name=\"action\" value=\"remove\">Remove</button></form></li>";
    }
    html += "</ul>";
  } else {
    html += "<p id=\"custom-domain-status\">Using Wormhole default origin.</p>";
  }
  html += "<p>Warning: same-domain path rewrites share your site origin (exposing non-HttpOnly cookies, "
          "localStorage, and same-origin APIs to proxied scripts unless sandboxed) and are subject to host "
          "rewrite timeouts, payload limits, and no WebSocket/v2 tunnel support.</p>";
  html += "<form id=\"custom-domain-form\" method=\"post\" action=\"/dashboard/domain\">";
  html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
  html += "<label for=\"custom-domain-mode\">Mode</label>";
  html += "<select id=\"custom-domain-mode\" name=\"mode\">";
  html += "<option value=\"subdomain\" selected>Dedicated subdomain</option>";
  html += "<option value=\"path_rewrite\">Same-domain path rewrite</option></select>";
  html += "<label for=\"custom-domain-host\">Hostname</label>";
  html += "<input id=\"custom-domain-host\" name=\"host\" type=\"text\" value=\"\" placeholder=\"browse.example.com\">";
  html += "<label for=\"custom-domain-prefix\">Neutral path prefix</label>";
  html += "<input id=\"custom-domain-prefix\" name=\"prefix\" type=\"text\" value=\"\" placeholder=\"/portal\">";
  html += "<label><input type=\"checkbox\" name=\"encodeTargets\" value=\"1\"> Encode target URLs in path segments</label>";
  html += "<button type=\"submit\" name=\"action\" value=\"save\">Add custom domain</button>";
  if (!domains.empty()) {
    html += "<button type=\"submit\" name=\"action\" value=\"clear\">Clear all domains</button>";
  }
  html += "</form></section>";
  if (admin) {
    html += "<form id=\"unlimited-grant\" method=\"post\" action=\"/dashboard/grant\" aria-labelledby=\"unlimited-heading\">";
    html += "<h2 id=\"unlimited-heading\">Unlimited embed</h2>";
    html += "<label for=\"embedder-subject-input\">Embedder subject</label>";
    html += "<input id=\"embedder-subject-input\" name=\"subject\" type=\"text\" required autocorrect=\"off\" autocapitalize=\"none\" spellcheck=\"false\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf_esc + "\">";
    html += "<button type=\"submit\" name=\"unlimited\" value=\"1\">Grant unlimited access</button>";
    html += "<button type=\"submit\" name=\"unlimited\" value=\"0\">Revoke unlimited access</button>";
    html += "<p id=\"grant-status\" aria-live=\"polite\"></p>";
    html += "</form>";
    html += admin_list(admins);
    html += embedder_directory(embedders, csrf_esc);
    html += user_directory(users, csrf_esc);
  }
  html += "</main><script src=\"/dashboard/topup.js\"></script><script src=\"/dashboard/dashboard.js\"></script></body></html>";
  return html;
}

std::optional<std::string> id_token_from_json(std::string_view json) {
  Json root;
  if (!parse_json(json, root) || root.type != Json::Type::object) return std::nullopt;
  const Json* field = root.find("id_token");
  if (field == nullptr || field->type != Json::Type::string) return std::nullopt;
  return field->text;
}

std::string generate_token() { return random_token(); }

}  // namespace wormhole::auth
