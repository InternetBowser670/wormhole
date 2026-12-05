#include "session/session.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

namespace wormhole::session {
namespace {

constexpr char k_hex[] = "0123456789abcdef";

std::string to_hex(const unsigned char* bytes, std::size_t count) {
  std::string out(count * 2, '\0');
  for (std::size_t i = 0; i < count; ++i) {
    out[i * 2] = k_hex[bytes[i] >> 4];
    out[i * 2 + 1] = k_hex[bytes[i] & 0x0Fu];
  }
  return out;
}

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

}  // namespace

std::string random_hex(std::size_t num_bytes) {
  if (num_bytes == 0) {
    return {};
  }
  if (num_bytes > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw std::invalid_argument("random_hex length exceeds int range");
  }
  std::vector<unsigned char> buf(num_bytes);
  if (RAND_bytes(buf.data(), static_cast<int>(num_bytes)) != 1) {
    throw std::runtime_error("RAND_bytes failed");
  }
  return to_hex(buf.data(), buf.size());
}

std::string generate_embedder_secret() { return "whk_" + random_hex(24); }

std::string secret_prefix(std::string_view raw_secret) {
  const std::size_t len = std::min<std::size_t>(12, raw_secret.size());
  return std::string(raw_secret.substr(0, len));
}

std::string generate_user_id() { return "usr_" + random_hex(16); }

std::string generate_browse_token() { return random_hex(32); }

std::string generate_domain_verify_token() { return "whv_" + random_hex(16); }

std::string sha256_hex(std::string_view input) {
  EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    throw std::runtime_error("EVP_MD_CTX_new failed");
  }
  if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    throw std::runtime_error("EVP_DigestInit_ex failed");
  }
  if (!input.empty() && EVP_DigestUpdate(ctx.get(), input.data(), input.size()) != 1) {
    throw std::runtime_error("EVP_DigestUpdate failed");
  }
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1) {
    throw std::runtime_error("EVP_DigestFinal_ex failed");
  }
  return to_hex(digest, digest_len);
}

std::string format_iso8601_utc(std::chrono::system_clock::time_point tp) {
  const auto floored = std::chrono::floor<std::chrono::seconds>(tp);
  const std::time_t tt = std::chrono::system_clock::to_time_t(floored);
  std::tm utc{};
#ifdef _WIN32
  if (gmtime_s(&utc, &tt) != 0) {
    throw std::runtime_error("gmtime_s failed");
  }
#else
  if (gmtime_r(&tt, &utc) == nullptr) {
    throw std::runtime_error("gmtime_r failed");
  }
#endif
  char buf[32];
  const int written = std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                                    utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                                    utc.tm_hour, utc.tm_min, utc.tm_sec);
  if (written <= 0 || static_cast<std::size_t>(written) >= sizeof buf) {
    throw std::runtime_error("format_iso8601_utc failed");
  }
  return std::string(buf, static_cast<std::size_t>(written));
}

std::string build_iframe_url(std::string_view public_base, std::string_view raw_token, bool encode_targets) {
  while (!public_base.empty() && public_base.back() == '/') {
    public_base.remove_suffix(1);
  }
  std::string out;
  out.reserve(public_base.size() + 20 + raw_token.size());
  out.append(public_base);
  out.append("/frame/?token=");
  out.append(raw_token);
  if (encode_targets) {
    out.append("&enc=1");
  }
  return out;
}

}  // namespace wormhole::session
