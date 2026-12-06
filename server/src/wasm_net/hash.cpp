#include "hash.hpp"

#include <cstring>

namespace wormhole::wasm_net {
namespace {

inline std::uint32_t rotr32(std::uint32_t x, int n) noexcept {
  return (x >> n) | (x << (32 - n));
}

inline std::uint64_t rotr64(std::uint64_t x, int n) noexcept {
  return (x >> n) | (x << (64 - n));
}

inline std::uint32_t load_be32(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

inline void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

inline std::uint64_t load_be64(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint64_t>(load_be32(p)) << 32) | load_be32(p + 4);
}

inline void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
  store_be32(p, static_cast<std::uint32_t>(v >> 32));
  store_be32(p + 4, static_cast<std::uint32_t>(v));
}

constexpr std::uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

struct Sha256Ctx {
  std::uint32_t state[8];
  std::uint64_t bitlen;
  std::uint8_t buf[64];
  std::size_t buf_len;

  void init() noexcept {
    state[0] = 0x6a09e667u;
    state[1] = 0xbb67ae85u;
    state[2] = 0x3c6ef372u;
    state[3] = 0xa54ff53au;
    state[4] = 0x510e527fu;
    state[5] = 0x9b05688cu;
    state[6] = 0x1f83d9abu;
    state[7] = 0x5be0cd19u;
    bitlen = 0;
    buf_len = 0;
  }

  void compress(const std::uint8_t* block) noexcept {
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = load_be32(block + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
      const std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
      const std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const std::uint32_t ch = (e & f) ^ ((~e) & g);
      const std::uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
      const std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const std::uint32_t temp2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }

  void update(const std::uint8_t* data, std::size_t len) noexcept {
    if (len == 0) return;
    bitlen += static_cast<std::uint64_t>(len) * 8ULL;
    std::size_t off = 0;
    if (buf_len > 0) {
      const std::size_t take = (64 - buf_len < len) ? (64 - buf_len) : len;
      std::memcpy(buf + buf_len, data, take);
      buf_len += take;
      off += take;
      if (buf_len == 64) {
        compress(buf);
        buf_len = 0;
      }
    }
    while (off + 64 <= len) {
      compress(data + off);
      off += 64;
    }
    if (off < len) {
      buf_len = len - off;
      std::memcpy(buf, data + off, buf_len);
    }
  }

  void final(std::uint8_t* out) noexcept {
    buf[buf_len++] = 0x80;
    if (buf_len > 56) {
      while (buf_len < 64) buf[buf_len++] = 0;
      compress(buf);
      buf_len = 0;
    }
    while (buf_len < 56) buf[buf_len++] = 0;
    store_be64(buf + 56, bitlen);
    compress(buf);
    for (int i = 0; i < 8; ++i) {
      store_be32(out + i * 4, state[i]);
    }
  }
};

constexpr std::uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

struct Sha384Ctx {
  std::uint64_t state[8];
  std::uint64_t bitlen_lo;
  std::uint64_t bitlen_hi;
  std::uint8_t buf[128];
  std::size_t buf_len;

  void init() noexcept {
    state[0] = 0xcbbb9d5dc1059ed8ULL;
    state[1] = 0x629a292a367cd507ULL;
    state[2] = 0x9159015a3070dd17ULL;
    state[3] = 0x152fecd8f70e5939ULL;
    state[4] = 0x67332667ffc00b31ULL;
    state[5] = 0x8eb44a8768581511ULL;
    state[6] = 0xdb0c2e0d64f98fa7ULL;
    state[7] = 0x47b5481dbefa4fa4ULL;
    bitlen_lo = 0;
    bitlen_hi = 0;
    buf_len = 0;
  }

  void compress(const std::uint8_t* block) noexcept {
    std::uint64_t w[80];
    for (int i = 0; i < 16; ++i) {
      w[i] = load_be64(block + i * 8);
    }
    for (int i = 16; i < 80; ++i) {
      const std::uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      const std::uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 80; ++i) {
      const std::uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      const std::uint64_t ch = (e & f) ^ ((~e) & g);
      const std::uint64_t temp1 = h + S1 + ch + kSha512K[i] + w[i];
      const std::uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      const std::uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      const std::uint64_t temp2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }

  void update(const std::uint8_t* data, std::size_t len) noexcept {
    if (len == 0) return;
    const std::uint64_t add_lo = static_cast<std::uint64_t>(len) << 3;
    const std::uint64_t add_hi = static_cast<std::uint64_t>(len) >> 61;
    bitlen_lo += add_lo;
    if (bitlen_lo < add_lo) bitlen_hi += 1;
    bitlen_hi += add_hi;

    std::size_t off = 0;
    if (buf_len > 0) {
      const std::size_t take = (128 - buf_len < len) ? (128 - buf_len) : len;
      std::memcpy(buf + buf_len, data, take);
      buf_len += take;
      off += take;
      if (buf_len == 128) {
        compress(buf);
        buf_len = 0;
      }
    }
    while (off + 128 <= len) {
      compress(data + off);
      off += 128;
    }
    if (off < len) {
      buf_len = len - off;
      std::memcpy(buf, data + off, buf_len);
    }
  }

  void final(std::uint8_t* out) noexcept {
    buf[buf_len++] = 0x80;
    if (buf_len > 112) {
      while (buf_len < 128) buf[buf_len++] = 0;
      compress(buf);
      buf_len = 0;
    }
    while (buf_len < 112) buf[buf_len++] = 0;
    store_be64(buf + 112, bitlen_hi);
    store_be64(buf + 120, bitlen_lo);
    compress(buf);
    for (int i = 0; i < 6; ++i) {
      store_be64(out + i * 8, state[i]);
    }
  }
};

struct HashCtx {
  HashAlg alg;
  union {
    Sha256Ctx s256;
    Sha384Ctx s384;
  };

  void init(HashAlg a) noexcept {
    alg = a;
    if (alg == HashAlg::Sha384) s384.init();
    else s256.init();
  }

  void update(const std::uint8_t* data, std::size_t len) noexcept {
    if (alg == HashAlg::Sha384) s384.update(data, len);
    else s256.update(data, len);
  }

  void final(std::uint8_t* out) noexcept {
    if (alg == HashAlg::Sha384) s384.final(out);
    else s256.final(out);
  }
};

struct HmacState {
  HashAlg alg;
  std::size_t block_size;
  std::size_t hash_size;
  HashCtx inner_base;
  HashCtx outer_base;
  HashCtx cur;

  void init(HashAlg a, const std::uint8_t* key, std::size_t key_len) noexcept {
    alg = a;
    block_size = (a == HashAlg::Sha384) ? 128 : 64;
    hash_size = (a == HashAlg::Sha384) ? 48 : 32;

    std::uint8_t key_block[128] = {};
    if (key_len > block_size) {
      hash_digest(a, key, key_len, key_block);
    } else if (key_len > 0) {
      std::memcpy(key_block, key, key_len);
    }

    std::uint8_t pad[128];
    for (std::size_t i = 0; i < block_size; ++i) pad[i] = key_block[i] ^ 0x36u;
    inner_base.init(a);
    inner_base.update(pad, block_size);

    for (std::size_t i = 0; i < block_size; ++i) pad[i] = key_block[i] ^ 0x5cu;
    outer_base.init(a);
    outer_base.update(pad, block_size);
  }

  void reset() noexcept {
    cur = inner_base;
  }

  void update(const std::uint8_t* data, std::size_t len) noexcept {
    cur.update(data, len);
  }

  void final(std::uint8_t* out) noexcept {
    std::uint8_t inner_digest[48];
    cur.final(inner_digest);
    HashCtx outer = outer_base;
    outer.update(inner_digest, hash_size);
    outer.final(out);
  }
};

}  // namespace

void hash_digest(HashAlg alg, const std::uint8_t* data, std::size_t len, std::uint8_t* out) noexcept {
  HashCtx ctx;
  ctx.init(alg);
  if (len > 0) ctx.update(data, len);
  ctx.final(out);
}

void hmac_sign(HashAlg alg,
               const std::uint8_t* key,
               std::size_t key_len,
               const std::uint8_t* data,
               std::size_t data_len,
               std::uint8_t* out) noexcept {
  HmacState hmac;
  hmac.init(alg, key, key_len);
  hmac.reset();
  if (data_len > 0) hmac.update(data, data_len);
  hmac.final(out);
}

void hkdf_extract(HashAlg alg,
                  const std::uint8_t* salt,
                  std::size_t salt_len,
                  const std::uint8_t* ikm,
                  std::size_t ikm_len,
                  std::uint8_t* out) noexcept {
  const std::uint8_t zeros[48] = {};
  const std::size_t hash_len = (alg == HashAlg::Sha384) ? 48 : 32;
  const std::uint8_t* actual_salt = (salt != nullptr && salt_len > 0) ? salt : zeros;
  const std::size_t actual_salt_len = (salt != nullptr && salt_len > 0) ? salt_len : hash_len;
  hmac_sign(alg, actual_salt, actual_salt_len, ikm, ikm_len, out);
}

void hkdf_expand(HashAlg alg,
                 const std::uint8_t* prk,
                 std::size_t prk_len,
                 const std::uint8_t* info,
                 std::size_t info_len,
                 std::uint8_t* out,
                 std::size_t out_len) noexcept {
  HmacState hmac;
  hmac.init(alg, prk, prk_len);
  const std::size_t hash_len = hmac.hash_size;

  std::uint8_t prev[48];
  std::size_t prev_len = 0;
  std::size_t written = 0;
  std::uint8_t counter = 1;

  while (written < out_len) {
    hmac.reset();
    if (prev_len > 0) hmac.update(prev, prev_len);
    if (info_len > 0) hmac.update(info, info_len);
    hmac.update(&counter, 1);
    hmac.final(prev);
    prev_len = hash_len;
    const std::size_t take = (out_len - written < hash_len) ? (out_len - written) : hash_len;
    std::memcpy(out + written, prev, take);
    written += take;
    ++counter;
  }
}

void hkdf_expand_label(HashAlg alg,
                       const std::uint8_t* secret,
                       std::size_t secret_len,
                       const std::uint8_t* label,
                       std::size_t label_len,
                       const std::uint8_t* context,
                       std::size_t context_len,
                       std::uint8_t* out,
                       std::size_t out_len) noexcept {
  std::uint8_t hkdf_label[2 + 1 + 6 + 255 + 1 + 255];
  if (label_len > 249) label_len = 249;
  if (context_len > 255) context_len = 255;

  std::size_t pos = 0;
  hkdf_label[pos++] = static_cast<std::uint8_t>((out_len >> 8) & 0xff);
  hkdf_label[pos++] = static_cast<std::uint8_t>(out_len & 0xff);
  hkdf_label[pos++] = static_cast<std::uint8_t>(6 + label_len);
  std::memcpy(hkdf_label + pos, "tls13 ", 6);
  pos += 6;
  if (label_len > 0) {
    std::memcpy(hkdf_label + pos, label, label_len);
    pos += label_len;
  }
  hkdf_label[pos++] = static_cast<std::uint8_t>(context_len);
  if (context_len > 0) {
    std::memcpy(hkdf_label + pos, context, context_len);
    pos += context_len;
  }

  hkdf_expand(alg, secret, secret_len, hkdf_label, pos, out, out_len);
}

void derive_secret(HashAlg alg,
                   const std::uint8_t* secret,
                   std::size_t secret_len,
                   const std::uint8_t* label,
                   std::size_t label_len,
                   const std::uint8_t* transcript,
                   std::size_t transcript_len,
                   std::uint8_t* out) noexcept {
  std::uint8_t hashed[48];
  const std::size_t hash_len = (alg == HashAlg::Sha384) ? 48 : 32;
  hash_digest(alg, transcript, transcript_len, hashed);
  hkdf_expand_label(alg, secret, secret_len, label, label_len, hashed, hash_len, out, hash_len);
}

void tls12_prf(HashAlg alg,
               const std::uint8_t* secret,
               std::size_t secret_len,
               const std::uint8_t* label,
               std::size_t label_len,
               const std::uint8_t* seed,
               std::size_t seed_len,
               std::uint8_t* out,
               std::size_t out_len) noexcept {
  HmacState hmac;
  hmac.init(alg, secret, secret_len);
  const std::size_t hash_len = hmac.hash_size;

  std::uint8_t a[48];
  hmac.reset();
  if (label_len > 0) hmac.update(label, label_len);
  if (seed_len > 0) hmac.update(seed, seed_len);
  hmac.final(a);

  std::uint8_t block[48];
  std::size_t written = 0;
  while (written < out_len) {
    hmac.reset();
    hmac.update(a, hash_len);
    if (label_len > 0) hmac.update(label, label_len);
    if (seed_len > 0) hmac.update(seed, seed_len);
    hmac.final(block);

    const std::size_t take = (out_len - written < hash_len) ? (out_len - written) : hash_len;
    std::memcpy(out + written, block, take);
    written += take;

    if (written < out_len) {
      hmac.reset();
      hmac.update(a, hash_len);
      hmac.final(a);
    }
  }
}

}  // namespace wormhole::wasm_net
