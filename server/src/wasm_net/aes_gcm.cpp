#include "aes_gcm.hpp"

#include <cstdlib>
#include <cstring>

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#endif

namespace wormhole::wasm_net {
namespace {

constexpr int kMaxCtx = 32;
constexpr std::size_t kPlainLimit = 16384;
constexpr std::size_t kRecordLimit = 16384 + 256;

const std::uint8_t kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

const std::uint8_t kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

std::uint32_t g_te0[256];
std::uint32_t g_te1[256];
std::uint32_t g_te2[256];
std::uint32_t g_te3[256];
bool g_tables_ready = false;

struct Ctx {
  bool used = false;
  int nr = 0;
  std::uint32_t rk[60]{};
  std::uint8_t h[16]{};
  std::uint8_t* mul = nullptr;
#if defined(__wasm_simd128__)
  std::uint32_t bsk[120]{};
#endif
};

#if defined(__wasm_simd128__)
constexpr std::size_t kGhashTableBytes = 8192;
#else
constexpr std::size_t kGhashTableBytes = 16 * 256 * 16;
#endif

Ctx g_ctx[kMaxCtx];

std::uint32_t load_be32(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

#if defined(__wasm_simd128__)
std::uint32_t load_le32(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

void store_le32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}
#endif

void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
  store_be32(p, static_cast<std::uint32_t>(v >> 32));
  store_be32(p + 4, static_cast<std::uint32_t>(v));
}

std::uint8_t xtime(std::uint8_t x) noexcept {
  return static_cast<std::uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0));
}

void init_tables() noexcept {
  if (g_tables_ready) return;
  for (int i = 0; i < 256; ++i) {
    const std::uint8_t s = kSbox[i];
    const std::uint8_t s2 = xtime(s);
    const std::uint8_t s3 = static_cast<std::uint8_t>(s2 ^ s);
    g_te0[i] = (static_cast<std::uint32_t>(s2) << 24) | (static_cast<std::uint32_t>(s) << 16) |
               (static_cast<std::uint32_t>(s) << 8) | s3;
    g_te1[i] = (static_cast<std::uint32_t>(s3) << 24) | (static_cast<std::uint32_t>(s2) << 16) |
               (static_cast<std::uint32_t>(s) << 8) | s;
    g_te2[i] = (static_cast<std::uint32_t>(s) << 24) | (static_cast<std::uint32_t>(s3) << 16) |
               (static_cast<std::uint32_t>(s2) << 8) | s;
    g_te3[i] = (static_cast<std::uint32_t>(s) << 24) | (static_cast<std::uint32_t>(s) << 16) |
               (static_cast<std::uint32_t>(s3) << 8) | s2;
  }
  g_tables_ready = true;
}

void expand_key(Ctx& ctx, const std::uint8_t* key, int key_len) noexcept {
  const int nk = key_len / 4;
  ctx.nr = nk + 6;
  const int words = 4 * (ctx.nr + 1);
  for (int i = 0; i < nk; ++i) {
    ctx.rk[i] = load_be32(key + i * 4);
  }
  for (int i = nk; i < words; ++i) {
    std::uint32_t t = ctx.rk[i - 1];
    if (i % nk == 0) {
      t = (t << 8) | (t >> 24);
      t = (static_cast<std::uint32_t>(kSbox[(t >> 24) & 0xff]) << 24) |
          (static_cast<std::uint32_t>(kSbox[(t >> 16) & 0xff]) << 16) |
          (static_cast<std::uint32_t>(kSbox[(t >> 8) & 0xff]) << 8) | static_cast<std::uint32_t>(kSbox[t & 0xff]);
      t ^= static_cast<std::uint32_t>(kRcon[(i / nk) - 1]) << 24;
    } else if (nk > 6 && i % nk == 4) {
      t = (static_cast<std::uint32_t>(kSbox[(t >> 24) & 0xff]) << 24) |
          (static_cast<std::uint32_t>(kSbox[(t >> 16) & 0xff]) << 16) |
          (static_cast<std::uint32_t>(kSbox[(t >> 8) & 0xff]) << 8) | static_cast<std::uint32_t>(kSbox[t & 0xff]);
    }
    ctx.rk[i] = ctx.rk[i - nk] ^ t;
  }
}

void aes_encrypt_block(const Ctx& ctx, const std::uint8_t in[16], std::uint8_t out[16]) noexcept {
  std::uint32_t s0 = load_be32(in) ^ ctx.rk[0];
  std::uint32_t s1 = load_be32(in + 4) ^ ctx.rk[1];
  std::uint32_t s2 = load_be32(in + 8) ^ ctx.rk[2];
  std::uint32_t s3 = load_be32(in + 12) ^ ctx.rk[3];
  int rk = 4;
  for (int round = 1; round < ctx.nr; ++round) {
    const std::uint32_t t0 = g_te0[s0 >> 24] ^ g_te1[(s1 >> 16) & 0xff] ^ g_te2[(s2 >> 8) & 0xff] ^
                             g_te3[s3 & 0xff] ^ ctx.rk[rk];
    const std::uint32_t t1 = g_te0[s1 >> 24] ^ g_te1[(s2 >> 16) & 0xff] ^ g_te2[(s3 >> 8) & 0xff] ^
                             g_te3[s0 & 0xff] ^ ctx.rk[rk + 1];
    const std::uint32_t t2 = g_te0[s2 >> 24] ^ g_te1[(s3 >> 16) & 0xff] ^ g_te2[(s0 >> 8) & 0xff] ^
                             g_te3[s1 & 0xff] ^ ctx.rk[rk + 2];
    const std::uint32_t t3 = g_te0[s3 >> 24] ^ g_te1[(s0 >> 16) & 0xff] ^ g_te2[(s1 >> 8) & 0xff] ^
                             g_te3[s2 & 0xff] ^ ctx.rk[rk + 3];
    s0 = t0;
    s1 = t1;
    s2 = t2;
    s3 = t3;
    rk += 4;
  }
  const std::uint32_t f0 = ((static_cast<std::uint32_t>(kSbox[s0 >> 24]) << 24) |
                            (static_cast<std::uint32_t>(kSbox[(s1 >> 16) & 0xff]) << 16) |
                            (static_cast<std::uint32_t>(kSbox[(s2 >> 8) & 0xff]) << 8) |
                            static_cast<std::uint32_t>(kSbox[s3 & 0xff])) ^
                           ctx.rk[rk];
  const std::uint32_t f1 = ((static_cast<std::uint32_t>(kSbox[s1 >> 24]) << 24) |
                            (static_cast<std::uint32_t>(kSbox[(s2 >> 16) & 0xff]) << 16) |
                            (static_cast<std::uint32_t>(kSbox[(s3 >> 8) & 0xff]) << 8) |
                            static_cast<std::uint32_t>(kSbox[s0 & 0xff])) ^
                           ctx.rk[rk + 1];
  const std::uint32_t f2 = ((static_cast<std::uint32_t>(kSbox[s2 >> 24]) << 24) |
                            (static_cast<std::uint32_t>(kSbox[(s3 >> 16) & 0xff]) << 16) |
                            (static_cast<std::uint32_t>(kSbox[(s0 >> 8) & 0xff]) << 8) |
                            static_cast<std::uint32_t>(kSbox[s1 & 0xff])) ^
                           ctx.rk[rk + 2];
  const std::uint32_t f3 = ((static_cast<std::uint32_t>(kSbox[s3 >> 24]) << 24) |
                            (static_cast<std::uint32_t>(kSbox[(s0 >> 16) & 0xff]) << 16) |
                            (static_cast<std::uint32_t>(kSbox[(s1 >> 8) & 0xff]) << 8) |
                            static_cast<std::uint32_t>(kSbox[s2 & 0xff])) ^
                           ctx.rk[rk + 3];
  store_be32(out, f0);
  store_be32(out + 4, f1);
  store_be32(out + 8, f2);
  store_be32(out + 12, f3);
}

#if !defined(__wasm_simd128__)
void gf_shift_right(std::uint8_t v[16]) noexcept {
  unsigned carry = 0;
  for (int i = 0; i < 16; ++i) {
    const unsigned next = v[i] & 1u;
    v[i] = static_cast<std::uint8_t>((v[i] >> 1) | (carry << 7));
    carry = next;
  }
  if (carry) v[0] ^= 0xe1;
}
#endif

void xor16(std::uint8_t* d, const std::uint8_t* s) noexcept {
  for (int i = 0; i < 16; ++i) d[i] = static_cast<std::uint8_t>(d[i] ^ s[i]);
}

#if defined(__wasm_simd128__)
#include "aes_gcm_simd.inc"
#endif

void build_mul_table(std::uint8_t* table, const std::uint8_t h[16]) noexcept {
#if defined(__wasm_simd128__)
  build_ghash_table(table, h);
#else
  std::uint8_t pow[8][16];
  std::memcpy(pow[0], h, 16);
  for (int k = 1; k < 8; ++k) {
    std::memcpy(pow[k], pow[k - 1], 16);
    gf_shift_right(pow[k]);
  }
  for (int b = 0; b < 256; ++b) {
    std::uint8_t acc[16]{};
    for (int bit = 0; bit < 8; ++bit) {
      if (b & (0x80 >> bit)) xor16(acc, pow[bit]);
    }
    std::memcpy(table + static_cast<std::size_t>(b) * 16, acc, 16);
  }
  for (int pos = 1; pos < 16; ++pos) {
    const std::uint8_t* prev = table + static_cast<std::size_t>(pos - 1) * 256 * 16;
    std::uint8_t* cur = table + static_cast<std::size_t>(pos) * 256 * 16;
    for (int b = 0; b < 256; ++b) {
      std::uint8_t block[16];
      std::memcpy(block, prev + static_cast<std::size_t>(b) * 16, 16);
      for (int s = 0; s < 8; ++s) gf_shift_right(block);
      std::memcpy(cur + static_cast<std::size_t>(b) * 16, block, 16);
    }
  }
#endif
}

void mul_h(std::uint8_t y[16], const std::uint8_t* table) noexcept {
#if defined(__wasm_simd128__)
  mul_h_simd(y, table);
#else
  std::uint8_t x[16];
  std::memcpy(x, y, 16);
  std::memset(y, 0, 16);
  for (int i = 0; i < 16; ++i) {
    const std::uint8_t* row = table + (static_cast<std::size_t>(i) * 256 + x[i]) * 16;
    xor16(y, row);
  }
#endif
}

void ghash_bytes(std::uint8_t y[16], const std::uint8_t* data, std::size_t len, const std::uint8_t* table) noexcept {
  std::size_t off = 0;
  while (off + 16 <= len) {
    xor16(y, data + off);
    mul_h(y, table);
    off += 16;
  }
  if (off < len) {
    std::uint8_t block[16]{};
    std::memcpy(block, data + off, len - off);
    xor16(y, block);
    mul_h(y, table);
  }
}

void ghash_lengths(std::uint8_t y[16], std::size_t aad_len, std::size_t ct_len, const std::uint8_t* table) noexcept {
  std::uint8_t block[16];
  store_be64(block, static_cast<std::uint64_t>(aad_len) * 8);
  store_be64(block + 8, static_cast<std::uint64_t>(ct_len) * 8);
  xor16(y, block);
  mul_h(y, table);
}

void compute_j0(const Ctx& ctx, const std::uint8_t* nonce, std::size_t nonce_len, std::uint8_t j0[16]) noexcept {
  if (nonce_len == 12) {
    std::memcpy(j0, nonce, 12);
    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;
    return;
  }
  std::memset(j0, 0, 16);
  ghash_bytes(j0, nonce, nonce_len, ctx.mul);
  ghash_lengths(j0, 0, nonce_len, ctx.mul);
}

void inc32(std::uint8_t block[16]) noexcept {
  for (int i = 15; i >= 12; --i) {
    block[i] = static_cast<std::uint8_t>(block[i] + 1);
    if (block[i] != 0) break;
  }
}

void ctr_xor(const Ctx& ctx, std::uint8_t counter[16], const std::uint8_t* in, std::size_t len, std::uint8_t* out) noexcept {
  std::size_t off = 0;
#if defined(__wasm_simd128__)
  while (off + 128 <= len) {
    alignas(16) std::uint8_t blocks[128];
    for (int i = 0; i < 8; ++i) {
      std::memcpy(blocks + i * 16, counter, 16);
      inc32(counter);
    }
    aes_encrypt_8(ctx, blocks);
    for (int i = 0; i < 8; ++i) {
      const v128_t x = wasm_v128_xor(wasm_v128_load(in + off + i * 16), wasm_v128_load(blocks + i * 16));
      wasm_v128_store(out + off + i * 16, x);
    }
    off += 128;
  }
#endif
  while (off < len) {
    std::uint8_t ks[16];
    aes_encrypt_block(ctx, counter, ks);
    inc32(counter);
    const std::size_t n = len - off < 16 ? len - off : 16;
    for (std::size_t i = 0; i < n; ++i) out[off + i] = static_cast<std::uint8_t>(in[off + i] ^ ks[i]);
    off += n;
  }
}

bool tag_equal(const std::uint8_t* a, const std::uint8_t* b) noexcept {
  unsigned diff = 0;
  for (int i = 0; i < 16; ++i) diff |= static_cast<unsigned>(a[i] ^ b[i]);
  return diff == 0;
}

Ctx* lookup(std::int32_t id) noexcept {
  if (id <= 0 || id > kMaxCtx) return nullptr;
  Ctx& ctx = g_ctx[id - 1];
  if (!ctx.used || ctx.mul == nullptr) return nullptr;
  return &ctx;
}

void bump_seq(std::uint32_t* seq_io) noexcept {
  seq_io[1] += 1;
  if (seq_io[1] == 0) seq_io[0] += 1;
}

void nonce_from_seq(const std::uint8_t* iv, const std::uint32_t* seq_io, std::uint8_t nonce[12]) noexcept {
  nonce[0] = iv[0];
  nonce[1] = iv[1];
  nonce[2] = iv[2];
  nonce[3] = iv[3];
  nonce[4] = static_cast<std::uint8_t>(iv[4] ^ static_cast<std::uint8_t>(seq_io[0] >> 24));
  nonce[5] = static_cast<std::uint8_t>(iv[5] ^ static_cast<std::uint8_t>(seq_io[0] >> 16));
  nonce[6] = static_cast<std::uint8_t>(iv[6] ^ static_cast<std::uint8_t>(seq_io[0] >> 8));
  nonce[7] = static_cast<std::uint8_t>(iv[7] ^ static_cast<std::uint8_t>(seq_io[0]));
  nonce[8] = static_cast<std::uint8_t>(iv[8] ^ static_cast<std::uint8_t>(seq_io[1] >> 24));
  nonce[9] = static_cast<std::uint8_t>(iv[9] ^ static_cast<std::uint8_t>(seq_io[1] >> 16));
  nonce[10] = static_cast<std::uint8_t>(iv[10] ^ static_cast<std::uint8_t>(seq_io[1] >> 8));
  nonce[11] = static_cast<std::uint8_t>(iv[11] ^ static_cast<std::uint8_t>(seq_io[1]));
}

std::int32_t gcm_crypt(const Ctx& ctx,
                       const std::uint8_t* nonce,
                       std::size_t nonce_len,
                       const std::uint8_t* aad,
                       std::size_t aad_len,
                       const std::uint8_t* input,
                       std::size_t input_len,
                       std::uint8_t* output,
                       bool encrypt) noexcept {
  if (nonce == nullptr || nonce_len == 0) return -1;
  std::uint8_t j0[16];
  compute_j0(ctx, nonce, nonce_len, j0);
  std::uint8_t counter[16];
  std::memcpy(counter, j0, 16);
  inc32(counter);

  const std::uint8_t* pt = encrypt ? input : nullptr;
  std::size_t pt_len = input_len;
  const std::uint8_t* ct = input;
  std::size_t ct_len = input_len;
  if (!encrypt) {
    if (input_len < 16) return -1;
    ct_len = input_len - 16;
    pt_len = ct_len;
  }

  std::uint8_t* ct_out = output;
  if (encrypt) {
    ctr_xor(ctx, counter, input, input_len, output);
    ct = output;
    ct_len = input_len;
  } else {
    ctr_xor(ctx, counter, input, ct_len, output);
    pt = output;
  }
  (void)pt;
  (void)pt_len;
  (void)ct_out;

  std::uint8_t y[16]{};
  if (aad != nullptr && aad_len > 0) ghash_bytes(y, aad, aad_len, ctx.mul);
  if (ct_len > 0) ghash_bytes(y, ct, ct_len, ctx.mul);
  ghash_lengths(y, aad_len, ct_len, ctx.mul);

  std::uint8_t s[16];
  aes_encrypt_block(ctx, j0, s);
  xor16(y, s);
  if (encrypt) {
    std::memcpy(output + input_len, y, 16);
    return 0;
  }
  if (!tag_equal(y, input + ct_len)) {
    std::memset(output, 0, ct_len);
    return -1;
  }
  return 0;
}

std::uint64_t seq_of(const std::uint32_t* seq_io) noexcept {
  return (static_cast<std::uint64_t>(seq_io[0]) << 32) | seq_io[1];
}

}  // namespace

std::int32_t aes_gcm_open(const std::uint8_t* key, std::size_t key_len) noexcept {
  if (key == nullptr || (key_len != 16 && key_len != 32)) return 0;
  init_tables();
  int slot = -1;
  for (int i = 0; i < kMaxCtx; ++i) {
    if (!g_ctx[i].used) {
      slot = i;
      break;
    }
  }
  if (slot < 0) return 0;
  Ctx& ctx = g_ctx[slot];
  ctx.used = true;
  ctx.mul = static_cast<std::uint8_t*>(std::malloc(kGhashTableBytes));
  if (ctx.mul == nullptr) {
    ctx.used = false;
    return 0;
  }
  expand_key(ctx, key, static_cast<int>(key_len));
#if defined(__wasm_simd128__)
  expand_bsk(ctx, key, static_cast<int>(key_len));
#endif
  std::uint8_t zero[16]{};
  aes_encrypt_block(ctx, zero, ctx.h);
  build_mul_table(ctx.mul, ctx.h);
  return slot + 1;
}

void aes_gcm_close(std::int32_t id) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr) return;
  if (ctx->mul) {
    std::free(ctx->mul);
    ctx->mul = nullptr;
  }
  std::memset(ctx->rk, 0, sizeof(ctx->rk));
  std::memset(ctx->h, 0, sizeof(ctx->h));
#if defined(__wasm_simd128__)
  std::memset(ctx->bsk, 0, sizeof(ctx->bsk));
#endif
  ctx->used = false;
  ctx->nr = 0;
}

std::int32_t aes_gcm_encrypt(std::int32_t id,
                             const std::uint8_t* nonce,
                             std::size_t nonce_len,
                             const std::uint8_t* aad,
                             std::size_t aad_len,
                             const std::uint8_t* pt,
                             std::size_t pt_len,
                             std::uint8_t* out) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || out == nullptr) return -1;
  if (pt_len > 0 && pt == nullptr) return -1;
  return gcm_crypt(*ctx, nonce, nonce_len, aad, aad_len, pt, pt_len, out, true);
}

std::int32_t aes_gcm_decrypt(std::int32_t id,
                             const std::uint8_t* nonce,
                             std::size_t nonce_len,
                             const std::uint8_t* aad,
                             std::size_t aad_len,
                             const std::uint8_t* in,
                             std::size_t in_len,
                             std::uint8_t* out) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || in == nullptr || in_len < 16) return -1;
  if (in_len > 16 && out == nullptr) return -1;
  return gcm_crypt(*ctx, nonce, nonce_len, aad, aad_len, in, in_len, out == nullptr ? const_cast<std::uint8_t*>(in) : out, false);
}

std::int32_t tls13_seal_app(std::int32_t id,
                            const std::uint8_t* iv,
                            std::uint32_t* seq_io,
                            const std::uint8_t* pt,
                            std::size_t pt_len,
                            std::uint8_t* out,
                            std::size_t out_cap,
                            std::uint32_t* out_len) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || iv == nullptr || seq_io == nullptr || out == nullptr || out_len == nullptr) return -1;
  if (pt_len > 0 && pt == nullptr) return -1;
  std::size_t produced = 0;
  std::size_t off = 0;
  do {
    const std::size_t n = pt_len - off > kPlainLimit ? kPlainLimit : pt_len - off;
    const std::size_t inner_len = n + 1;
    const std::size_t ct_len = inner_len + 16;
    const std::size_t rec_len = 5 + ct_len;
    if (produced + rec_len > out_cap) return -1;
    std::uint8_t* rec = out + produced;
    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<std::uint8_t>(ct_len >> 8);
    rec[4] = static_cast<std::uint8_t>(ct_len);
    std::uint8_t nonce[12];
    nonce_from_seq(iv, seq_io, nonce);
    bump_seq(seq_io);
    std::uint8_t* ct = rec + 5;
    if (n > 0) std::memcpy(ct, pt + off, n);
    ct[n] = 23;
    if (gcm_crypt(*ctx, nonce, 12, rec, 5, ct, inner_len, ct, true) != 0) return -1;
    produced += rec_len;
    off += n;
  } while (off < pt_len);
  *out_len = static_cast<std::uint32_t>(produced);
  return 0;
}

std::int32_t tls12_seal_app(std::int32_t id,
                            const std::uint8_t* implicit_iv,
                            std::uint32_t* seq_io,
                            const std::uint8_t* pt,
                            std::size_t pt_len,
                            std::uint8_t* out,
                            std::size_t out_cap,
                            std::uint32_t* out_len) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || implicit_iv == nullptr || seq_io == nullptr || out == nullptr || out_len == nullptr) return -1;
  if (pt_len > 0 && pt == nullptr) return -1;
  std::size_t produced = 0;
  std::size_t off = 0;
  do {
    const std::size_t n = pt_len - off > kPlainLimit ? kPlainLimit : pt_len - off;
    const std::size_t payload = 8 + n + 16;
    const std::size_t rec_len = 5 + payload;
    if (produced + rec_len > out_cap) return -1;
    std::uint8_t* rec = out + produced;
    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<std::uint8_t>(payload >> 8);
    rec[4] = static_cast<std::uint8_t>(payload);
    std::uint8_t nonce[12];
    std::memcpy(nonce, implicit_iv, 4);
    store_be64(nonce + 4, seq_of(seq_io));
    std::memcpy(rec + 5, nonce + 4, 8);
    std::uint8_t aad[13];
    store_be64(aad, seq_of(seq_io));
    aad[8] = 23;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = static_cast<std::uint8_t>(n >> 8);
    aad[12] = static_cast<std::uint8_t>(n);
    bump_seq(seq_io);
    if (gcm_crypt(*ctx, nonce, 12, aad, 13, pt + off, n, rec + 13, true) != 0) return -1;
    produced += rec_len;
    off += n;
  } while (off < pt_len);
  *out_len = static_cast<std::uint32_t>(produced);
  return 0;
}

std::int32_t tls13_open_records(std::int32_t id,
                                const std::uint8_t* iv,
                                std::uint32_t* seq_io,
                                const std::uint8_t* in,
                                std::size_t in_len,
                                std::uint8_t* out,
                                std::size_t out_cap,
                                std::uint32_t* meta,
                                std::uint32_t max_records,
                                std::uint32_t* consumed) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || iv == nullptr || seq_io == nullptr || consumed == nullptr) return -1;
  std::size_t in_off = 0;
  std::size_t out_off = 0;
  std::uint32_t count = 0;
  while (count < max_records && in_off + 5 <= in_len) {
    const std::uint8_t type = in[in_off];
    const std::size_t rec_len = (static_cast<std::size_t>(in[in_off + 3]) << 8) | in[in_off + 4];
    if (rec_len > kRecordLimit) return -2;
    if (in_off + 5 + rec_len > in_len) break;
    if (type == 20) {
      if (meta != nullptr) {
        meta[count * 2] = 20;
        meta[count * 2 + 1] = 0;
      }
      in_off += 5 + rec_len;
      count += 1;
      continue;
    }
    if (type != 23 || rec_len < 16) return -1;
    const std::size_t inner_len = rec_len - 16;
    if (out == nullptr || out_off + inner_len > out_cap) break;
    std::uint8_t nonce[12];
    nonce_from_seq(iv, seq_io, nonce);
    bump_seq(seq_io);
    std::uint8_t* plain = out + out_off;
    if (gcm_crypt(*ctx, nonce, 12, in + in_off, 5, in + in_off + 5, rec_len, plain, false) != 0) return -1;
    std::size_t idx = inner_len;
    while (idx > 0 && plain[idx - 1] == 0) idx -= 1;
    if (idx == 0) return -1;
    const std::uint32_t inner_type = plain[idx - 1];
    const std::uint32_t plain_len = static_cast<std::uint32_t>(idx - 1);
    if (meta != nullptr) {
      meta[count * 2] = inner_type;
      meta[count * 2 + 1] = plain_len;
    }
    out_off += plain_len;
    in_off += 5 + rec_len;
    count += 1;
    if (inner_type == 22) break;
  }
  *consumed = static_cast<std::uint32_t>(in_off);
  return static_cast<std::int32_t>(count);
}

std::int32_t tls12_open_records(std::int32_t id,
                                const std::uint8_t* implicit_iv,
                                std::uint32_t* seq_io,
                                const std::uint8_t* in,
                                std::size_t in_len,
                                std::uint8_t* out,
                                std::size_t out_cap,
                                std::uint32_t* meta,
                                std::uint32_t max_records,
                                std::uint32_t* consumed) noexcept {
  Ctx* ctx = lookup(id);
  if (ctx == nullptr || implicit_iv == nullptr || seq_io == nullptr || consumed == nullptr) return -1;
  std::size_t in_off = 0;
  std::size_t out_off = 0;
  std::uint32_t count = 0;
  while (count < max_records && in_off + 5 <= in_len) {
    const std::uint8_t type = in[in_off];
    const std::size_t rec_len = (static_cast<std::size_t>(in[in_off + 3]) << 8) | in[in_off + 4];
    if (rec_len > kRecordLimit) return -2;
    if (in_off + 5 + rec_len > in_len) break;
    if (rec_len < 24) return -1;
    const std::size_t pt_len = rec_len - 24;
    if (out_off + pt_len > out_cap) break;
    std::uint8_t nonce[12];
    std::memcpy(nonce, implicit_iv, 4);
    std::memcpy(nonce + 4, in + in_off + 5, 8);
    std::uint8_t aad[13];
    store_be64(aad, seq_of(seq_io));
    aad[8] = type;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = static_cast<std::uint8_t>(pt_len >> 8);
    aad[12] = static_cast<std::uint8_t>(pt_len);
    bump_seq(seq_io);
    if (gcm_crypt(*ctx, nonce, 12, aad, 13, in + in_off + 13, rec_len - 8, out + out_off, false) != 0) return -1;
    if (meta != nullptr) {
      meta[count * 2] = type;
      meta[count * 2 + 1] = static_cast<std::uint32_t>(pt_len);
    }
    out_off += pt_len;
    in_off += 5 + rec_len;
    count += 1;
    if (type == 22) break;
  }
  *consumed = static_cast<std::uint32_t>(in_off);
  return static_cast<std::int32_t>(count);
}

}  // namespace wormhole::wasm_net
