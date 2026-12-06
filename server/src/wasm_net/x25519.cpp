#include "x25519.hpp"

#include <cstdint>

namespace wormhole::wasm_net {
namespace {

// 10-limb radix-2^25.5 field element (Ref10 style: 26, 25, 26, 25, ... bits).
using fe = std::int32_t[10];

inline std::uint64_t load_le32(const std::uint8_t* p) noexcept {
  return static_cast<std::uint64_t>(p[0]) |
         (static_cast<std::uint64_t>(p[1]) << 8) |
         (static_cast<std::uint64_t>(p[2]) << 16) |
         (static_cast<std::uint64_t>(p[3]) << 24);
}

inline std::uint64_t load_le24(const std::uint8_t* p) noexcept {
  return static_cast<std::uint64_t>(p[0]) |
         (static_cast<std::uint64_t>(p[1]) << 8) |
         (static_cast<std::uint64_t>(p[2]) << 16);
}

inline void fe_copy(fe h, const fe f) noexcept {
  for (int i = 0; i < 10; ++i) h[i] = f[i];
}

inline void fe_0(fe h) noexcept {
  for (int i = 0; i < 10; ++i) h[i] = 0;
}

inline void fe_1(fe h) noexcept {
  h[0] = 1;
  for (int i = 1; i < 10; ++i) h[i] = 0;
}

inline void fe_add(fe h, const fe f, const fe g) noexcept {
  for (int i = 0; i < 10; ++i) h[i] = f[i] + g[i];
}

inline void fe_sub(fe h, const fe f, const fe g) noexcept {
  for (int i = 0; i < 10; ++i) h[i] = f[i] - g[i];
}

inline void fe_cswap(fe f, fe g, unsigned int b) noexcept {
  const std::int32_t mask = -static_cast<std::int32_t>(b & 1u);
  for (int i = 0; i < 10; ++i) {
    const std::int32_t x = mask & (f[i] ^ g[i]);
    f[i] ^= x;
    g[i] ^= x;
  }
}

inline void fe_frombytes(fe h, const std::uint8_t* s) noexcept {
  std::int64_t h0 = static_cast<std::int64_t>(load_le32(s));
  std::int64_t h1 = static_cast<std::int64_t>(load_le24(s + 4) << 6);
  std::int64_t h2 = static_cast<std::int64_t>(load_le24(s + 7) << 5);
  std::int64_t h3 = static_cast<std::int64_t>(load_le24(s + 10) << 3);
  std::int64_t h4 = static_cast<std::int64_t>(load_le24(s + 13) << 2);
  std::int64_t h5 = static_cast<std::int64_t>(load_le32(s + 16));
  std::int64_t h6 = static_cast<std::int64_t>(load_le24(s + 20) << 7);
  std::int64_t h7 = static_cast<std::int64_t>(load_le24(s + 23) << 5);
  std::int64_t h8 = static_cast<std::int64_t>(load_le24(s + 26) << 4);
  std::int64_t h9 = static_cast<std::int64_t>((load_le24(s + 29) & 0x7FFFFFu) << 2);
  std::int64_t c0, c1, c2, c3, c4, c5, c6, c7, c8, c9;

  c9 = (h9 + (1LL << 24)) >> 25; h0 += c9 * 19; h9 -= c9 << 25;
  c1 = (h1 + (1LL << 24)) >> 25; h2 += c1; h1 -= c1 << 25;
  c3 = (h3 + (1LL << 24)) >> 25; h4 += c3; h3 -= c3 << 25;
  c5 = (h5 + (1LL << 24)) >> 25; h6 += c5; h5 -= c5 << 25;
  c7 = (h7 + (1LL << 24)) >> 25; h8 += c7; h7 -= c7 << 25;

  c0 = (h0 + (1LL << 25)) >> 26; h1 += c0; h0 -= c0 << 26;
  c2 = (h2 + (1LL << 25)) >> 26; h3 += c2; h2 -= c2 << 26;
  c4 = (h4 + (1LL << 25)) >> 26; h5 += c4; h4 -= c4 << 26;
  c6 = (h6 + (1LL << 25)) >> 26; h7 += c6; h6 -= c6 << 26;
  c8 = (h8 + (1LL << 25)) >> 26; h9 += c8; h8 -= c8 << 26;

  h[0] = static_cast<std::int32_t>(h0); h[1] = static_cast<std::int32_t>(h1);
  h[2] = static_cast<std::int32_t>(h2); h[3] = static_cast<std::int32_t>(h3);
  h[4] = static_cast<std::int32_t>(h4); h[5] = static_cast<std::int32_t>(h5);
  h[6] = static_cast<std::int32_t>(h6); h[7] = static_cast<std::int32_t>(h7);
  h[8] = static_cast<std::int32_t>(h8); h[9] = static_cast<std::int32_t>(h9);
}

inline void fe_tobytes(std::uint8_t* s, const fe h) noexcept {
  std::int32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
  std::int32_t h5 = h[5], h6 = h[6], h7 = h[7], h8 = h[8], h9 = h[9];

  // First floor-carry so all limbs are non-negative (h in [0, 2p)).
  std::int32_t c0 = h0 >> 26; h1 += c0; h0 -= c0 << 26;
  std::int32_t c1 = h1 >> 25; h2 += c1; h1 -= c1 << 25;
  std::int32_t c2 = h2 >> 26; h3 += c2; h2 -= c2 << 26;
  std::int32_t c3 = h3 >> 25; h4 += c3; h3 -= c3 << 25;
  std::int32_t c4 = h4 >> 26; h5 += c4; h4 -= c4 << 26;
  std::int32_t c5 = h5 >> 25; h6 += c5; h5 -= c5 << 25;
  std::int32_t c6 = h6 >> 26; h7 += c6; h6 -= c6 << 26;
  std::int32_t c7 = h7 >> 25; h8 += c7; h7 -= c7 << 25;
  std::int32_t c8 = h8 >> 26; h9 += c8; h8 -= c8 << 26;
  std::int32_t c9 = h9 >> 25; h0 += 19 * c9; h9 -= c9 << 25;
  c0 = h0 >> 26; h1 += c0; h0 -= c0 << 26;

  std::int32_t q = (19 * h9 + (1 << 24)) >> 25;
  q = (h0 + q) >> 26; q = (h1 + q) >> 25; q = (h2 + q) >> 26;
  q = (h3 + q) >> 25; q = (h4 + q) >> 26; q = (h5 + q) >> 25;
  q = (h6 + q) >> 26; q = (h7 + q) >> 25; q = (h8 + q) >> 26;
  q = (h9 + q) >> 25;

  h0 += 19 * q;
  c0 = h0 >> 26; h1 += c0; h0 -= c0 << 26;
  c1 = h1 >> 25; h2 += c1; h1 -= c1 << 25;
  c2 = h2 >> 26; h3 += c2; h2 -= c2 << 26;
  c3 = h3 >> 25; h4 += c3; h3 -= c3 << 25;
  c4 = h4 >> 26; h5 += c4; h4 -= c4 << 26;
  c5 = h5 >> 25; h6 += c5; h5 -= c5 << 25;
  c6 = h6 >> 26; h7 += c6; h6 -= c6 << 26;
  c7 = h7 >> 25; h8 += c7; h7 -= c7 << 25;
  c8 = h8 >> 26; h9 += c8; h8 -= c8 << 26;
  c9 = h9 >> 25; h9 -= c9 << 25;

  s[0]  = static_cast<std::uint8_t>(h0);
  s[1]  = static_cast<std::uint8_t>(h0 >> 8);
  s[2]  = static_cast<std::uint8_t>(h0 >> 16);
  s[3]  = static_cast<std::uint8_t>((h0 >> 24) | (h1 << 2));
  s[4]  = static_cast<std::uint8_t>(h1 >> 6);
  s[5]  = static_cast<std::uint8_t>(h1 >> 14);
  s[6]  = static_cast<std::uint8_t>((h1 >> 22) | (h2 << 3));
  s[7]  = static_cast<std::uint8_t>(h2 >> 5);
  s[8]  = static_cast<std::uint8_t>(h2 >> 13);
  s[9]  = static_cast<std::uint8_t>((h2 >> 21) | (h3 << 5));
  s[10] = static_cast<std::uint8_t>(h3 >> 3);
  s[11] = static_cast<std::uint8_t>(h3 >> 11);
  s[12] = static_cast<std::uint8_t>((h3 >> 19) | (h4 << 6));
  s[13] = static_cast<std::uint8_t>(h4 >> 2);
  s[14] = static_cast<std::uint8_t>(h4 >> 10);
  s[15] = static_cast<std::uint8_t>(h4 >> 18);
  s[16] = static_cast<std::uint8_t>(h5);
  s[17] = static_cast<std::uint8_t>(h5 >> 8);
  s[18] = static_cast<std::uint8_t>(h5 >> 16);
  s[19] = static_cast<std::uint8_t>((h5 >> 24) | (h6 << 1));
  s[20] = static_cast<std::uint8_t>(h6 >> 7);
  s[21] = static_cast<std::uint8_t>(h6 >> 15);
  s[22] = static_cast<std::uint8_t>((h6 >> 23) | (h7 << 3));
  s[23] = static_cast<std::uint8_t>(h7 >> 5);
  s[24] = static_cast<std::uint8_t>(h7 >> 13);
  s[25] = static_cast<std::uint8_t>((h7 >> 21) | (h8 << 4));
  s[26] = static_cast<std::uint8_t>(h8 >> 4);
  s[27] = static_cast<std::uint8_t>(h8 >> 12);
  s[28] = static_cast<std::uint8_t>((h8 >> 20) | (h9 << 6));
  s[29] = static_cast<std::uint8_t>(h9 >> 2);
  s[30] = static_cast<std::uint8_t>(h9 >> 10);
  s[31] = static_cast<std::uint8_t>(h9 >> 18);
}

inline void fe_carry(fe h, std::int64_t h0, std::int64_t h1, std::int64_t h2,
                     std::int64_t h3, std::int64_t h4, std::int64_t h5,
                     std::int64_t h6, std::int64_t h7, std::int64_t h8,
                     std::int64_t h9) noexcept {
  std::int64_t c0, c1, c2, c3, c4, c5, c6, c7, c8, c9;
  c0 = (h0 + (1LL << 25)) >> 26; h1 += c0; h0 -= c0 << 26;
  c4 = (h4 + (1LL << 25)) >> 26; h5 += c4; h4 -= c4 << 26;
  c1 = (h1 + (1LL << 24)) >> 25; h2 += c1; h1 -= c1 << 25;
  c5 = (h5 + (1LL << 24)) >> 25; h6 += c5; h5 -= c5 << 25;
  c2 = (h2 + (1LL << 25)) >> 26; h3 += c2; h2 -= c2 << 26;
  c6 = (h6 + (1LL << 25)) >> 26; h7 += c6; h6 -= c6 << 26;
  c3 = (h3 + (1LL << 24)) >> 25; h4 += c3; h3 -= c3 << 25;
  c7 = (h7 + (1LL << 24)) >> 25; h8 += c7; h7 -= c7 << 25;
  c4 = (h4 + (1LL << 25)) >> 26; h5 += c4; h4 -= c4 << 26;
  c8 = (h8 + (1LL << 25)) >> 26; h9 += c8; h8 -= c8 << 26;
  c9 = (h9 + (1LL << 24)) >> 25; h0 += c9 * 19; h9 -= c9 << 25;
  c0 = (h0 + (1LL << 25)) >> 26; h1 += c0; h0 -= c0 << 26;

  h[0] = static_cast<std::int32_t>(h0); h[1] = static_cast<std::int32_t>(h1);
  h[2] = static_cast<std::int32_t>(h2); h[3] = static_cast<std::int32_t>(h3);
  h[4] = static_cast<std::int32_t>(h4); h[5] = static_cast<std::int32_t>(h5);
  h[6] = static_cast<std::int32_t>(h6); h[7] = static_cast<std::int32_t>(h7);
  h[8] = static_cast<std::int32_t>(h8); h[9] = static_cast<std::int32_t>(h9);
}

void fe_mul(fe h, const fe f, const fe g) noexcept {
  const std::int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  const std::int64_t f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];
  const std::int64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
  const std::int64_t g5 = g[5], g6 = g[6], g7 = g[7], g8 = g[8], g9 = g[9];

  const std::int64_t g1_19 = 19 * g1, g2_19 = 19 * g2, g3_19 = 19 * g3;
  const std::int64_t g4_19 = 19 * g4, g5_19 = 19 * g5, g6_19 = 19 * g6;
  const std::int64_t g7_19 = 19 * g7, g8_19 = 19 * g8, g9_19 = 19 * g9;
  const std::int64_t f1_2 = 2 * f1, f3_2 = 2 * f3, f5_2 = 2 * f5, f7_2 = 2 * f7, f9_2 = 2 * f9;

  const std::int64_t h0 = f0*g0 + f1_2*g9_19 + f2*g8_19 + f3_2*g7_19 + f4*g6_19 + f5_2*g5_19 + f6*g4_19 + f7_2*g3_19 + f8*g2_19 + f9_2*g1_19;
  const std::int64_t h1 = f0*g1 + f1*g0    + f2*g9_19 + f3*g8_19   + f4*g7_19 + f5*g6_19   + f6*g5_19 + f7*g4_19   + f8*g3_19 + f9*g2_19;
  const std::int64_t h2 = f0*g2 + f1_2*g1  + f2*g0    + f3_2*g9_19 + f4*g8_19 + f5_2*g7_19 + f6*g6_19 + f7_2*g5_19 + f8*g4_19 + f9_2*g3_19;
  const std::int64_t h3 = f0*g3 + f1*g2    + f2*g1    + f3*g0      + f4*g9_19 + f5*g8_19   + f6*g7_19 + f7*g6_19   + f8*g5_19 + f9*g4_19;
  const std::int64_t h4 = f0*g4 + f1_2*g3  + f2*g2    + f3_2*g1    + f4*g0    + f5_2*g9_19 + f6*g8_19 + f7_2*g7_19 + f8*g6_19 + f9_2*g5_19;
  const std::int64_t h5 = f0*g5 + f1*g4    + f2*g3    + f3*g2      + f4*g1    + f5*g0      + f6*g9_19 + f7*g8_19   + f8*g7_19 + f9*g6_19;
  const std::int64_t h6 = f0*g6 + f1_2*g5  + f2*g4    + f3_2*g3    + f4*g2    + f5_2*g1    + f6*g0    + f7_2*g9_19 + f8*g8_19 + f9_2*g7_19;
  const std::int64_t h7 = f0*g7 + f1*g6    + f2*g5    + f3*g4      + f4*g3    + f5*g2      + f6*g1    + f7*g0      + f8*g9_19 + f9*g8_19;
  const std::int64_t h8 = f0*g8 + f1_2*g7  + f2*g6    + f3_2*g5    + f4*g4    + f5_2*g3    + f6*g2    + f7_2*g1    + f8*g0    + f9_2*g9_19;
  const std::int64_t h9 = f0*g9 + f1*g8    + f2*g7    + f3*g6      + f4*g5    + f5*g4      + f6*g3    + f7*g2      + f8*g1    + f9*g0;

  fe_carry(h, h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

void fe_sq(fe h, const fe f) noexcept {
  const std::int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  const std::int64_t f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];
  const std::int64_t f0_2 = 2 * f0, f1_2 = 2 * f1, f2_2 = 2 * f2, f3_2 = 2 * f3, f4_2 = 2 * f4;
  const std::int64_t f5_2 = 2 * f5, f6_2 = 2 * f6, f7_2 = 2 * f7;
  const std::int64_t f5_38 = 38 * f5, f6_19 = 19 * f6, f7_38 = 38 * f7, f8_19 = 19 * f8, f9_38 = 38 * f9;

  const std::int64_t h0 = f0*f0   + f1_2*f9_38 + f2_2*f8_19 + f3_2*f7_38 + f4_2*f6_19 + f5*f5_38;
  const std::int64_t h1 = f0_2*f1 + f2*f9_38   + f3_2*f8_19 + f4*f7_38   + f5_2*f6_19;
  const std::int64_t h2 = f0_2*f2 + f1_2*f1    + f3_2*f9_38 + f4_2*f8_19 + f5_2*f7_38 + f6*f6_19;
  const std::int64_t h3 = f0_2*f3 + f1_2*f2    + f4*f9_38   + f5_2*f8_19 + f6*f7_38;
  const std::int64_t h4 = f0_2*f4 + f1_2*f3_2  + f2*f2      + f5_2*f9_38 + f6_2*f8_19 + f7*f7_38;
  const std::int64_t h5 = f0_2*f5 + f1_2*f4    + f2_2*f3    + f6*f9_38   + f7_2*f8_19;
  const std::int64_t h6 = f0_2*f6 + f1_2*f5_2  + f2_2*f4    + f3_2*f3    + f7_2*f9_38 + f8*f8_19;
  const std::int64_t h7 = f0_2*f7 + f1_2*f6    + f2_2*f5    + f3_2*f4    + f8*f9_38;
  const std::int64_t h8 = f0_2*f8 + f1_2*f7_2  + f2_2*f6    + f3_2*f5_2  + f4*f4      + f9*f9_38;
  const std::int64_t h9 = f0_2*f9 + f1_2*f8    + f2_2*f7    + f3_2*f6    + f4_2*f5;

  fe_carry(h, h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

inline void fe_mul121666(fe h, const fe f) noexcept {
  const std::int64_t h0 = static_cast<std::int64_t>(f[0]) * 121666;
  const std::int64_t h1 = static_cast<std::int64_t>(f[1]) * 121666;
  const std::int64_t h2 = static_cast<std::int64_t>(f[2]) * 121666;
  const std::int64_t h3 = static_cast<std::int64_t>(f[3]) * 121666;
  const std::int64_t h4 = static_cast<std::int64_t>(f[4]) * 121666;
  const std::int64_t h5 = static_cast<std::int64_t>(f[5]) * 121666;
  const std::int64_t h6 = static_cast<std::int64_t>(f[6]) * 121666;
  const std::int64_t h7 = static_cast<std::int64_t>(f[7]) * 121666;
  const std::int64_t h8 = static_cast<std::int64_t>(f[8]) * 121666;
  const std::int64_t h9 = static_cast<std::int64_t>(f[9]) * 121666;
  fe_carry(h, h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

void fe_invert(fe out, const fe z) noexcept {
  fe t0, t1, t2, t3;
  fe_sq(t0, z);
  fe_sq(t1, t0);
  fe_sq(t1, t1);
  fe_mul(t1, z, t1);
  fe_mul(t0, t0, t1);
  fe_sq(t2, t0);
  fe_mul(t1, t1, t2);
  fe_sq(t2, t1);
  for (int i = 1; i < 5; ++i) fe_sq(t2, t2);
  fe_mul(t1, t2, t1);
  fe_sq(t2, t1);
  for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
  fe_mul(t2, t2, t1);
  fe_sq(t3, t2);
  for (int i = 1; i < 20; ++i) fe_sq(t3, t3);
  fe_mul(t2, t3, t2);
  fe_sq(t2, t2);
  for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
  fe_mul(t1, t2, t1);
  fe_sq(t2, t1);
  for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
  fe_mul(t2, t2, t1);
  fe_sq(t3, t2);
  for (int i = 1; i < 100; ++i) fe_sq(t3, t3);
  fe_mul(t2, t3, t2);
  fe_sq(t2, t2);
  for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
  fe_mul(t1, t2, t1);
  fe_sq(t1, t1);
  for (int i = 1; i < 5; ++i) fe_sq(t1, t1);
  fe_mul(out, t1, t0);
}

}  // namespace

void x25519_scalarmult(const std::uint8_t* scalar, const std::uint8_t* u_coord, std::uint8_t* out) noexcept {
  std::uint8_t e[32];
  for (int i = 0; i < 32; ++i) e[i] = scalar[i];
  e[0] &= 248;
  e[31] &= 127;
  e[31] |= 64;

  fe x1, x2, z2, x3, z3, tmp0, tmp1;
  fe_frombytes(x1, u_coord);
  fe_1(x2);
  fe_0(z2);
  fe_copy(x3, x1);
  fe_1(z3);

  unsigned int swap = 0;
  for (int pos = 254; pos >= 0; --pos) {
    const unsigned int b = (e[pos >> 3] >> (pos & 7)) & 1u;
    swap ^= b;
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    swap = b;

    fe_sub(tmp0, x3, z3);
    fe_sub(tmp1, x2, z2);
    fe_add(x2, x2, z2);
    fe_add(z2, x3, z3);
    fe_mul(z3, tmp0, x2);
    fe_mul(z2, z2, tmp1);
    fe_sq(tmp0, tmp1);
    fe_sq(tmp1, x2);
    fe_add(x3, z3, z2);
    fe_sub(z2, z3, z2);
    fe_mul(x2, tmp1, tmp0);
    fe_sub(tmp1, tmp1, tmp0);
    fe_sq(z2, z2);
    fe_mul121666(z3, tmp1);
    fe_sq(x3, x3);
    fe_add(tmp0, tmp0, z3);
    fe_mul(z3, x1, z2);
    fe_mul(z2, tmp1, tmp0);
  }

  fe_cswap(x2, x3, swap);
  fe_cswap(z2, z3, swap);

  fe_invert(z2, z2);
  fe_mul(x2, x2, z2);
  fe_tobytes(out, x2);
}

}  // namespace wormhole::wasm_net
