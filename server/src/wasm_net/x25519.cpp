#include "x25519.hpp"

#include <cstdint>

namespace wormhole::wasm_net {
namespace {

using gf = std::int64_t[16];

constexpr gf k121665 = {0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

inline void car25519(gf o) noexcept {
  for (int i = 0; i < 16; ++i) {
    o[i] += (1LL << 16);
    const std::int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}

inline void sel25519(gf p, gf q, int b) noexcept {
  const std::int64_t c = ~(static_cast<std::int64_t>(b) - 1);
  for (int i = 0; i < 16; ++i) {
    const std::int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

inline void pack25519(std::uint8_t* o, const gf n) noexcept {
  gf m, t;
  for (int i = 0; i < 16; ++i) t[i] = n[i];
  car25519(t);
  car25519(t);
  car25519(t);
  for (int j = 0; j < 2; ++j) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; ++i) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    const int b = static_cast<int>((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    sel25519(t, m, 1 - b);
  }
  for (int i = 0; i < 16; ++i) {
    o[2 * i] = static_cast<std::uint8_t>(t[i] & 0xff);
    o[2 * i + 1] = static_cast<std::uint8_t>(t[i] >> 8);
  }
}

inline void unpack25519(gf o, const std::uint8_t* n) noexcept {
  for (int i = 0; i < 16; ++i) {
    o[i] = static_cast<std::int64_t>(n[2 * i]) + (static_cast<std::int64_t>(n[2 * i + 1]) << 8);
  }
  o[15] &= 0x7fff;
}

inline void add25519(gf o, const gf a, const gf b) noexcept {
  for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

inline void sub25519(gf o, const gf a, const gf b) noexcept {
  for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

inline void mul25519(gf o, const gf a, const gf b) noexcept {
  std::int64_t t[31] = {};
  for (int i = 0; i < 16; ++i) {
    for (int j = 0; j < 16; ++j) {
      t[i + j] += a[i] * b[j];
    }
  }
  for (int i = 0; i < 15; ++i) {
    t[i] += 38 * t[i + 16];
  }
  for (int i = 0; i < 16; ++i) o[i] = t[i];
  car25519(o);
  car25519(o);
}

inline void sq25519(gf o, const gf a) noexcept {
  mul25519(o, a, a);
}

inline void inv25519(gf o, const gf i) noexcept {
  gf c;
  for (int a = 0; a < 16; ++a) c[a] = i[a];
  for (int a = 253; a >= 0; --a) {
    sq25519(c, c);
    if (a != 2 && a != 4) mul25519(c, c, i);
  }
  for (int a = 0; a < 16; ++a) o[a] = c[a];
}

}  // namespace

void x25519_scalarmult(const std::uint8_t* scalar, const std::uint8_t* u_coord, std::uint8_t* out) noexcept {
  std::uint8_t z[32];
  for (int i = 0; i < 32; ++i) z[i] = scalar[i];
  z[0] &= 248;
  z[31] = static_cast<std::uint8_t>((z[31] & 127) | 64);

  gf x, a, b, c, d, e, f;
  unpack25519(x, u_coord);
  for (int i = 0; i < 16; ++i) {
    a[i] = 0;
    b[i] = x[i];
    c[i] = 0;
    d[i] = 0;
  }
  a[0] = 1;
  d[0] = 1;

  for (int i = 254; i >= 0; --i) {
    const int r = (z[i >> 3] >> (i & 7)) & 1;
    sel25519(a, b, r);
    sel25519(c, d, r);
    add25519(e, a, c);
    sub25519(a, a, c);
    add25519(c, b, d);
    sub25519(b, b, d);
    sq25519(d, e);
    sq25519(f, a);
    mul25519(a, c, a);
    mul25519(c, b, e);
    add25519(e, a, c);
    sub25519(a, a, c);
    sq25519(b, a);
    sub25519(c, d, f);
    mul25519(a, c, k121665);
    add25519(a, a, d);
    mul25519(c, c, a);
    mul25519(a, d, f);
    mul25519(d, b, x);
    sq25519(b, e);
    sel25519(a, b, r);
    sel25519(c, d, r);
  }

  inv25519(c, c);
  mul25519(a, a, c);
  pack25519(out, a);
}

}  // namespace wormhole::wasm_net
