// Bitsliced AES-CTR (8 blocks) and 4-bit GHASH. Compiled only with -msimd128.

v128_t vx(v128_t a, v128_t b) noexcept { return wasm_v128_xor(a, b); }
v128_t va(v128_t a, v128_t b) noexcept { return wasm_v128_and(a, b); }
v128_t vn(v128_t a) noexcept { return wasm_v128_not(a); }

v128_t gf_shr1(v128_t v) noexcept {
  const v128_t shr = wasm_u8x16_shr(v, 1);
  const v128_t carry_src = wasm_i8x16_shl(wasm_v128_and(v, wasm_i8x16_splat(1)), 7);
  const v128_t carry = wasm_i8x16_shuffle(carry_src, wasm_i32x4_splat(0), 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                          13, 14);
  v128_t shifted = wasm_v128_or(shr, carry);
  const int bit = static_cast<int>(wasm_u8x16_extract_lane(v, 15) & 1u);
  const v128_t e1 = wasm_u8x16_make(0xe1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  return wasm_v128_xor(shifted, wasm_v128_and(e1, wasm_i32x4_splat(-bit)));
}

void build_ghash_table(std::uint8_t* table, const std::uint8_t h[16]) noexcept {
  v128_t base = wasm_v128_load(h);
  for (int byte = 0; byte < 16; ++byte) {
    v128_t pows[8];
    pows[0] = base;
    for (int k = 1; k < 8; ++k) pows[k] = gf_shr1(pows[k - 1]);
    std::uint8_t* hi = table + static_cast<std::size_t>(byte * 2) * 256;
    std::uint8_t* lo = hi + 256;
    for (int nibble = 0; nibble < 16; ++nibble) {
      v128_t acc = wasm_i32x4_splat(0);
      if (nibble & 8) acc = vx(acc, pows[0]);
      if (nibble & 4) acc = vx(acc, pows[1]);
      if (nibble & 2) acc = vx(acc, pows[2]);
      if (nibble & 1) acc = vx(acc, pows[3]);
      wasm_v128_store(hi + nibble * 16, acc);
      acc = wasm_i32x4_splat(0);
      if (nibble & 8) acc = vx(acc, pows[4]);
      if (nibble & 4) acc = vx(acc, pows[5]);
      if (nibble & 2) acc = vx(acc, pows[6]);
      if (nibble & 1) acc = vx(acc, pows[7]);
      wasm_v128_store(lo + nibble * 16, acc);
    }
    base = gf_shr1(pows[7]);
  }
}

void mul_h_simd(std::uint8_t y[16], const std::uint8_t* table) noexcept {
  v128_t acc = wasm_i32x4_splat(0);
  for (int i = 0; i < 16; ++i) {
    const unsigned b = y[i];
    const std::uint8_t* hi = table + (static_cast<std::size_t>(2 * i) * 16u + (b >> 4)) * 16u;
    const std::uint8_t* lo = table + (static_cast<std::size_t>(2 * i + 1) * 16u + (b & 15u)) * 16u;
    acc = vx(acc, wasm_v128_load(hi));
    acc = vx(acc, wasm_v128_load(lo));
  }
  wasm_v128_store(y, acc);
}

void swapn(v128_t& x, v128_t& y, std::uint32_t cl, std::uint32_t ch, int s) noexcept {
  const v128_t clv = wasm_u32x4_splat(cl);
  const v128_t chv = wasm_u32x4_splat(ch);
  const v128_t a = x;
  const v128_t b = y;
  x = wasm_v128_or(va(a, clv), wasm_i32x4_shl(va(b, clv), s));
  y = wasm_v128_or(wasm_u32x4_shr(va(a, chv), s), va(b, chv));
}

void ortho(v128_t q[8]) noexcept {
  swapn(q[0], q[1], 0x55555555u, 0xaaaaaaaau, 1);
  swapn(q[2], q[3], 0x55555555u, 0xaaaaaaaau, 1);
  swapn(q[4], q[5], 0x55555555u, 0xaaaaaaaau, 1);
  swapn(q[6], q[7], 0x55555555u, 0xaaaaaaaau, 1);
  swapn(q[0], q[2], 0x33333333u, 0xccccccccu, 2);
  swapn(q[1], q[3], 0x33333333u, 0xccccccccu, 2);
  swapn(q[4], q[6], 0x33333333u, 0xccccccccu, 2);
  swapn(q[5], q[7], 0x33333333u, 0xccccccccu, 2);
  swapn(q[0], q[4], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swapn(q[1], q[5], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swapn(q[2], q[6], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swapn(q[3], q[7], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
}

void ortho_u32(std::uint32_t* q) noexcept {
  auto swap = [](std::uint32_t& x, std::uint32_t& y, std::uint32_t cl, std::uint32_t ch, int s) {
    const std::uint32_t a = x;
    const std::uint32_t b = y;
    x = (a & cl) | ((b & cl) << s);
    y = ((a & ch) >> s) | (b & ch);
  };
  swap(q[0], q[1], 0x55555555u, 0xaaaaaaaau, 1);
  swap(q[2], q[3], 0x55555555u, 0xaaaaaaaau, 1);
  swap(q[4], q[5], 0x55555555u, 0xaaaaaaaau, 1);
  swap(q[6], q[7], 0x55555555u, 0xaaaaaaaau, 1);
  swap(q[0], q[2], 0x33333333u, 0xccccccccu, 2);
  swap(q[1], q[3], 0x33333333u, 0xccccccccu, 2);
  swap(q[4], q[6], 0x33333333u, 0xccccccccu, 2);
  swap(q[5], q[7], 0x33333333u, 0xccccccccu, 2);
  swap(q[0], q[4], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swap(q[1], q[5], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swap(q[2], q[6], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
  swap(q[3], q[7], 0x0f0f0f0fu, 0xf0f0f0f0u, 4);
}

void bitslice_sbox(v128_t q[8]) noexcept {
  const v128_t x0 = q[7];
  const v128_t x1 = q[6];
  const v128_t x2 = q[5];
  const v128_t x3 = q[4];
  const v128_t x4 = q[3];
  const v128_t x5 = q[2];
  const v128_t x6 = q[1];
  const v128_t x7 = q[0];

  const v128_t y14 = vx(x3, x5);
  const v128_t y13 = vx(x0, x6);
  const v128_t y9 = vx(x0, x3);
  const v128_t y8 = vx(x0, x5);
  const v128_t t0 = vx(x1, x2);
  const v128_t y1 = vx(t0, x7);
  const v128_t y4 = vx(y1, x3);
  const v128_t y12 = vx(y13, y14);
  const v128_t y2 = vx(y1, x0);
  const v128_t y5 = vx(y1, x6);
  const v128_t y3 = vx(y5, y8);
  const v128_t t1 = vx(x4, y12);
  const v128_t y15 = vx(t1, x5);
  const v128_t y20 = vx(t1, x1);
  const v128_t y6 = vx(y15, x7);
  const v128_t y10 = vx(y15, t0);
  const v128_t y11 = vx(y20, y9);
  const v128_t y7 = vx(x7, y11);
  const v128_t y17 = vx(y10, y11);
  const v128_t y19 = vx(y10, y8);
  const v128_t y16 = vx(t0, y11);
  const v128_t y21 = vx(y13, y16);
  const v128_t y18 = vx(x0, y16);

  const v128_t t2 = va(y12, y15);
  const v128_t t3 = va(y3, y6);
  const v128_t t4 = vx(t3, t2);
  const v128_t t5 = va(y4, x7);
  const v128_t t6 = vx(t5, t2);
  const v128_t t7 = va(y13, y16);
  const v128_t t8 = va(y5, y1);
  const v128_t t9 = vx(t8, t7);
  const v128_t t10 = va(y2, y7);
  const v128_t t11 = vx(t10, t7);
  const v128_t t12 = va(y9, y11);
  const v128_t t13 = va(y14, y17);
  const v128_t t14 = vx(t13, t12);
  const v128_t t15 = va(y8, y10);
  const v128_t t16 = vx(t15, t12);
  const v128_t t17 = vx(t4, t14);
  const v128_t t18 = vx(t6, t16);
  const v128_t t19 = vx(t9, t14);
  const v128_t t20 = vx(t11, t16);
  const v128_t t21 = vx(t17, y20);
  const v128_t t22 = vx(t18, y19);
  const v128_t t23 = vx(t19, y21);
  const v128_t t24 = vx(t20, y18);

  const v128_t t25 = vx(t21, t22);
  const v128_t t26 = va(t21, t23);
  const v128_t t27 = vx(t24, t26);
  const v128_t t28 = va(t25, t27);
  const v128_t t29 = vx(t28, t22);
  const v128_t t30 = vx(t23, t24);
  const v128_t t31 = vx(t22, t26);
  const v128_t t32 = va(t31, t30);
  const v128_t t33 = vx(t32, t24);
  const v128_t t34 = vx(t23, t33);
  const v128_t t35 = vx(t27, t33);
  const v128_t t36 = va(t24, t35);
  const v128_t t37 = vx(t36, t34);
  const v128_t t38 = vx(t27, t36);
  const v128_t t39 = va(t29, t38);
  const v128_t t40 = vx(t25, t39);

  const v128_t t41 = vx(t40, t37);
  const v128_t t42 = vx(t29, t33);
  const v128_t t43 = vx(t29, t40);
  const v128_t t44 = vx(t33, t37);
  const v128_t t45 = vx(t42, t41);
  const v128_t z0 = va(t44, y15);
  const v128_t z1 = va(t37, y6);
  const v128_t z2 = va(t33, x7);
  const v128_t z3 = va(t43, y16);
  const v128_t z4 = va(t40, y1);
  const v128_t z5 = va(t29, y7);
  const v128_t z6 = va(t42, y11);
  const v128_t z7 = va(t45, y17);
  const v128_t z8 = va(t41, y10);
  const v128_t z9 = va(t44, y12);
  const v128_t z10 = va(t37, y3);
  const v128_t z11 = va(t33, y4);
  const v128_t z12 = va(t43, y13);
  const v128_t z13 = va(t40, y5);
  const v128_t z14 = va(t29, y2);
  const v128_t z15 = va(t42, y9);
  const v128_t z16 = va(t45, y14);
  const v128_t z17 = va(t41, y8);

  const v128_t t46 = vx(z15, z16);
  const v128_t t47 = vx(z10, z11);
  const v128_t t48 = vx(z5, z13);
  const v128_t t49 = vx(z9, z10);
  const v128_t t50 = vx(z2, z12);
  const v128_t t51 = vx(z2, z5);
  const v128_t t52 = vx(z7, z8);
  const v128_t t53 = vx(z0, z3);
  const v128_t t54 = vx(z6, z7);
  const v128_t t55 = vx(z16, z17);
  const v128_t t56 = vx(z12, t48);
  const v128_t t57 = vx(t50, t53);
  const v128_t t58 = vx(z4, t46);
  const v128_t t59 = vx(z3, t54);
  const v128_t t60 = vx(t46, t57);
  const v128_t t61 = vx(z14, t57);
  const v128_t t62 = vx(t52, t58);
  const v128_t t63 = vx(t49, t58);
  const v128_t t64 = vx(z4, t59);
  const v128_t t65 = vx(t61, t62);
  const v128_t t66 = vx(z1, t63);
  const v128_t s0 = vx(t59, t63);
  const v128_t s6 = vx(t56, vn(t62));
  const v128_t s7 = vx(t48, vn(t60));
  const v128_t t67 = vx(t64, t65);
  const v128_t s3 = vx(t53, t66);
  const v128_t s4 = vx(t51, t66);
  const v128_t s5 = vx(t47, t65);
  const v128_t s1 = vx(t64, vn(s3));
  const v128_t s2 = vx(t55, vn(t67));

  q[7] = s0;
  q[6] = s1;
  q[5] = s2;
  q[4] = s3;
  q[3] = s4;
  q[2] = s5;
  q[1] = s6;
  q[0] = s7;
}

void shift_rows(v128_t q[8]) noexcept {
  const v128_t m_ff = wasm_u32x4_splat(0x000000ffu);
  const v128_t m_fc = wasm_u32x4_splat(0x0000fc00u);
  const v128_t m_03 = wasm_u32x4_splat(0x00000300u);
  const v128_t m_f0 = wasm_u32x4_splat(0x00f00000u);
  const v128_t m_0f = wasm_u32x4_splat(0x000f0000u);
  const v128_t m_c0 = wasm_u32x4_splat(0xc0000000u);
  const v128_t m_3f = wasm_u32x4_splat(0x3f000000u);
  for (int i = 0; i < 8; ++i) {
    const v128_t x = q[i];
    const v128_t a = va(x, m_ff);
    const v128_t b = wasm_v128_or(wasm_u32x4_shr(va(x, m_fc), 2), wasm_i32x4_shl(va(x, m_03), 6));
    const v128_t c = wasm_v128_or(wasm_u32x4_shr(va(x, m_f0), 4), wasm_i32x4_shl(va(x, m_0f), 4));
    const v128_t d = wasm_v128_or(wasm_u32x4_shr(va(x, m_c0), 6), wasm_i32x4_shl(va(x, m_3f), 2));
    q[i] = wasm_v128_or(wasm_v128_or(a, b), wasm_v128_or(c, d));
  }
}

v128_t rot8(v128_t x) noexcept {
  return wasm_v128_or(wasm_u32x4_shr(x, 8), wasm_i32x4_shl(x, 24));
}

v128_t rotr16v(v128_t x) noexcept {
  return wasm_v128_or(wasm_u32x4_shr(x, 16), wasm_i32x4_shl(x, 16));
}

void mix_columns(v128_t q[8]) noexcept {
  const v128_t q0 = q[0];
  const v128_t q1 = q[1];
  const v128_t q2 = q[2];
  const v128_t q3 = q[3];
  const v128_t q4 = q[4];
  const v128_t q5 = q[5];
  const v128_t q6 = q[6];
  const v128_t q7 = q[7];
  const v128_t r0 = rot8(q0);
  const v128_t r1 = rot8(q1);
  const v128_t r2 = rot8(q2);
  const v128_t r3 = rot8(q3);
  const v128_t r4 = rot8(q4);
  const v128_t r5 = rot8(q5);
  const v128_t r6 = rot8(q6);
  const v128_t r7 = rot8(q7);
  q[0] = vx(vx(q7, r7), vx(r0, rotr16v(vx(q0, r0))));
  q[1] = vx(vx(vx(q0, r0), vx(q7, r7)), vx(r1, rotr16v(vx(q1, r1))));
  q[2] = vx(vx(q1, r1), vx(r2, rotr16v(vx(q2, r2))));
  q[3] = vx(vx(vx(q2, r2), vx(q7, r7)), vx(r3, rotr16v(vx(q3, r3))));
  q[4] = vx(vx(vx(q3, r3), vx(q7, r7)), vx(r4, rotr16v(vx(q4, r4))));
  q[5] = vx(vx(q4, r4), vx(r5, rotr16v(vx(q5, r5))));
  q[6] = vx(vx(q5, r5), vx(r6, rotr16v(vx(q6, r6))));
  q[7] = vx(vx(q6, r6), vx(r7, rotr16v(vx(q7, r7))));
}

void add_round_key(v128_t q[8], const std::uint32_t* sk) noexcept {
  for (int i = 0; i < 8; ++i) q[i] = vx(q[i], wasm_u32x4_splat(sk[i]));
}

std::uint32_t sub_word_bytes(std::uint32_t x) noexcept {
  return static_cast<std::uint32_t>(kSbox[x & 0xffu]) |
         (static_cast<std::uint32_t>(kSbox[(x >> 8) & 0xffu]) << 8) |
         (static_cast<std::uint32_t>(kSbox[(x >> 16) & 0xffu]) << 16) |
         (static_cast<std::uint32_t>(kSbox[(x >> 24) & 0xffu]) << 24);
}

void expand_bsk(Ctx& ctx, const std::uint8_t* key, int key_len) noexcept {
  const int nk = key_len / 4;
  const int nkf = (ctx.nr + 1) * 4;
  std::uint32_t skey[60];
  for (int i = 0; i < nk; ++i) skey[i] = load_le32(key + i * 4);
  std::uint32_t tmp = skey[nk - 1];
  int j = 0;
  int k = 0;
  for (int i = nk; i < nkf; ++i) {
    if (j == 0) {
      tmp = (tmp << 24) | (tmp >> 8);
      tmp = sub_word_bytes(tmp) ^ kRcon[k];
    } else if (nk > 6 && j == 4) {
      tmp = sub_word_bytes(tmp);
    }
    tmp ^= skey[i - nk];
    skey[i] = tmp;
    if (++j == nk) {
      j = 0;
      k += 1;
    }
  }
  for (int u = 0; u <= ctx.nr; ++u) {
    std::uint32_t q[8];
    q[0] = q[1] = skey[(u << 2) + 0];
    q[2] = q[3] = skey[(u << 2) + 1];
    q[4] = q[5] = skey[(u << 2) + 2];
    q[6] = q[7] = skey[(u << 2) + 3];
    ortho_u32(q);
    const std::uint32_t comp[4] = {
        (q[0] & 0x55555555u) | (q[1] & 0xaaaaaaaau),
        (q[2] & 0x55555555u) | (q[3] & 0xaaaaaaaau),
        (q[4] & 0x55555555u) | (q[5] & 0xaaaaaaaau),
        (q[6] & 0x55555555u) | (q[7] & 0xaaaaaaaau),
    };
    for (int t = 0; t < 4; ++t) {
      const std::uint32_t x = comp[t] & 0x55555555u;
      const std::uint32_t y = comp[t] & 0xaaaaaaaau;
      ctx.bsk[u * 8 + t * 2] = x | (x << 1);
      ctx.bsk[u * 8 + t * 2 + 1] = y | (y >> 1);
    }
  }
}

void aes_encrypt_8(const Ctx& ctx, std::uint8_t* blocks) noexcept {
  alignas(16) std::uint32_t lane[8][4];
  for (int pair = 0; pair < 4; ++pair) {
    const std::uint8_t* b0 = blocks + pair * 32;
    const std::uint8_t* b1 = b0 + 16;
    lane[0][pair] = load_le32(b0);
    lane[1][pair] = load_le32(b1);
    lane[2][pair] = load_le32(b0 + 4);
    lane[3][pair] = load_le32(b1 + 4);
    lane[4][pair] = load_le32(b0 + 8);
    lane[5][pair] = load_le32(b1 + 8);
    lane[6][pair] = load_le32(b0 + 12);
    lane[7][pair] = load_le32(b1 + 12);
  }
  v128_t q[8];
  for (int i = 0; i < 8; ++i) q[i] = wasm_v128_load(lane[i]);
  ortho(q);
  add_round_key(q, ctx.bsk);
  for (int round = 1; round < ctx.nr; ++round) {
    bitslice_sbox(q);
    shift_rows(q);
    mix_columns(q);
    add_round_key(q, ctx.bsk + round * 8);
  }
  bitslice_sbox(q);
  shift_rows(q);
  add_round_key(q, ctx.bsk + ctx.nr * 8);
  ortho(q);
  for (int i = 0; i < 8; ++i) wasm_v128_store(lane[i], q[i]);
  for (int pair = 0; pair < 4; ++pair) {
    std::uint8_t* b0 = blocks + pair * 32;
    std::uint8_t* b1 = b0 + 16;
    store_le32(b0, lane[0][pair]);
    store_le32(b1, lane[1][pair]);
    store_le32(b0 + 4, lane[2][pair]);
    store_le32(b1 + 4, lane[3][pair]);
    store_le32(b0 + 8, lane[4][pair]);
    store_le32(b1 + 8, lane[5][pair]);
    store_le32(b0 + 12, lane[6][pair]);
    store_le32(b1 + 12, lane[7][pair]);
  }
}
