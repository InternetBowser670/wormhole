#include "inflate.hpp"

#include <array>
#include <cstdlib>
#include <cstring>

namespace wormhole::wasm_net {
namespace {

constexpr std::array<std::array<std::uint32_t, 256>, 8> make_crc32_tables() noexcept {
  std::array<std::array<std::uint32_t, 256>, 8> tables{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int k = 0; k < 8; ++k) {
      c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    tables[0][i] = c;
  }
  for (int t = 1; t < 8; ++t) {
    for (std::uint32_t i = 0; i < 256; ++i) {
      const std::uint32_t prev = tables[t - 1][i];
      tables[t][i] = (prev >> 8) ^ tables[0][prev & 0xffu];
    }
  }
  return tables;
}

constexpr auto kCrcTables = make_crc32_tables();

std::uint32_t compute_crc32(const std::uint8_t* data, std::size_t len) noexcept {
  std::uint32_t c = 0xFFFFFFFFu;
  std::size_t i = 0;
  while (i + 8 <= len) {
    const std::uint32_t lo =
        static_cast<std::uint32_t>(data[i]) |
        (static_cast<std::uint32_t>(data[i + 1]) << 8) |
        (static_cast<std::uint32_t>(data[i + 2]) << 16) |
        (static_cast<std::uint32_t>(data[i + 3]) << 24);
    const std::uint32_t hi =
        static_cast<std::uint32_t>(data[i + 4]) |
        (static_cast<std::uint32_t>(data[i + 5]) << 8) |
        (static_cast<std::uint32_t>(data[i + 6]) << 16) |
        (static_cast<std::uint32_t>(data[i + 7]) << 24);
    c ^= lo;
    c = kCrcTables[7][c & 0xffu] ^
        kCrcTables[6][(c >> 8) & 0xffu] ^
        kCrcTables[5][(c >> 16) & 0xffu] ^
        kCrcTables[4][(c >> 24) & 0xffu] ^
        kCrcTables[3][hi & 0xffu] ^
        kCrcTables[2][(hi >> 8) & 0xffu] ^
        kCrcTables[1][(hi >> 16) & 0xffu] ^
        kCrcTables[0][(hi >> 24) & 0xffu];
    i += 8;
  }
  while (i < len) {
    c = kCrcTables[0][(c ^ data[i]) & 0xffu] ^ (c >> 8);
    ++i;
  }
  return c ^ 0xFFFFFFFFu;
}

std::uint32_t compute_adler32(const std::uint8_t* data, std::size_t len) noexcept {
  constexpr std::uint32_t kMod = 65521u;
  std::uint32_t s1 = 1u;
  std::uint32_t s2 = 0u;
  std::size_t i = 0;
  while (i < len) {
    const std::size_t end = (i + 5552 < len) ? (i + 5552) : len;
    for (; i < end; ++i) {
      s1 += data[i];
      s2 += s1;
    }
    s1 %= kMod;
    s2 %= kMod;
  }
  return (s2 << 16) | s1;
}

inline std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint32_t read_u32_be(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

class BitReader {
 public:
  BitReader(const std::uint8_t* data, std::size_t size, std::size_t start_pos) noexcept
      : data_(data), size_(size), pos_(start_pos) {}

  inline void refill(int min_bits) noexcept {
    while (bitcount_ < min_bits && pos_ < size_) {
      bitbuf_ |= static_cast<std::uint64_t>(data_[pos_++]) << bitcount_;
      bitcount_ += 8;
    }
  }

  inline bool read_bits(int n, std::uint32_t& out) noexcept {
    if (n == 0) {
      out = 0;
      return true;
    }
    if (bitcount_ < n) {
      refill(n);
      if (bitcount_ < n) return false;
    }
    out = static_cast<std::uint32_t>(bitbuf_ & ((1ULL << n) - 1ULL));
    bitbuf_ >>= n;
    bitcount_ -= n;
    return true;
  }

  inline std::uint64_t peek_bits_all() noexcept {
    if (bitcount_ < 15) refill(24);
    return bitbuf_;
  }

  inline int bitcount() const noexcept { return bitcount_; }

  inline void consume(int n) noexcept {
    bitbuf_ >>= n;
    bitcount_ -= n;
  }

  inline void align_byte() noexcept {
    const int discard = bitcount_ & 7;
    bitbuf_ >>= discard;
    bitcount_ -= discard;
    pos_ -= static_cast<std::size_t>(bitcount_ >> 3);
    bitbuf_ = 0;
    bitcount_ = 0;
  }

  inline bool read_bytes(std::size_t n, const std::uint8_t*& out) noexcept {
    if (n > size_ - pos_) return false;
    out = data_ + pos_;
    pos_ += n;
    return true;
  }

  std::size_t byte_pos() const noexcept { return pos_; }

 private:
  const std::uint8_t* data_;
  std::size_t size_;
  std::size_t pos_;
  std::uint64_t bitbuf_ = 0;
  int bitcount_ = 0;
};

struct HuffmanLut {
  static constexpr int kMaxBits = 15;
  static constexpr int kPrimaryBits = 9;
  static constexpr int kPrimarySize = 1 << kPrimaryBits;
  static constexpr int kPrimaryMask = kPrimarySize - 1;
  static constexpr std::size_t kMaxSubEntries = 2048;

  // Primary entry:
  //   0 -> invalid
  //   bit 31 == 0 -> (len << 16) | sym
  //   bit 31 == 1 -> 0x80000000u | (sub_bits << 16) | sub_offset
  std::uint32_t primary[kPrimarySize];
  std::uint32_t subtable[kMaxSubEntries];

  static inline std::uint32_t bit_reverse(std::uint32_t code, int len) noexcept {
    std::uint32_t rev = 0;
    for (int i = 0; i < len; ++i) {
      rev = (rev << 1) | (code & 1u);
      code >>= 1;
    }
    return rev;
  }

  bool build(const std::uint8_t* lengths, int num_syms) noexcept {
    if (num_syms <= 0 || num_syms > 288) return false;
    std::uint16_t count[kMaxBits + 1] = {};
    int nonzero = 0;
    for (int i = 0; i < num_syms; ++i) {
      const int len = lengths[i];
      if (len > kMaxBits) return false;
      if (len > 0) {
        ++count[len];
        ++nonzero;
      }
    }

    if (nonzero == 0) {
      std::memset(primary, 0, sizeof(primary));
      return true;
    }

    int left = 1;
    for (int len = 1; len <= kMaxBits; ++len) {
      left <<= 1;
      left -= count[len];
      if (left < 0) return false;
    }

    std::uint32_t next_code[kMaxBits + 1] = {};
    std::uint32_t code = 0;
    for (int bits = 1; bits <= kMaxBits; ++bits) {
      code = (code + count[bits - 1]) << 1;
      next_code[bits] = code;
    }

    std::memset(primary, 0, sizeof(primary));

    std::uint8_t sub_max_len[kPrimarySize] = {};
    std::uint16_t sym_rev[288] = {};

    for (int sym = 0; sym < num_syms; ++sym) {
      const int len = lengths[sym];
      if (len == 0) continue;
      const std::uint32_t c = next_code[len]++;
      const std::uint32_t rev = bit_reverse(c, len);
      sym_rev[sym] = static_cast<std::uint16_t>(rev);

      if (len <= kPrimaryBits) {
        const std::uint32_t entry = (static_cast<std::uint32_t>(len) << 16) | static_cast<std::uint32_t>(sym);
        const std::uint32_t step = 1u << len;
        for (std::uint32_t slot = rev; slot < kPrimarySize; slot += step) {
          primary[slot] = entry;
        }
      } else {
        const std::uint32_t prefix = rev & kPrimaryMask;
        if (len > sub_max_len[prefix]) {
          sub_max_len[prefix] = static_cast<std::uint8_t>(len);
        }
      }
    }

    std::size_t sub_used = 0;
    for (std::uint32_t prefix = 0; prefix < kPrimarySize; ++prefix) {
      if (sub_max_len[prefix] == 0) continue;
      const int sub_bits = sub_max_len[prefix] - kPrimaryBits;
      const std::size_t sub_size = static_cast<std::size_t>(1u) << sub_bits;
      if (sub_used + sub_size > kMaxSubEntries) return false;
      std::memset(subtable + sub_used, 0, sub_size * sizeof(std::uint32_t));
      primary[prefix] = 0x80000000u | (static_cast<std::uint32_t>(sub_bits) << 16) | static_cast<std::uint32_t>(sub_used);
      sub_used += sub_size;
    }

    for (int sym = 0; sym < num_syms; ++sym) {
      const int len = lengths[sym];
      if (len <= kPrimaryBits) continue;
      const std::uint32_t rev = sym_rev[sym];
      const std::uint32_t prefix = rev & kPrimaryMask;
      const std::uint32_t p_entry = primary[prefix];
      const int sub_bits = static_cast<int>((p_entry >> 16) & 0xfu);
      const std::size_t sub_off = p_entry & 0xffffu;
      const std::uint32_t sub_size = 1u << sub_bits;
      const std::uint32_t step = 1u << (len - kPrimaryBits);
      const std::uint32_t entry = (static_cast<std::uint32_t>(len) << 16) | static_cast<std::uint32_t>(sym);
      for (std::uint32_t slot = (rev >> kPrimaryBits); slot < sub_size; slot += step) {
        subtable[sub_off + slot] = entry;
      }
    }

    return true;
  }

  inline bool decode(BitReader& br, std::uint16_t& out_sym) const noexcept {
    const std::uint64_t bits = br.peek_bits_all();
    const std::uint32_t p = primary[bits & kPrimaryMask];
    std::uint32_t entry;
    if ((p & 0x80000000u) == 0) {
      entry = p;
    } else {
      const int sub_bits = static_cast<int>((p >> 16) & 0xfu);
      const std::size_t sub_off = p & 0xffffu;
      const std::uint32_t mask = (1u << sub_bits) - 1u;
      entry = subtable[sub_off + ((bits >> kPrimaryBits) & mask)];
    }
    const int len = static_cast<int>(entry >> 16);
    if (len == 0 || len > br.bitcount()) return false;
    br.consume(len);
    out_sym = static_cast<std::uint16_t>(entry & 0xffffu);
    return true;
  }
};

struct FixedTrees {
  HuffmanLut litlen;
  HuffmanLut dist;

  FixedTrees() noexcept {
    std::uint8_t lit_lens[288];
    for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
    for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
    for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
    for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
    litlen.build(lit_lens, 288);

    std::uint8_t dist_lens[32];
    std::memset(dist_lens, 5, sizeof(dist_lens));
    dist.build(dist_lens, 32);
  }
};

const FixedTrees& fixed_trees() noexcept {
  static const FixedTrees trees;
  return trees;
}

class OutputBuf {
 public:
  explicit OutputBuf(std::uint32_t max_bytes) noexcept : max_bytes_(max_bytes) {}

  ~OutputBuf() {
    if (data_) std::free(data_);
  }

  OutputBuf(const OutputBuf&) = delete;
  OutputBuf& operator=(const OutputBuf&) = delete;

  bool reserve_initial(std::size_t hint) noexcept {
    std::size_t cap = hint;
    if (cap < 256) cap = 256;
    if (cap > max_bytes_) cap = max_bytes_;
    if (cap == 0) return true;
    data_ = static_cast<std::uint8_t*>(std::malloc(cap));
    if (!data_) return false;
    cap_ = cap;
    return true;
  }

  inline bool ensure_add(std::size_t add, bool& too_big) noexcept {
    if (add > static_cast<std::size_t>(max_bytes_) - size_) {
      too_big = true;
      return false;
    }
    const std::size_t needed = size_ + add;
    if (needed <= cap_) return true;
    std::size_t new_cap = cap_ ? cap_ : 256;
    while (new_cap < needed) {
      if (new_cap >= static_cast<std::size_t>(max_bytes_) / 2) {
        new_cap = max_bytes_;
        break;
      }
      new_cap *= 2;
    }
    if (new_cap < needed) new_cap = needed;
    std::uint8_t* grown = static_cast<std::uint8_t*>(std::realloc(data_, new_cap));
    if (!grown) return false;
    data_ = grown;
    cap_ = new_cap;
    return true;
  }

  inline bool push_byte(std::uint8_t b, bool& too_big) noexcept {
    if (!ensure_add(1, too_big)) return false;
    data_[size_++] = b;
    return true;
  }

  inline bool append_bytes(const std::uint8_t* src, std::size_t len, bool& too_big) noexcept {
    if (len == 0) return true;
    if (!ensure_add(len, too_big)) return false;
    std::memcpy(data_ + size_, src, len);
    size_ += len;
    return true;
  }

  inline bool copy_match(std::size_t dist, std::size_t len, std::size_t member_start, bool& too_big) noexcept {
    if (dist == 0 || dist > size_ - member_start) return false;
    if (!ensure_add(len, too_big)) return false;
    std::uint8_t* dst = data_ + size_;
    const std::uint8_t* src = dst - dist;
    if (dist == 1) {
      std::memset(dst, src[0], len);
    } else if (dist >= len) {
      std::memcpy(dst, src, len);
    } else {
      std::size_t copied = dist;
      std::memcpy(dst, src, dist);
      while (copied < len) {
        const std::size_t chunk = (len - copied < copied) ? (len - copied) : copied;
        std::memcpy(dst + copied, dst, chunk);
        copied += chunk;
      }
    }
    size_ += len;
    return true;
  }

  const std::uint8_t* data() const noexcept { return data_; }
  std::size_t size() const noexcept { return size_; }

  void release(std::uint8_t** out_ptr, std::uint32_t* out_len) noexcept {
    if (size_ == 0 && !data_) {
      data_ = static_cast<std::uint8_t*>(std::malloc(1));
    }
    *out_ptr = data_;
    *out_len = static_cast<std::uint32_t>(size_);
    data_ = nullptr;
    size_ = 0;
    cap_ = 0;
  }

 private:
  std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
  std::size_t cap_ = 0;
  std::uint32_t max_bytes_;
};

bool decode_dynamic_trees(BitReader& br, HuffmanLut& litlen_tree, HuffmanLut& dist_tree) noexcept {
  std::uint32_t hlit = 0, hdist = 0, hclen = 0;
  if (!br.read_bits(5, hlit) || !br.read_bits(5, hdist) || !br.read_bits(4, hclen)) {
    return false;
  }
  const int num_lit = static_cast<int>(hlit) + 257;
  const int num_dist = static_cast<int>(hdist) + 1;
  const int num_clen = static_cast<int>(hclen) + 4;
  if (num_lit > 286 || num_dist > 32) return false;

  static constexpr std::uint8_t kOrder[19] = {
      16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
  std::uint8_t clen_lens[19] = {};
  for (int i = 0; i < num_clen; ++i) {
    std::uint32_t val = 0;
    if (!br.read_bits(3, val)) return false;
    clen_lens[kOrder[i]] = static_cast<std::uint8_t>(val);
  }

  HuffmanLut clen_tree;
  if (!clen_tree.build(clen_lens, 19)) return false;

  std::uint8_t lengths[286 + 32] = {};
  const int total_codes = num_lit + num_dist;
  int idx = 0;
  while (idx < total_codes) {
    std::uint16_t sym = 0;
    if (!clen_tree.decode(br, sym)) return false;
    if (sym < 16) {
      lengths[idx++] = static_cast<std::uint8_t>(sym);
      continue;
    }
    std::uint8_t repeat_val = 0;
    int repeat = 0;
    std::uint32_t extra = 0;
    if (sym == 16) {
      if (idx == 0 || !br.read_bits(2, extra)) return false;
      repeat_val = lengths[idx - 1];
      repeat = 3 + static_cast<int>(extra);
    } else if (sym == 17) {
      if (!br.read_bits(3, extra)) return false;
      repeat_val = 0;
      repeat = 3 + static_cast<int>(extra);
    } else if (sym == 18) {
      if (!br.read_bits(7, extra)) return false;
      repeat_val = 0;
      repeat = 11 + static_cast<int>(extra);
    } else {
      return false;
    }
    if (idx + repeat > total_codes) return false;
    for (int r = 0; r < repeat; ++r) {
      lengths[idx++] = repeat_val;
    }
  }

  if (lengths[256] == 0) return false;
  if (!litlen_tree.build(lengths, num_lit)) return false;
  if (!dist_tree.build(lengths + num_lit, num_dist)) return false;
  return true;
}

bool decode_huffman_block(BitReader& br,
                          const HuffmanLut& litlen_tree,
                          const HuffmanLut& dist_tree,
                          std::size_t member_start,
                          OutputBuf& out,
                          bool& too_big) noexcept {
  static constexpr std::uint16_t kLenBase[29] = {
      3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
      31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
  static constexpr std::uint8_t kLenExtra[29] = {
      0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
      2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
  static constexpr std::uint16_t kDistBase[30] = {
      1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
      33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
      1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
  static constexpr std::uint8_t kDistExtra[30] = {
      0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
      6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

  for (;;) {
    std::uint16_t sym = 0;
    if (!litlen_tree.decode(br, sym)) return false;
    if (sym < 256) {
      if (!out.push_byte(static_cast<std::uint8_t>(sym), too_big)) return false;
      continue;
    }
    if (sym == 256) return true;
    if (sym > 285) return false;

    const std::size_t len_idx = static_cast<std::size_t>(sym - 257);
    std::uint32_t extra = 0;
    if (!br.read_bits(kLenExtra[len_idx], extra)) return false;
    const std::size_t match_len = static_cast<std::size_t>(kLenBase[len_idx]) + extra;

    std::uint16_t dist_sym = 0;
    if (!dist_tree.decode(br, dist_sym)) return false;
    if (dist_sym >= 30) return false;
    if (!br.read_bits(kDistExtra[dist_sym], extra)) return false;
    const std::size_t dist = static_cast<std::size_t>(kDistBase[dist_sym]) + extra;

    if (!out.copy_match(dist, match_len, member_start, too_big)) return false;
  }
}

InflateStatus inflate_raw_at(const std::uint8_t* src,
                             std::size_t src_len,
                             std::size_t start_pos,
                             std::size_t member_start,
                             OutputBuf& out,
                             std::size_t& end_pos) noexcept {
  if (start_pos > src_len) return InflateStatus::Invalid;
  BitReader br(src, src_len, start_pos);
  std::uint32_t bfinal = 0;

  HuffmanLut dyn_litlen;
  HuffmanLut dyn_dist;

  do {
    std::uint32_t btype = 0;
    if (!br.read_bits(1, bfinal) || !br.read_bits(2, btype)) {
      return InflateStatus::Invalid;
    }
    if (btype == 0) {
      br.align_byte();
      const std::uint8_t* hdr = nullptr;
      if (!br.read_bytes(4, hdr)) return InflateStatus::Invalid;
      const std::uint16_t len = read_u16_le(hdr);
      const std::uint16_t nlen = read_u16_le(hdr + 2);
      if (static_cast<std::uint16_t>(len ^ 0xFFFFu) != nlen) {
        return InflateStatus::Invalid;
      }
      bool too_big = false;
      const std::uint8_t* raw_chunk = nullptr;
      if (!br.read_bytes(len, raw_chunk)) return InflateStatus::Invalid;
      if (!out.append_bytes(raw_chunk, len, too_big)) {
        return too_big ? InflateStatus::TooBig : InflateStatus::Invalid;
      }
    } else if (btype == 1) {
      const FixedTrees& trees = fixed_trees();
      bool too_big = false;
      if (!decode_huffman_block(br, trees.litlen, trees.dist, member_start, out, too_big)) {
        return too_big ? InflateStatus::TooBig : InflateStatus::Invalid;
      }
    } else if (btype == 2) {
      if (!decode_dynamic_trees(br, dyn_litlen, dyn_dist)) {
        return InflateStatus::Invalid;
      }
      bool too_big = false;
      if (!decode_huffman_block(br, dyn_litlen, dyn_dist, member_start, out, too_big)) {
        return too_big ? InflateStatus::TooBig : InflateStatus::Invalid;
      }
    } else {
      return InflateStatus::Invalid;
    }
  } while (bfinal == 0);

  br.align_byte();
  end_pos = br.byte_pos();
  return InflateStatus::Ok;
}

bool is_valid_zlib_header(const std::uint8_t* src, std::size_t len) noexcept {
  if (len < 6) return false;
  const std::uint8_t cmf = src[0];
  const std::uint8_t flg = src[1];
  if ((cmf & 0x0Fu) != 8u) return false;
  if (((cmf >> 4) & 0x0Fu) > 7u) return false;
  return (((static_cast<unsigned int>(cmf) << 8) | flg) % 31u) == 0u;
}

InflateStatus inflate_zlib_impl(const std::uint8_t* src,
                                std::size_t src_len,
                                std::uint32_t max_bytes,
                                std::uint8_t** out_ptr,
                                std::uint32_t* out_len) noexcept {
  if (!is_valid_zlib_header(src, src_len)) return InflateStatus::Invalid;
  if ((src[1] & 0x20u) != 0u) return InflateStatus::Invalid;

  OutputBuf out(max_bytes);
  if (!out.reserve_initial(src_len * 3)) return InflateStatus::Invalid;

  std::size_t end_pos = 0;
  const InflateStatus st = inflate_raw_at(src, src_len, 2, 0, out, end_pos);
  if (st != InflateStatus::Ok) return st;

  if (end_pos + 4 != src_len) return InflateStatus::Invalid;
  const std::uint32_t expected_adler = read_u32_be(src + end_pos);
  const std::uint32_t actual_adler = compute_adler32(out.data(), out.size());
  if (actual_adler != expected_adler) return InflateStatus::Invalid;

  out.release(out_ptr, out_len);
  return InflateStatus::Ok;
}

InflateStatus inflate_raw_impl(const std::uint8_t* src,
                               std::size_t src_len,
                               std::uint32_t max_bytes,
                               std::uint8_t** out_ptr,
                               std::uint32_t* out_len) noexcept {
  OutputBuf out(max_bytes);
  if (!out.reserve_initial(src_len * 3)) return InflateStatus::Invalid;

  std::size_t end_pos = 0;
  const InflateStatus st = inflate_raw_at(src, src_len, 0, 0, out, end_pos);
  if (st != InflateStatus::Ok) return st;
  if (end_pos != src_len) return InflateStatus::Invalid;

  out.release(out_ptr, out_len);
  return InflateStatus::Ok;
}

InflateStatus inflate_gzip_impl(const std::uint8_t* src,
                                std::size_t src_len,
                                std::uint32_t max_bytes,
                                std::uint8_t** out_ptr,
                                std::uint32_t* out_len) noexcept {
  if (src_len < 18) return InflateStatus::Invalid;

  std::size_t hint = src_len * 3;
  const std::uint32_t tail_isize = read_u32_le(src + src_len - 4);
  if (tail_isize > hint && tail_isize <= 16u * 1024u * 1024u) {
    hint = tail_isize;
  }

  OutputBuf out(max_bytes);
  if (!out.reserve_initial(hint)) return InflateStatus::Invalid;

  std::size_t pos = 0;
  while (pos < src_len) {
    const std::size_t member_hdr_start = pos;
    if (src_len - pos < 18) return InflateStatus::Invalid;
    if (src[pos] != 0x1Fu || src[pos + 1] != 0x8Bu || src[pos + 2] != 0x08u) {
      return InflateStatus::Invalid;
    }
    const std::uint8_t flg = src[pos + 3];
    if ((flg & 0xE0u) != 0u) return InflateStatus::Invalid;
    pos += 10;

    if ((flg & 0x04u) != 0u) {
      if (src_len - pos < 2) return InflateStatus::Invalid;
      const std::uint16_t xlen = read_u16_le(src + pos);
      pos += 2;
      if (src_len - pos < xlen) return InflateStatus::Invalid;
      pos += xlen;
    }
    if ((flg & 0x08u) != 0u) {
      const void* nul = std::memchr(src + pos, 0, src_len - pos);
      if (!nul) return InflateStatus::Invalid;
      pos = static_cast<const std::uint8_t*>(nul) - src + 1;
    }
    if ((flg & 0x10u) != 0u) {
      const void* nul = std::memchr(src + pos, 0, src_len - pos);
      if (!nul) return InflateStatus::Invalid;
      pos = static_cast<const std::uint8_t*>(nul) - src + 1;
    }
    if ((flg & 0x02u) != 0u) {
      if (src_len - pos < 2) return InflateStatus::Invalid;
      const std::uint16_t expected_hcrc = read_u16_le(src + pos);
      const std::uint16_t actual_hcrc =
          static_cast<std::uint16_t>(compute_crc32(src + member_hdr_start, pos - member_hdr_start) & 0xFFFFu);
      if (actual_hcrc != expected_hcrc) return InflateStatus::Invalid;
      pos += 2;
    }

    const std::size_t member_out_start = out.size();
    std::size_t end_pos = 0;
    const InflateStatus st = inflate_raw_at(src, src_len, pos, member_out_start, out, end_pos);
    if (st != InflateStatus::Ok) return st;

    if (src_len - end_pos < 8) return InflateStatus::Invalid;
    const std::size_t member_len = out.size() - member_out_start;
    const std::uint32_t expected_crc = read_u32_le(src + end_pos);
    const std::uint32_t expected_isize = read_u32_le(src + end_pos + 4);
    const std::uint32_t actual_crc = compute_crc32(out.data() + member_out_start, member_len);
    const std::uint32_t actual_isize = static_cast<std::uint32_t>(member_len & 0xFFFFFFFFu);
    if (actual_crc != expected_crc || actual_isize != expected_isize) {
      return InflateStatus::Invalid;
    }

    pos = end_pos + 8;
    if (pos == src_len) break;
    if (src_len - pos < 18 || src[pos] != 0x1Fu || src[pos + 1] != 0x8Bu) {
      return InflateStatus::Invalid;
    }
  }

  out.release(out_ptr, out_len);
  return InflateStatus::Ok;
}

}  // namespace

InflateStatus inflate_bytes(InflateMode mode,
                            const std::uint8_t* src,
                            std::size_t src_len,
                            std::uint32_t max_bytes,
                            std::uint8_t** out_ptr,
                            std::uint32_t* out_len) noexcept {
  *out_ptr = nullptr;
  *out_len = 0;
  if (!src && src_len > 0) return InflateStatus::Invalid;

  switch (mode) {
    case InflateMode::Raw:
      return inflate_raw_impl(src, src_len, max_bytes, out_ptr, out_len);
    case InflateMode::Zlib:
      return inflate_zlib_impl(src, src_len, max_bytes, out_ptr, out_len);
    case InflateMode::Gzip:
      return inflate_gzip_impl(src, src_len, max_bytes, out_ptr, out_len);
    case InflateMode::DeflateAuto: {
      if (is_valid_zlib_header(src, src_len)) {
        const InflateStatus st = inflate_zlib_impl(src, src_len, max_bytes, out_ptr, out_len);
        if (st == InflateStatus::Ok || st == InflateStatus::TooBig) return st;
      }
      return inflate_raw_impl(src, src_len, max_bytes, out_ptr, out_len);
    }
    default:
      return InflateStatus::Invalid;
  }
}

}  // namespace wormhole::wasm_net
