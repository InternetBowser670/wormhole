#include "http/inflate.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

namespace wormhole::http {
namespace {

constexpr std::array<std::array<std::uint32_t, 256>, 8> make_crc32_tables() {
  std::array<std::array<std::uint32_t, 256>, 8> tables{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int k = 0; k < 8; ++k) {
      c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    tables[0][i] = c;
  }
  for (std::size_t t = 1; t < 8; ++t) {
    for (std::size_t i = 0; i < 256; ++i) {
      const std::uint32_t prev = tables[t - 1][i];
      tables[t][i] = (prev >> 8) ^ tables[0][prev & 0xFFu];
    }
  }
  return tables;
}

constexpr auto kCrc32Tables = make_crc32_tables();

inline std::uint32_t load_u32_le_ptr(const unsigned char* p) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  std::uint32_t v = 0;
  std::memcpy(&v, p, 4);
  return v;
#else
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
#endif
}

std::uint32_t compute_crc32(std::string_view data) {
  std::uint32_t c = 0xFFFFFFFFu;
  const auto* p = reinterpret_cast<const unsigned char*>(data.data());
  std::size_t len = data.size();
  while (len >= 8) {
    const std::uint32_t one = load_u32_le_ptr(p) ^ c;
    const std::uint32_t two = load_u32_le_ptr(p + 4);
    c = kCrc32Tables[7][one & 0xFFu] ^
        kCrc32Tables[6][(one >> 8) & 0xFFu] ^
        kCrc32Tables[5][(one >> 16) & 0xFFu] ^
        kCrc32Tables[4][(one >> 24) & 0xFFu] ^
        kCrc32Tables[3][two & 0xFFu] ^
        kCrc32Tables[2][(two >> 8) & 0xFFu] ^
        kCrc32Tables[1][(two >> 16) & 0xFFu] ^
        kCrc32Tables[0][(two >> 24) & 0xFFu];
    p += 8;
    len -= 8;
  }
  while (len-- > 0) {
    c = kCrc32Tables[0][(c ^ *p++) & 0xFFu] ^ (c >> 8);
  }
  return c ^ 0xFFFFFFFFu;
}

std::uint32_t compute_adler32(std::string_view data) {
  constexpr std::uint32_t kMod = 65521u;
  std::uint32_t s1 = 1u;
  std::uint32_t s2 = 0u;
  std::size_t i = 0;
  while (i < data.size()) {
    // 5552 is the largest count of 255-byte additions without uint32 overflow.
    const std::size_t chunk_end = std::min(data.size(), i + 5552);
    for (; i < chunk_end; ++i) {
      s1 += static_cast<unsigned char>(data[i]);
      s2 += s1;
    }
    s1 %= kMod;
    s2 %= kMod;
  }
  return (s2 << 16) | s1;
}

std::uint16_t read_u16_le(std::string_view data, std::size_t pos) {
  return static_cast<std::uint16_t>(
      static_cast<std::uint16_t>(static_cast<unsigned char>(data[pos])) |
      (static_cast<std::uint16_t>(static_cast<unsigned char>(data[pos + 1])) << 8));
}

std::uint32_t read_u32_le(std::string_view data, std::size_t pos) {
  return static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos])) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 1])) << 8) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 2])) << 16) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 3])) << 24);
}

std::uint32_t read_u32_be(std::string_view data, std::size_t pos) {
  return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos])) << 24) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 1])) << 16) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 2])) << 8) |
         static_cast<std::uint32_t>(static_cast<unsigned char>(data[pos + 3]));
}

class BitReader {
 public:
  BitReader(std::string_view data, std::size_t start_pos)
      : begin_(reinterpret_cast<const unsigned char*>(data.data())),
        cur_(begin_ + start_pos),
        end_(begin_ + data.size()) {}

  inline void refill() {
    if (bitcount_ <= 31 && cur_ + 4 <= end_) {
      const std::uint32_t word = load_u32_le_ptr(cur_);
      bitbuf_ |= static_cast<std::uint64_t>(word) << bitcount_;
      cur_ += 4;
      bitcount_ += 32;
      return;
    }
    while (bitcount_ <= 56 && cur_ < end_) {
      bitbuf_ |= static_cast<std::uint64_t>(*cur_++) << bitcount_;
      bitcount_ += 8;
    }
  }

  inline bool read_bits(int n, std::uint32_t& out) {
    if (n == 0) {
      out = 0;
      return true;
    }
    if (bitcount_ < n) {
      refill();
      if (bitcount_ < n) {
        return false;
      }
    }
    out = static_cast<std::uint32_t>(bitbuf_ & ((1ULL << n) - 1ULL));
    bitbuf_ >>= n;
    bitcount_ -= n;
    return true;
  }

  inline std::uint64_t peek_bits_raw() {
    if (bitcount_ < 16) {
      refill();
    }
    return bitbuf_;
  }

  inline int bits_available() const { return bitcount_; }

  inline void consume_bits(int n) {
    bitbuf_ >>= n;
    bitcount_ -= n;
  }

  void align_byte() {
    const int discard = bitcount_ & 7;
    bitbuf_ >>= discard;
    bitcount_ -= discard;
    // Rewind any whole unread bytes that were prefetched into bitbuf_.
    cur_ -= static_cast<std::size_t>(bitcount_ / 8);
    bitbuf_ = 0;
    bitcount_ = 0;
  }

  bool read_bytes(std::size_t n, std::string_view& out) {
    if (n > static_cast<std::size_t>(end_ - cur_)) {
      return false;
    }
    out = std::string_view(reinterpret_cast<const char*>(cur_), n);
    cur_ += n;
    return true;
  }

  std::size_t byte_pos() const { return static_cast<std::size_t>(cur_ - begin_); }

 private:
  const unsigned char* begin_ = nullptr;
  const unsigned char* cur_ = nullptr;
  const unsigned char* end_ = nullptr;
  std::uint64_t bitbuf_ = 0;
  int bitcount_ = 0;
};

template <int TableBits = 10>
class HuffmanTree {
 public:
  static constexpr int kMaxBits = 15;
  static constexpr int kMaxSyms = 288;
  static constexpr int kTableBits = TableBits;
  static constexpr std::size_t kTableSize = std::size_t{1} << kTableBits;
  static constexpr std::uint32_t kTableMask = static_cast<std::uint32_t>(kTableSize - 1);

  bool build(const std::uint8_t* lengths, int num_syms) {
    if (num_syms <= 0 || num_syms > kMaxSyms) {
      return false;
    }
    count_.fill(0);
    for (int i = 0; i < num_syms; ++i) {
      if (lengths[i] > kMaxBits) {
        return false;
      }
      ++count_[lengths[i]];
    }

    int left = 1;
    for (int len = 1; len <= kMaxBits; ++len) {
      left <<= 1;
      left -= count_[len];
      if (left < 0) {
        return false;  // Over-subscribed Huffman tree.
      }
    }

    std::array<std::uint16_t, kMaxBits + 1> offs{};
    for (int len = 1; len < kMaxBits; ++len) {
      offs[len + 1] = static_cast<std::uint16_t>(offs[len] + count_[len]);
    }
    for (int sym = 0; sym < num_syms; ++sym) {
      const std::uint8_t len = lengths[sym];
      if (len != 0) {
        symbol_[offs[len]++] = static_cast<std::uint16_t>(sym);
      }
    }

    // Build primary kTableBits LSB-first lookup table.
    // Entry format: (len << 10) | sym for len in [1..kTableBits]; 0 for longer/unused codes.
    lut_.fill(0);
    int code = 0;
    int idx = 0;
    for (int len = 1; len <= kTableBits; ++len) {
      const int cnt = count_[len];
      const int step = 1 << len;
      for (int i = 0; i < cnt; ++i) {
        const std::uint16_t sym = symbol_[static_cast<std::size_t>(idx++)];
        // Reverse `len` bits of `code` for LSB-first DEFLATE bitstream.
        std::uint32_t rev = 0;
        std::uint32_t c = static_cast<std::uint32_t>(code);
        for (int b = 0; b < len; ++b) {
          rev = (rev << 1) | (c & 1u);
          c >>= 1;
        }
        const std::uint16_t entry = static_cast<std::uint16_t>((len << 10) | sym);
        for (std::size_t slot = rev; slot < kTableSize; slot += static_cast<std::size_t>(step)) {
          lut_[slot] = entry;
        }
        ++code;
      }
      code <<= 1;
    }
    return true;
  }

  inline bool decode(BitReader& br, std::uint16_t& out_sym) const {
    const std::uint64_t raw = br.peek_bits_raw();
    const std::uint16_t entry = lut_[static_cast<std::size_t>(raw) & kTableMask];
    if (entry != 0) {
      const int len = entry >> 10;
      if (br.bits_available() < len) {
        return false;
      }
      br.consume_bits(len);
      out_sym = entry & 0x3FFu;
      return true;
    }
    return decode_slow(br, out_sym);
  }

 private:
  bool decode_slow(BitReader& br, std::uint16_t& out_sym) const {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= kMaxBits; ++len) {
      std::uint32_t bit = 0;
      if (!br.read_bits(1, bit)) {
        return false;
      }
      code |= static_cast<int>(bit);
      const int count = count_[len];
      if (code - count < first) {
        out_sym = symbol_[static_cast<std::size_t>(index + (code - first))];
        return true;
      }
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    return false;
  }

  std::array<std::uint16_t, kMaxBits + 1> count_{};
  std::array<std::uint16_t, kMaxSyms> symbol_{};
  std::array<std::uint16_t, kTableSize> lut_{};
};

struct FixedTrees {
  HuffmanTree<9> litlen;
  HuffmanTree<9> dist;

  FixedTrees() {
    std::array<std::uint8_t, 288> lit_lens{};
    for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
    for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
    for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
    for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
    litlen.build(lit_lens.data(), static_cast<int>(lit_lens.size()));

    std::array<std::uint8_t, 32> dist_lens{};
    dist_lens.fill(5);
    dist.build(dist_lens.data(), static_cast<int>(dist_lens.size()));
  }
};

const FixedTrees& fixed_trees() {
  static const FixedTrees trees;
  return trees;
}

template <typename LitTree, typename DistTree>
bool decode_dynamic_trees(BitReader& br, LitTree& litlen_tree, DistTree& dist_tree,
                          std::string& error) {
  std::uint32_t hlit = 0;
  std::uint32_t hdist = 0;
  std::uint32_t hclen = 0;
  if (!br.read_bits(5, hlit) || !br.read_bits(5, hdist) || !br.read_bits(4, hclen)) {
    error = "truncated dynamic huffman header";
    return false;
  }
  const int num_lit = static_cast<int>(hlit) + 257;
  const int num_dist = static_cast<int>(hdist) + 1;
  const int num_clen = static_cast<int>(hclen) + 4;
  if (num_lit > 286 || num_dist > 32) {
    error = "invalid dynamic huffman code count";
    return false;
  }

  static constexpr std::array<std::uint8_t, 19> kOrder = {
      16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
  std::array<std::uint8_t, 19> clen_lens{};
  for (int i = 0; i < num_clen; ++i) {
    std::uint32_t val = 0;
    if (!br.read_bits(3, val)) {
      error = "truncated dynamic code-length table";
      return false;
    }
    clen_lens[kOrder[static_cast<std::size_t>(i)]] = static_cast<std::uint8_t>(val);
  }

  HuffmanTree<7> clen_tree;
  if (!clen_tree.build(clen_lens.data(), 19)) {
    error = "over-subscribed code-length huffman tree";
    return false;
  }

  std::array<std::uint8_t, 286 + 32> lengths{};
  const int total_codes = num_lit + num_dist;
  int idx = 0;
  while (idx < total_codes) {
    std::uint16_t sym = 0;
    if (!clen_tree.decode(br, sym)) {
      error = "invalid code-length huffman symbol";
      return false;
    }
    if (sym < 16) {
      lengths[static_cast<std::size_t>(idx++)] = static_cast<std::uint8_t>(sym);
      continue;
    }

    std::uint8_t repeat_val = 0;
    int repeat = 0;
    std::uint32_t extra = 0;
    if (sym == 16) {
      if (idx == 0) {
        error = "repeat code 16 with no preceding length";
        return false;
      }
      if (!br.read_bits(2, extra)) {
        error = "truncated code-length repeat";
        return false;
      }
      repeat_val = lengths[static_cast<std::size_t>(idx - 1)];
      repeat = 3 + static_cast<int>(extra);
    } else if (sym == 17) {
      if (!br.read_bits(3, extra)) {
        error = "truncated code-length zero repeat";
        return false;
      }
      repeat_val = 0;
      repeat = 3 + static_cast<int>(extra);
    } else if (sym == 18) {
      if (!br.read_bits(7, extra)) {
        error = "truncated code-length zero repeat";
        return false;
      }
      repeat_val = 0;
      repeat = 11 + static_cast<int>(extra);
    } else {
      error = "invalid code-length symbol";
      return false;
    }

    if (idx + repeat > total_codes) {
      error = "dynamic huffman lengths exceed header count";
      return false;
    }
    for (int r = 0; r < repeat; ++r) {
      lengths[static_cast<std::size_t>(idx++)] = repeat_val;
    }
  }

  if (lengths[256] == 0) {
    error = "missing end-of-block symbol in dynamic huffman tree";
    return false;
  }
  if (!litlen_tree.build(lengths.data(), num_lit)) {
    error = "invalid dynamic literal/length huffman tree";
    return false;
  }
  if (!dist_tree.build(lengths.data() + num_lit, num_dist)) {
    error = "invalid dynamic distance huffman tree";
    return false;
  }
  return true;
}

bool would_exceed_cap(std::size_t current_size, std::size_t add_size,
                      std::int64_t max_output_bytes) {
  if (max_output_bytes < 0) {
    return false;
  }
  const std::uint64_t cap = static_cast<std::uint64_t>(max_output_bytes);
  if (static_cast<std::uint64_t>(current_size) > cap) {
    return true;
  }
  return static_cast<std::uint64_t>(add_size) > cap - static_cast<std::uint64_t>(current_size);
}

template <typename LitTree, typename DistTree>
bool decode_huffman_block(BitReader& br, const LitTree& litlen_tree,
                          const DistTree& dist_tree, std::int64_t max_output_bytes,
                          std::size_t base_output_size, std::string& out,
                          bool& too_big, std::string& error) {
  static constexpr std::array<std::uint16_t, 29> kLenBase = {
      3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
      31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
  static constexpr std::array<std::uint8_t, 29> kLenExtra = {
      0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
      2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
  static constexpr std::array<std::uint16_t, 30> kDistBase = {
      1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
      33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
      1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
  static constexpr std::array<std::uint8_t, 30> kDistExtra = {
      0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
      6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

  std::size_t local_cap = std::numeric_limits<std::size_t>::max();
  if (max_output_bytes >= 0) {
    const std::uint64_t cap = static_cast<std::uint64_t>(max_output_bytes);
    if (static_cast<std::uint64_t>(base_output_size) > cap) {
      too_big = true;
      error = "decompressed output exceeds maximum size";
      return false;
    }
    const std::uint64_t rem = cap - static_cast<std::uint64_t>(base_output_size);
    local_cap = rem > std::numeric_limits<std::size_t>::max()
                    ? std::numeric_limits<std::size_t>::max()
                    : static_cast<std::size_t>(rem);
  }

  while (true) {
    std::uint16_t sym = 0;
    if (!litlen_tree.decode(br, sym)) {
      error = "invalid literal/length huffman code";
      return false;
    }
    if (sym < 256) {
      if (out.size() >= local_cap) {
        too_big = true;
        error = "decompressed output exceeds maximum size";
        return false;
      }
      out.push_back(static_cast<char>(sym));
      continue;
    }
    if (sym == 256) {
      return true;
    }
    if (sym > 285) {
      error = "invalid length symbol in deflate stream";
      return false;
    }

    const std::size_t len_idx = static_cast<std::size_t>(sym - 257);
    std::uint32_t extra = 0;
    if (!br.read_bits(kLenExtra[len_idx], extra)) {
      error = "truncated length extra bits";
      return false;
    }
    const std::size_t match_len = static_cast<std::size_t>(kLenBase[len_idx]) + extra;

    std::uint16_t dist_sym = 0;
    if (!dist_tree.decode(br, dist_sym)) {
      error = "invalid distance huffman code";
      return false;
    }
    if (dist_sym >= 30) {
      error = "invalid distance symbol in deflate stream";
      return false;
    }
    if (!br.read_bits(kDistExtra[dist_sym], extra)) {
      error = "truncated distance extra bits";
      return false;
    }
    const std::size_t dist = static_cast<std::size_t>(kDistBase[dist_sym]) + extra;
    if (dist == 0 || dist > out.size()) {
      error = "invalid back-reference distance";
      return false;
    }
    if (match_len > local_cap - out.size()) {
      too_big = true;
      error = "decompressed output exceeds maximum size";
      return false;
    }
    const std::size_t old_sz = out.size();
    out.resize(old_sz + match_len);
    char* dst = out.data() + old_sz;
    if (dist == 1) {
      std::memset(dst, static_cast<unsigned char>(dst[-1]), match_len);
    } else if (dist >= match_len) {
      std::memcpy(dst, dst - dist, match_len);
    } else {
      std::size_t copied = dist;
      std::memcpy(dst, dst - dist, dist);
      while (copied < match_len) {
        const std::size_t step = std::min(copied, match_len - copied);
        std::memcpy(dst + copied, dst, step);
        copied += step;
      }
    }
  }
}

InflateResult inflate_raw_at(std::string_view input, std::size_t start_pos,
                             std::int64_t max_output_bytes, std::size_t base_output_size,
                             std::size_t& end_pos) {
  InflateResult result;
  if (start_pos > input.size()) {
    result.error = "deflate stream start out of range";
    return result;
  }

  {
    const std::size_t remaining_in = input.size() - start_pos;
    std::size_t reserve_hint = remaining_in <= (1u << 24) ? remaining_in * 3 : remaining_in;
    if (reserve_hint < 256 && remaining_in > 0) reserve_hint = 256;
    if (max_output_bytes >= 0) {
      const std::uint64_t cap = static_cast<std::uint64_t>(max_output_bytes);
      const std::uint64_t rem =
          static_cast<std::uint64_t>(base_output_size) < cap
              ? (cap - static_cast<std::uint64_t>(base_output_size))
              : 0;
      if (static_cast<std::uint64_t>(reserve_hint) > rem) {
        reserve_hint = static_cast<std::size_t>(rem);
      }
    }
    if (reserve_hint > 0) {
      result.body.reserve(reserve_hint);
    }
  }

  BitReader br(input, start_pos);
  std::uint32_t bfinal = 0;
  do {
    std::uint32_t btype = 0;
    if (!br.read_bits(1, bfinal) || !br.read_bits(2, btype)) {
      result.error = "truncated deflate block header";
      return result;
    }

    if (btype == 0) {
      br.align_byte();
      std::string_view len_hdr;
      if (!br.read_bytes(4, len_hdr)) {
        result.error = "truncated uncompressed block header";
        return result;
      }
      const std::uint16_t len = read_u16_le(len_hdr, 0);
      const std::uint16_t nlen = read_u16_le(len_hdr, 2);
      if (static_cast<std::uint16_t>(len ^ 0xFFFFu) != nlen) {
        result.error = "uncompressed block length complement mismatch";
        return result;
      }
      if (would_exceed_cap(base_output_size + result.body.size(), len, max_output_bytes)) {
        result.too_big = true;
        result.body.clear();
        result.error = "decompressed output exceeds maximum size";
        return result;
      }
      std::string_view raw_chunk;
      if (!br.read_bytes(len, raw_chunk)) {
        result.error = "truncated uncompressed deflate block";
        return result;
      }
      result.body.append(raw_chunk);
    } else if (btype == 1) {
      const FixedTrees& trees = fixed_trees();
      if (!decode_huffman_block(br, trees.litlen, trees.dist, max_output_bytes, base_output_size,
                                result.body, result.too_big, result.error)) {
        result.body.clear();
        return result;
      }
    } else if (btype == 2) {
      HuffmanTree<10> litlen_tree;
      HuffmanTree<9> dist_tree;
      if (!decode_dynamic_trees(br, litlen_tree, dist_tree, result.error)) {
        result.body.clear();
        return result;
      }
      if (!decode_huffman_block(br, litlen_tree, dist_tree, max_output_bytes, base_output_size,
                                result.body, result.too_big, result.error)) {
        result.body.clear();
        return result;
      }
    } else {
      result.error = "invalid deflate block type";
      result.body.clear();
      return result;
    }
  } while (bfinal == 0);

  br.align_byte();
  end_pos = br.byte_pos();
  result.ok = true;
  return result;
}

bool is_valid_zlib_header(std::string_view input) {
  if (input.size() < 6) {
    return false;
  }
  const unsigned char cmf = static_cast<unsigned char>(input[0]);
  const unsigned char flg = static_cast<unsigned char>(input[1]);
  if ((cmf & 0x0Fu) != 8u) {
    return false;
  }
  if (((cmf >> 4) & 0x0Fu) > 7u) {
    return false;
  }
  return (((static_cast<unsigned int>(cmf) << 8) | flg) % 31u) == 0u;
}

}  // namespace

InflateResult decompress_gzip(std::string_view input, std::int64_t max_output_bytes) {
  InflateResult total;
  if (input.size() < 18) {
    total.error = "truncated gzip header";
    return total;
  }

  std::size_t pos = 0;
  while (pos < input.size()) {
    const std::size_t member_hdr_start = pos;
    if (input.size() - pos < 18) {
      total.body.clear();
      total.error = "truncated gzip member";
      return total;
    }
    const unsigned char id1 = static_cast<unsigned char>(input[pos]);
    const unsigned char id2 = static_cast<unsigned char>(input[pos + 1]);
    const unsigned char cm = static_cast<unsigned char>(input[pos + 2]);
    const unsigned char flg = static_cast<unsigned char>(input[pos + 3]);
    if (id1 != 0x1Fu || id2 != 0x8Bu) {
      total.body.clear();
      total.error = "invalid gzip magic bytes";
      return total;
    }
    if (cm != 8u) {
      total.body.clear();
      total.error = "unsupported gzip compression method";
      return total;
    }
    if ((flg & 0xE0u) != 0u) {
      total.body.clear();
      total.error = "invalid reserved gzip header flags";
      return total;
    }
    pos += 10;  // ID1, ID2, CM, FLG, MTIME(4), XFL, OS

    if ((flg & 0x04u) != 0u) {  // FEXTRA
      if (input.size() - pos < 2) {
        total.body.clear();
        total.error = "truncated gzip FEXTRA length";
        return total;
      }
      const std::uint16_t xlen = read_u16_le(input, pos);
      pos += 2;
      if (input.size() - pos < xlen) {
        total.body.clear();
        total.error = "truncated gzip FEXTRA data";
        return total;
      }
      pos += xlen;
    }

    if ((flg & 0x08u) != 0u) {  // FNAME
      const std::size_t nul = input.find('\0', pos);
      if (nul == std::string_view::npos) {
        total.body.clear();
        total.error = "unterminated gzip FNAME";
        return total;
      }
      pos = nul + 1;
    }

    if ((flg & 0x10u) != 0u) {  // FCOMMENT
      const std::size_t nul = input.find('\0', pos);
      if (nul == std::string_view::npos) {
        total.body.clear();
        total.error = "unterminated gzip FCOMMENT";
        return total;
      }
      pos = nul + 1;
    }

    if ((flg & 0x02u) != 0u) {  // FHCRC
      if (input.size() - pos < 2) {
        total.body.clear();
        total.error = "truncated gzip FHCRC";
        return total;
      }
      const std::uint16_t expected_hcrc = read_u16_le(input, pos);
      const std::uint16_t actual_hcrc =
          static_cast<std::uint16_t>(compute_crc32(input.substr(member_hdr_start, pos - member_hdr_start)) & 0xFFFFu);
      if (actual_hcrc != expected_hcrc) {
        total.body.clear();
        total.error = "gzip header CRC16 mismatch";
        return total;
      }
      pos += 2;
    }

    std::size_t end_pos = 0;
    InflateResult member =
        inflate_raw_at(input, pos, max_output_bytes, total.body.size(), end_pos);
    if (!member.ok) {
      total.too_big = member.too_big;
      total.body.clear();
      total.error = std::move(member.error);
      return total;
    }
    if (input.size() - end_pos < 8) {
      total.body.clear();
      total.error = "truncated gzip trailer";
      return total;
    }

    const std::uint32_t expected_crc = read_u32_le(input, end_pos);
    const std::uint32_t expected_isize = read_u32_le(input, end_pos + 4);
    const std::uint32_t actual_crc = compute_crc32(member.body);
    const std::uint32_t actual_isize = static_cast<std::uint32_t>(member.body.size() & 0xFFFFFFFFu);
    if (actual_crc != expected_crc) {
      total.body.clear();
      total.error = "gzip CRC32 checksum mismatch";
      return total;
    }
    if (actual_isize != expected_isize) {
      total.body.clear();
      total.error = "gzip ISIZE mismatch";
      return total;
    }

    total.body.append(member.body);
    pos = end_pos + 8;
    if (pos == input.size()) {
      break;
    }
    if (input.size() - pos < 18 || static_cast<unsigned char>(input[pos]) != 0x1Fu ||
        static_cast<unsigned char>(input[pos + 1]) != 0x8Bu) {
      total.body.clear();
      total.error = "trailing data after gzip trailer";
      return total;
    }
  }

  total.ok = true;
  return total;
}

InflateResult decompress_deflate(std::string_view input, std::int64_t max_output_bytes) {
  if (is_valid_zlib_header(input)) {
    const unsigned char flg = static_cast<unsigned char>(input[1]);
    if ((flg & 0x20u) != 0u) {
      InflateResult res;
      res.error = "zlib preset dictionary unsupported";
      return res;
    }
    std::size_t end_pos = 0;
    InflateResult res = inflate_raw_at(input, 2, max_output_bytes, 0, end_pos);
    if (!res.ok) {
      return res;
    }
    if (end_pos + 4 != input.size()) {
      res.ok = false;
      res.body.clear();
      res.error = "invalid or truncated zlib trailer";
      return res;
    }
    const std::uint32_t expected_adler = read_u32_be(input, end_pos);
    const std::uint32_t actual_adler = compute_adler32(res.body);
    if (actual_adler != expected_adler) {
      res.ok = false;
      res.body.clear();
      res.error = "zlib adler32 checksum mismatch";
      return res;
    }
    return res;
  }

  std::size_t end_pos = 0;
  InflateResult res = inflate_raw_at(input, 0, max_output_bytes, 0, end_pos);
  if (!res.ok) {
    return res;
  }
  if (end_pos != input.size()) {
    res.ok = false;
    res.body.clear();
    res.error = "trailing data after raw deflate stream";
    return res;
  }
  return res;
}

}  // namespace wormhole::http
