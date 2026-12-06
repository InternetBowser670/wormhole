#include "charset.hpp"

#include "ascii.hpp"

#include <cstdint>
#include <cstring>

namespace wormhole::rewriter {
namespace {

// Bytes 0x80-0x9F. Undefined Windows-1252 slots keep the byte as U+00xx so a
// rewrite round-trips the original byte instead of dropping it.
constexpr std::uint32_t kCp1252[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};

bool utf8_append(std::string& out, std::uint32_t cp) {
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

bool decode_utf8(std::string_view bytes, std::string& out) {
  const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
  const std::size_t n = bytes.size();
  out.reserve(n);
  std::size_t i = 0;
  std::size_t ascii_start = 0;
  while (i < n) {
    // SWAR fast-path: validate 8 ASCII bytes per iteration.
    while (i + 8 <= n) {
      std::uint64_t w = 0;
      std::memcpy(&w, p + i, 8);
      if ((w & 0x8080808080808080ULL) != 0) break;
      i += 8;
    }
    while (i < n && p[i] <= 0x7F) {
      ++i;
    }
    if (i > ascii_start) {
      out.append(bytes.data() + ascii_start, i - ascii_start);
      ascii_start = i;
    }
    if (i >= n) break;

    const unsigned char c = p[i];
    std::uint32_t cp = 0;
    std::size_t need = 0;
    if (c >= 0xC2 && c <= 0xDF) {
      cp = c & 0x1F;
      need = 1;
    } else if (c == 0xE0) {
      cp = c & 0x0F;
      need = 2;
    } else if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) {
      cp = c & 0x0F;
      need = 2;
    } else if (c == 0xED) {
      cp = c & 0x0F;
      need = 2;
    } else if (c == 0xF0) {
      cp = c & 0x07;
      need = 3;
    } else if (c >= 0xF1 && c <= 0xF3) {
      cp = c & 0x07;
      need = 3;
    } else if (c == 0xF4) {
      cp = c & 0x07;
      need = 3;
    } else {
      return false;
    }
    if (i + need >= n) return false;
    for (std::size_t k = 1; k <= need; ++k) {
      const unsigned char cc = p[i + k];
      if ((cc & 0xC0) != 0x80) return false;
      if (k == 1) {
        if (c == 0xE0 && cc < 0xA0) return false;
        if (c == 0xED && cc > 0x9F) return false;
        if (c == 0xF0 && cc < 0x90) return false;
        if (c == 0xF4 && cc > 0x8F) return false;
      }
      cp = (cp << 6) | (cc & 0x3F);
    }
    if (!utf8_append(out, cp)) return false;
    i += 1 + need;
    ascii_start = i;
  }
  return true;
}

bool decode_utf16(std::string_view bytes, bool little, std::string& out) {
  if (bytes.size() % 2 != 0) return false;
  const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
  const std::size_t n = bytes.size();
  for (std::size_t i = 0; i < n; i += 2) {
    const std::uint16_t unit = little ? static_cast<std::uint16_t>(p[i] | (p[i + 1] << 8))
                                      : static_cast<std::uint16_t>((p[i] << 8) | p[i + 1]);
    std::uint32_t cp = unit;
    if (unit >= 0xD800 && unit <= 0xDBFF) {
      if (i + 3 >= n) return false;
      const std::uint16_t low = little ? static_cast<std::uint16_t>(p[i + 2] | (p[i + 3] << 8))
                                       : static_cast<std::uint16_t>((p[i + 2] << 8) | p[i + 3]);
      if (low < 0xDC00 || low > 0xDFFF) return false;
      cp = 0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00));
      i += 2;
    } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
      return false;
    }
    if (!utf8_append(out, cp)) return false;
  }
  return true;
}

std::uint32_t utf8_next(std::string_view s, std::size_t& i) {
  const auto* p = reinterpret_cast<const unsigned char*>(s.data());
  const unsigned char c = p[i];
  if (c <= 0x7F) {
    ++i;
    return c;
  }
  std::uint32_t cp = 0;
  std::size_t need = 0;
  if ((c & 0xE0) == 0xC0) {
    cp = c & 0x1F;
    need = 1;
  } else if ((c & 0xF0) == 0xE0) {
    cp = c & 0x0F;
    need = 2;
  } else if ((c & 0xF8) == 0xF0) {
    cp = c & 0x07;
    need = 3;
  } else {
    ++i;
    return 0xFFFD;
  }
  ++i;
  for (std::size_t k = 0; k < need && i < s.size(); ++k, ++i) {
    cp = (cp << 6) | (p[i] & 0x3F);
  }
  return cp;
}

int cp1252_byte(std::uint32_t cp) {
  if (cp <= 0x7F || (cp >= 0xA0 && cp <= 0xFF)) return static_cast<int>(cp);
  if (cp == 0x81 || cp == 0x8D || cp == 0x8F || cp == 0x90 || cp == 0x9D) return static_cast<int>(cp);
  for (int i = 0; i < 32; ++i) {
    if (kCp1252[i] == cp) return 0x80 + i;
  }
  return -1;
}

void append_html_ref(std::string& out, std::uint32_t cp) {
  static const char* hex = "0123456789ABCDEF";
  out += "&#x";
  char buf[8];
  int n = 0;
  std::uint32_t v = cp;
  if (v == 0) buf[n++] = '0';
  while (v > 0) {
    buf[n++] = hex[v & 0xF];
    v >>= 4;
  }
  while (n > 0) out.push_back(buf[--n]);
  out.push_back(';');
}

void append_css_escape(std::string& out, std::uint32_t cp) {
  static const char* hex = "0123456789ABCDEF";
  out.push_back('\\');
  char buf[6];
  for (int i = 5; i >= 0; --i) {
    buf[i] = hex[cp & 0xF];
    cp >>= 4;
  }
  out.append(buf, 6);
  out.push_back(' ');
}

void append_utf16_unit(std::string& out, std::uint16_t unit, bool little) {
  if (little) {
    out.push_back(static_cast<char>(unit & 0xFF));
    out.push_back(static_cast<char>((unit >> 8) & 0xFF));
  } else {
    out.push_back(static_cast<char>((unit >> 8) & 0xFF));
    out.push_back(static_cast<char>(unit & 0xFF));
  }
}

void append_utf16_cp(std::string& out, std::uint32_t cp, bool little) {
  if (cp <= 0xFFFF) {
    append_utf16_unit(out, static_cast<std::uint16_t>(cp), little);
    return;
  }
  cp -= 0x10000;
  append_utf16_unit(out, static_cast<std::uint16_t>(0xD800 + ((cp >> 10) & 0x3FF)), little);
  append_utf16_unit(out, static_cast<std::uint16_t>(0xDC00 + (cp & 0x3FF)), little);
}

std::string_view unquote_charset(std::string_view s) {
  s = trim_ws(s);
  if (s.size() >= 2) {
    const char a = s.front();
    const char b = s.back();
    if ((a == '"' && b == '"') || (a == '\'' && b == '\'')) {
      s.remove_prefix(1);
      s.remove_suffix(1);
      s = trim_ws(s);
    }
  }
  return s;
}

}  // namespace

Encoding parse_encoding(std::string_view charset) {
  const std::string_view cs = unquote_charset(charset);
  if (cs.empty() || ascii_ieq(cs, "utf-8") || ascii_ieq(cs, "utf8") || ascii_ieq(cs, "unicode-1-1-utf-8")) {
    return Encoding::Utf8;
  }
  if (ascii_ieq(cs, "utf-16le") || ascii_ieq(cs, "utf-16")) return Encoding::Utf16Le;
  if (ascii_ieq(cs, "utf-16be")) return Encoding::Utf16Be;
  // The Encoding standard maps these labels onto windows-1252, not strict Latin-1.
  if (ascii_ieq(cs, "windows-1252") || ascii_ieq(cs, "cp1252") || ascii_ieq(cs, "x-cp1252") ||
      ascii_ieq(cs, "iso-8859-1") || ascii_ieq(cs, "iso8859-1") || ascii_ieq(cs, "iso_8859-1") ||
      ascii_ieq(cs, "latin1") || ascii_ieq(cs, "latin-1") || ascii_ieq(cs, "l1") ||
      ascii_ieq(cs, "cp819") || ascii_ieq(cs, "csisolatin1") || ascii_ieq(cs, "us-ascii") ||
      ascii_ieq(cs, "ascii") || ascii_ieq(cs, "ansi_x3.4-1968")) {
    return Encoding::Windows1252;
  }
  return Encoding::Unsupported;
}

std::optional<DecodedText> decode_body(std::string_view bytes, Encoding encoding) {
  DecodedText decoded;
  decoded.encoding = encoding;
  if (encoding == Encoding::Utf8) {
    if (!decode_utf8(bytes, decoded.utf8)) return std::nullopt;
    return decoded;
  }
  if (encoding == Encoding::Windows1252) {
    const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      const unsigned char c = p[i];
      const std::uint32_t cp = c >= 0x80 && c <= 0x9F ? kCp1252[c - 0x80] : c;
      if (!utf8_append(decoded.utf8, cp)) return std::nullopt;
    }
    return decoded;
  }
  if (encoding == Encoding::Utf16Le || encoding == Encoding::Utf16Be) {
    bool little = encoding == Encoding::Utf16Le;
    std::string_view payload = bytes;
    if (bytes.size() >= 2) {
      const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
      if (p[0] == 0xFE && p[1] == 0xFF) {
        little = false;
        payload.remove_prefix(2);
      } else if (p[0] == 0xFF && p[1] == 0xFE) {
        little = true;
        payload.remove_prefix(2);
      }
    }
    decoded.utf16_endian = little ? Encoding::Utf16Le : Encoding::Utf16Be;
    // Keep the BOM as U+FEFF so it round-trips when the caller had one.
    if (payload.data() != bytes.data()) {
      if (!utf8_append(decoded.utf8, 0xFEFF)) return std::nullopt;
    }
    if (!decode_utf16(payload, little, decoded.utf8)) return std::nullopt;
    return decoded;
  }
  return std::nullopt;
}

std::string encode_body(std::string_view utf8, const DecodedText& decoded, TextKind kind) {
  if (decoded.encoding == Encoding::Utf8) return std::string(utf8);
  std::string out;
  out.reserve(utf8.size());
  if (decoded.encoding == Encoding::Windows1252) {
    std::size_t i = 0;
    while (i < utf8.size()) {
      const std::size_t ascii_start = i;
      while (i < utf8.size() && static_cast<unsigned char>(utf8[i]) <= 0x7F) ++i;
      if (i > ascii_start) out.append(utf8.data() + ascii_start, i - ascii_start);
      if (i >= utf8.size()) break;
      const std::uint32_t cp = utf8_next(utf8, i);
      const int b = cp1252_byte(cp);
      if (b >= 0) {
        out.push_back(static_cast<char>(b));
      } else if (kind == TextKind::Css) {
        append_css_escape(out, cp);
      } else {
        append_html_ref(out, cp);
      }
    }
    return out;
  }
  const bool little = decoded.utf16_endian != Encoding::Utf16Be;
  std::size_t i = 0;
  while (i < utf8.size()) {
    const std::uint32_t cp = utf8_next(utf8, i);
    if (cp >= 0xD800 && cp <= 0xDFFF) continue;
    append_utf16_cp(out, cp, little);
  }
  return out;
}

std::string encode_body(std::string&& utf8, const DecodedText& decoded, TextKind kind) {
  if (decoded.encoding == Encoding::Utf8) return std::move(utf8);
  return encode_body(std::string_view(utf8), decoded, kind);
}

}  // namespace wormhole::rewriter
