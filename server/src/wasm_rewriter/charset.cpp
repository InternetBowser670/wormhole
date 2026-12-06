#include "charset.hpp"

#include "ascii.hpp"

#include <cstdint>

namespace wormhole::wasm_rewriter {
namespace {

constexpr std::uint32_t kCp1252[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};

bool decode_utf8_check(std::string_view bytes) {
  const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
  const std::size_t n = bytes.size();
  std::size_t i = 0;
  while (i < n) {
    const unsigned char c = p[i];
    if (c <= 0x7Fu) {
      ++i;
      continue;
    }
    std::size_t need = 0;
    if (c >= 0xC2u && c <= 0xDFu) need = 1;
    else if (c >= 0xE0u && c <= 0xEFu) need = 2;
    else if (c >= 0xF0u && c <= 0xF4u) need = 3;
    else return false;
    if (i + need >= n) return false;
    for (std::size_t k = 1; k <= need; ++k) {
      const unsigned char cc = p[i + k];
      if ((cc & 0xC0u) != 0x80u) return false;
      if (k == 1) {
        if (c == 0xE0u && cc < 0xA0u) return false;
        if (c == 0xEDu && cc > 0x9Fu) return false;
        if (c == 0xF0u && cc < 0x90u) return false;
        if (c == 0xF4u && cc > 0x8Fu) return false;
      }
    }
    i += 1 + need;
  }
  return true;
}

bool decode_utf16(std::string_view bytes, bool little, std::string& out) {
  if (bytes.size() % 2 != 0) return false;
  const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
  const std::size_t n = bytes.size();
  out.reserve(out.size() + n);
  for (std::size_t i = 0; i < n; i += 2) {
    const std::uint16_t unit = little
                                   ? static_cast<std::uint16_t>(p[i] | (p[i + 1] << 8))
                                   : static_cast<std::uint16_t>((p[i] << 8) | p[i + 1]);
    std::uint32_t cp = unit;
    if (unit >= 0xD800u && unit <= 0xDBFFu) {
      if (i + 3 >= n) return false;
      const std::uint16_t low = little
                                    ? static_cast<std::uint16_t>(p[i + 2] | (p[i + 3] << 8))
                                    : static_cast<std::uint16_t>((p[i + 2] << 8) | p[i + 3]);
      if (low < 0xDC00u || low > 0xDFFFu) return false;
      cp = 0x10000u + (((unit - 0xD800u) << 10) | (low - 0xDC00u));
      i += 2;
    } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
      return false;
    }
    append_utf8(out, cp);
  }
  return true;
}

std::uint32_t utf8_next(std::string_view s, std::size_t& i) {
  const auto* p = reinterpret_cast<const unsigned char*>(s.data());
  const unsigned char c = p[i];
  if (c <= 0x7Fu) {
    ++i;
    return c;
  }
  std::uint32_t cp = 0;
  std::size_t need = 0;
  if ((c & 0xE0u) == 0xC0u) {
    cp = c & 0x1Fu;
    need = 1;
  } else if ((c & 0xF0u) == 0xE0u) {
    cp = c & 0x0Fu;
    need = 2;
  } else if ((c & 0xF8u) == 0xF0u) {
    cp = c & 0x07u;
    need = 3;
  } else {
    ++i;
    return 0xFFFDu;
  }
  ++i;
  for (std::size_t k = 0; k < need && i < s.size(); ++k, ++i) {
    cp = (cp << 6) | (p[i] & 0x3Fu);
  }
  return cp;
}

int cp1252_byte(std::uint32_t cp) {
  if (cp <= 0x7Fu || (cp >= 0xA0u && cp <= 0xFFu)) return static_cast<int>(cp);
  if (cp == 0x81u || cp == 0x8Du || cp == 0x8Fu || cp == 0x90u || cp == 0x9Du) {
    return static_cast<int>(cp);
  }
  for (int i = 0; i < 32; ++i) {
    if (kCp1252[i] == cp) return 0x80 + i;
  }
  return -1;
}

void append_html_ref(std::string& out, std::uint32_t cp) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out += "&#x";
  char buf[8];
  int n = 0;
  std::uint32_t v = cp;
  if (v == 0) buf[n++] = '0';
  while (v > 0) {
    buf[n++] = kHex[v & 0xFu];
    v >>= 4;
  }
  while (n > 0) out.push_back(buf[--n]);
  out.push_back(';');
}

void append_css_escape(std::string& out, std::uint32_t cp) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out.push_back('\\');
  char buf[6];
  for (int i = 5; i >= 0; --i) {
    buf[i] = kHex[cp & 0xFu];
    cp >>= 4;
  }
  out.append(buf, 6);
  out.push_back(' ');
}

void append_utf16_unit(std::string& out, std::uint16_t unit, bool little) {
  if (little) {
    out.push_back(static_cast<char>(unit & 0xFFu));
    out.push_back(static_cast<char>((unit >> 8) & 0xFFu));
  } else {
    out.push_back(static_cast<char>((unit >> 8) & 0xFFu));
    out.push_back(static_cast<char>(unit & 0xFFu));
  }
}

void append_utf16_cp(std::string& out, std::uint32_t cp, bool little) {
  if (cp <= 0xFFFFu) {
    append_utf16_unit(out, static_cast<std::uint16_t>(cp), little);
    return;
  }
  cp -= 0x10000u;
  append_utf16_unit(out, static_cast<std::uint16_t>(0xD800u + ((cp >> 10) & 0x3FFu)), little);
  append_utf16_unit(out, static_cast<std::uint16_t>(0xDC00u + (cp & 0x3FFu)), little);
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

ParsedContentType parse_content_type(std::string_view header_value) {
  ParsedContentType res;
  const auto first_semi = header_value.find(';');
  const std::string_view media =
      first_semi == std::string_view::npos ? header_value : header_value.substr(0, first_semi);
  res.media_type = ascii_lower(trim_ws(media));
  if (first_semi == std::string_view::npos) return res;

  std::size_t pos = first_semi + 1;
  while (pos < header_value.size()) {
    const auto next_semi = header_value.find(';', pos);
    const std::string_view part = trim_ws(
        next_semi == std::string_view::npos
            ? header_value.substr(pos)
            : header_value.substr(pos, next_semi - pos));
    const auto eq = part.find('=');
    if (eq != std::string_view::npos) {
      const std::string_view k = trim_ws(part.substr(0, eq));
      if (ascii_ieq(k, "charset")) {
        res.charset = ascii_lower(unquote_charset(part.substr(eq + 1)));
        break;
      }
    }
    if (next_semi == std::string_view::npos) break;
    pos = next_semi + 1;
  }
  return res;
}

Encoding parse_encoding(std::string_view charset) {
  const std::string cs = ascii_lower(unquote_charset(charset));
  if (cs.empty() || cs == "utf-8" || cs == "utf8" || cs == "unicode-1-1-utf-8") {
    return Encoding::Utf8;
  }
  if (cs == "utf-16le" || cs == "utf-16") return Encoding::Utf16Le;
  if (cs == "utf-16be") return Encoding::Utf16Be;
  if (cs == "windows-1252" || cs == "cp1252" || cs == "x-cp1252" || cs == "iso-8859-1" ||
      cs == "iso8859-1" || cs == "iso_8859-1" || cs == "latin1" || cs == "latin-1" ||
      cs == "l1" || cs == "cp819" || cs == "csisolatin1" || cs == "us-ascii" ||
      cs == "ascii" || cs == "ansi_x3.4-1968") {
    return Encoding::Windows1252;
  }
  return Encoding::Unsupported;
}

std::optional<DecodedText> decode_body(std::string_view bytes, Encoding encoding) {
  DecodedText decoded;
  decoded.encoding = encoding;
  if (encoding == Encoding::Utf8) {
    if (!decode_utf8_check(bytes)) return std::nullopt;
    // Strip optional UTF-8 BOM only? TextDecoder("utf-8") strips U+FEFF BOM if present.
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
      decoded.utf8.assign(bytes.substr(3));
    } else {
      decoded.utf8.assign(bytes);
    }
    return decoded;
  }
  if (encoding == Encoding::Windows1252) {
    decoded.utf8.reserve(bytes.size());
    const auto* p = reinterpret_cast<const unsigned char*>(bytes.data());
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      const unsigned char c = p[i];
      const std::uint32_t cp = (c >= 0x80u && c <= 0x9Fu) ? kCp1252[c - 0x80u] : c;
      append_utf8(decoded.utf8, cp);
    }
    return decoded;
  }
  if (encoding == Encoding::Utf16Le || encoding == Encoding::Utf16Be) {
    bool little = (encoding == Encoding::Utf16Le);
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
    decoded.utf16_little = little;
    if (payload.data() != bytes.data()) {
      append_utf8(decoded.utf8, 0xFEFFu);
    }
    if (!decode_utf16(payload, little, decoded.utf8)) return std::nullopt;
    return decoded;
  }
  return std::nullopt;
}

std::string encode_body(std::string_view utf8, Encoding encoding, bool utf16_little, TextKind kind) {
  if (encoding == Encoding::Utf8) return std::string(utf8);
  std::string out;
  if (encoding == Encoding::Windows1252) {
    out.reserve(utf8.size());
    std::size_t i = 0;
    while (i < utf8.size()) {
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
  out.reserve(utf8.size() * 2);
  std::size_t i = 0;
  while (i < utf8.size()) {
    const std::uint32_t cp = utf8_next(utf8, i);
    if (cp >= 0xD800u && cp <= 0xDFFFu) continue;
    append_utf16_cp(out, cp, utf16_little);
  }
  return out;
}

}  // namespace wormhole::wasm_rewriter
