#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace wormhole::rewriter {

enum class Encoding {
  Utf8,
  Utf16Le,
  Utf16Be,
  Windows1252,
  Unsupported,
};

enum class TextKind { Html, Css };

struct DecodedText {
  std::string utf8;
  Encoding encoding = Encoding::Utf8;
  // Byte order used for UTF-16 output. Utf8/Windows1252 ignore this.
  Encoding utf16_endian = Encoding::Utf16Le;
};

Encoding parse_encoding(std::string_view charset);

// nullopt when the bytes are not valid in that encoding.
std::optional<DecodedText> decode_body(std::string_view bytes, Encoding encoding);

// Re-encodes UTF-8. Characters that do not fit become numeric (HTML) or hex (CSS) escapes.
std::string encode_body(std::string_view utf8, const DecodedText& decoded, TextKind kind);
std::string encode_body(std::string&& utf8, const DecodedText& decoded, TextKind kind);

}  // namespace wormhole::rewriter
