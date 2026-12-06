#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace wormhole::wasm_rewriter {

enum class Encoding : int {
  Unsupported = 0,
  Utf8 = 1,
  Windows1252 = 2,
  Utf16Le = 3,
  Utf16Be = 4,
};

enum class TextKind : int {
  Html = 0,
  Css = 1,
  Js = 2,
};

struct DecodedText {
  std::string utf8;
  Encoding encoding = Encoding::Utf8;
  bool utf16_little = true;
};

struct ParsedContentType {
  std::string media_type;
  std::string charset;
};

ParsedContentType parse_content_type(std::string_view header_value);
Encoding parse_encoding(std::string_view charset);
std::optional<DecodedText> decode_body(std::string_view bytes, Encoding encoding);
std::string encode_body(std::string_view utf8, Encoding encoding, bool utf16_little, TextKind kind);

}  // namespace wormhole::wasm_rewriter
