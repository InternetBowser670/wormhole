#pragma once

#include <string>
#include <string_view>

namespace wormhole::rewriter {

// Frozen entry point. Later slices call rewrite() and do not include the
// HTML/CSS parser headers.
struct Input {
  std::string_view body;
  std::string_view content_type;  // media type only, no parameters, lowercase
  std::string_view charset;       // empty means UTF-8
  std::string_view browse_token;
  std::string_view public_origin;  // public base (origin + optional path prefix), no trailing slash
  std::string_view document_url;   // absolute URL of the target document
  std::string_view proxy_prefix = "/p";  // proxy route segment, default "/p"
  bool encode_target = false;      // true: emit /e/<base64url> target segment
};

struct Result {
  bool passthrough = false;  // true: caller sends the original bytes and does not use body
  std::string body;
};

Result rewrite(const Input& in);

}  // namespace wormhole::rewriter
