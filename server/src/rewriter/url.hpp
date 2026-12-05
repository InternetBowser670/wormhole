#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace wormhole::rewriter {

struct AbsoluteUrl {
  std::string scheme;
  bool has_userinfo = false;
  std::string userinfo;
  std::string host;
  std::string port;  // empty when absent or the scheme default
  std::string path;  // begins with '/' for http(s)
  bool has_query = false;
  std::string query;
  bool has_fragment = false;
  std::string fragment;

  std::string serialize_without_fragment() const;
};

struct DocumentBase {
  bool valid = false;
  AbsoluteUrl url;
};

DocumentBase parse_document_base(std::string_view document_url);

// nullopt: leave the reference unchanged (fragment-only, non-http(s) scheme, or unresolvable).
std::optional<AbsoluteUrl> resolve_reference(std::string_view raw, const DocumentBase& base);

// Unpadded RFC 4648 §5 base64url codec for encoded proxy target segments.
std::string encode_target_url(std::string_view target_url);
std::optional<std::string> decode_target_url(std::string_view encoded);

// Decodes the path tail after "/p/<token>/":
// - "e/<base64url>[?extra_query]" -> base64url-decoded target URL (merging extra_query if present)
// - standard cleartext target -> restores reverse-proxy-collapsed "https:/" -> "https://"
// Returns nullopt if an encoded target segment is malformed or contains control characters.
std::optional<std::string> decode_proxy_target(std::string_view raw_target);

// Formats "<public_base><proxy_prefix>/<token>/<target>[#fragment]" (or "/e/<base64url>[#fragment]").
std::string format_proxy_url(std::string_view public_base, std::string_view proxy_prefix,
                             std::string_view token, std::string_view absolute_url,
                             bool encode_target = false);

std::string proxy_url(std::string_view origin, std::string_view token, const AbsoluteUrl& url,
                      std::string_view proxy_prefix = "/p", bool encode_target = false);

}  // namespace wormhole::rewriter
