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

std::string proxy_url(std::string_view origin, std::string_view token, const AbsoluteUrl& url);

}  // namespace wormhole::rewriter
