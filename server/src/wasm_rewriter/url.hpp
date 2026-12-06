#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace wormhole::wasm_rewriter {

struct AbsoluteUrl {
  std::string scheme;
  bool has_userinfo = false;
  std::string userinfo;
  std::string host;
  std::string port;
  std::string path;
  bool has_query = false;
  std::string query;
  bool has_fragment = false;
  std::string fragment;

  std::string serialize_without_fragment() const;
  std::string serialize() const;
};

struct DocumentBase {
  bool valid = false;
  AbsoluteUrl url;
};

DocumentBase parse_document_base(std::string_view document_url);
std::optional<AbsoluteUrl> resolve_reference(std::string_view raw, const DocumentBase& base);
std::optional<std::string> resolve_reference_str(std::string_view raw, const DocumentBase& base);

std::string encode_uri_component(std::string_view s);
std::string encode_target_url(std::string_view target_url);
std::optional<std::string> decode_target_url(std::string_view encoded);

std::string format_proxy_url(std::string_view proxy_base, std::string_view proxy_prefix,
                             std::string_view token, std::string_view absolute_url,
                             bool encode_target);

std::string proxy_url(std::string_view proxy_base, std::string_view proxy_prefix,
                      std::string_view token, const AbsoluteUrl& url, bool encode_target);

std::string rewrite_url(std::string_view raw_url, const DocumentBase& base,
                        std::string_view proxy_base, std::string_view proxy_prefix,
                        std::string_view token, bool encode_target);

std::string preprocess_url_input(std::string_view raw);
std::optional<std::string_view> extract_url_scheme(std::string_view cleaned);

}  // namespace wormhole::wasm_rewriter
