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
void append_encode_target_url(std::string& out, std::string_view target_url);
std::string encode_target_url(std::string_view target_url);
std::optional<std::string> decode_target_url(std::string_view encoded);

// Precomputed proxy prefix shared across every URL in one document rewrite.
struct ProxyHead {
  std::string prefix;
  // "https://host" or "https://host:port", lowercase, default port omitted.
  std::string origin;
  // origin + base path + proxy prefix + "/", used to unwrap nested proxy URLs.
  std::string route;
  bool encode_target = false;
  // True when prefix characters need no HTML attribute escaping.
  bool attr_safe = true;
  // True when prefix can sit inside an unquoted CSS url().
  bool css_unquoted_safe = true;
};

ProxyHead make_proxy_head(std::string_view proxy_base, std::string_view proxy_prefix,
                          std::string_view token, bool encode_target);

void append_proxy_absolute(std::string& out, const ProxyHead& head, std::string_view absolute_url);

// True when url's origin is this proxy. Nested proxy URLs and same-origin assets match.
bool targets_proxy_origin(const ProxyHead& head, std::string_view url);

// True when http(s) parse + serialize reproduces raw exactly (no query, fragment,
// percent-encoding, userinfo, or port). Callers can prefix it without the URL parser.
bool is_verbatim_http_url(std::string_view raw);

// Appends the proxy form and returns true when raw is a verbatim http(s) URL.
bool append_verbatim_proxy(std::string& out, const ProxyHead& head, std::string_view raw);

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
