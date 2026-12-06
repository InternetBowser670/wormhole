#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace wormhole::wasm_rewriter {

struct JsRewriteOptions {
  std::string_view runtime_name = "__wh$";
  std::string_view base_url = "";
  std::string_view proxy_base = "";
  std::string_view proxy_prefix = "/frame/v2";
  std::string_view token = "";
  bool encode_target = false;
  bool is_module = false;
  bool inline_event = false;
};

// Returns std::nullopt when source needs no rewriting (no-op fast path).
std::optional<std::string> rewrite_js(std::string_view src, const JsRewriteOptions& opts);

// Returns std::nullopt when JSON is invalid, non-object, or unchanged.
std::optional<std::string> rewrite_import_map(std::string_view json_text,
                                              std::string_view base_url,
                                              std::string_view proxy_base,
                                              std::string_view proxy_prefix,
                                              std::string_view token,
                                              bool encode_target);

std::string encode_json_string(std::string_view s);

}  // namespace wormhole::wasm_rewriter
