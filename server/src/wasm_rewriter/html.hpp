#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace wormhole::wasm_rewriter {

using ScriptHookFn = std::optional<std::string> (*)(
    std::string_view code, std::string_view base_url, bool is_module, bool inline_event,
    std::string_view attrs_json, void* user);

using ImportMapHookFn = std::optional<std::string> (*)(
    std::string_view json_text, std::string_view base_url, void* user);

struct HtmlRewriteOptions {
  std::string_view document_url = "";
  std::string_view proxy_base = "";
  std::string_view proxy_prefix = "/frame/v2";
  std::string_view token = "";
  std::string_view runtime_name = "__wh$";
  std::string_view bootstrap_html = "";
  bool encode_target = false;
  bool xml = false;
  bool js_enabled = false;
  bool builtin_js = false;
  bool importmap_enabled = false;
  bool builtin_importmap = false;
  ScriptHookFn script_hook = nullptr;
  ImportMapHookFn importmap_hook = nullptr;
  void* hook_user = nullptr;
};

// Returns std::nullopt if no edits were needed (caller keeps original input).
std::optional<std::string> rewrite_html(std::string_view html, const HtmlRewriteOptions& opts);

}  // namespace wormhole::wasm_rewriter
