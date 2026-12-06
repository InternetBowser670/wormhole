#include "ascii.hpp"
#include "charset.hpp"
#include "css.hpp"
#include "html.hpp"
#include "js_rewriter.hpp"
#include "url.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

extern "C" {

// Optional JS callbacks for custom rewriteScript / rewriteImportMap hooks.
__attribute__((import_module("env"), import_name("__wh_script_hook")))
std::uint32_t wh_script_hook(std::uint32_t code_ptr, std::uint32_t code_len,
                             std::uint32_t base_ptr, std::uint32_t base_len,
                             std::uint32_t flags, std::uint32_t attrs_ptr,
                             std::uint32_t attrs_len);

__attribute__((import_module("env"), import_name("__wh_importmap_hook")))
std::uint32_t wh_importmap_hook(std::uint32_t json_ptr, std::uint32_t json_len,
                                std::uint32_t base_ptr, std::uint32_t base_len);

}  // extern "C"

namespace {

using namespace wormhole::wasm_rewriter;

constexpr std::uint32_t FLAG_XML = 1u << 0;
constexpr std::uint32_t FLAG_ENCODE_TARGET = 1u << 1;
constexpr std::uint32_t FLAG_JS_ENABLED = 1u << 2;
constexpr std::uint32_t FLAG_BUILTIN_JS = 1u << 3;
constexpr std::uint32_t FLAG_IMPORTMAP_ENABLED = 1u << 4;
constexpr std::uint32_t FLAG_BUILTIN_IMPORTMAP = 1u << 5;
constexpr std::uint32_t FLAG_IS_MODULE = 1u << 6;
constexpr std::uint32_t FLAG_BODY_IS_STRING = 1u << 7;

enum MediaTypeId : std::uint32_t {
  MT_OTHER = 0,
  MT_TEXT_HTML = 1,
  MT_XHTML = 2,
  MT_TEXT_CSS = 3,
  MT_APP_JS = 4,
  MT_TEXT_JS = 5,
  MT_APP_XJS = 6,
  MT_TEXT_ECMA = 7,
  MT_APP_ECMA = 8,
};

struct OutSlot {
  bool in_use = false;
  std::string data;
  std::uint32_t meta = 0;
};

int g_depth = 0;
std::string g_in_buf;
std::vector<OutSlot> g_slots;
std::string g_hook_out;

struct DepthGuard {
  DepthGuard() { ++g_depth; }
  ~DepthGuard() { --g_depth; }
};

std::int32_t store_slot(std::string&& data, std::uint32_t meta = 0) {
  if (g_slots.empty()) g_slots.resize(1);
  if (g_depth <= 1 && !g_slots[0].in_use) {
    g_slots[0].in_use = true;
    g_slots[0].data = std::move(data);
    g_slots[0].meta = meta;
    return 0;
  }
  for (std::size_t i = 1; i < g_slots.size(); ++i) {
    if (!g_slots[i].in_use) {
      g_slots[i].in_use = true;
      g_slots[i].data = std::move(data);
      g_slots[i].meta = meta;
      return static_cast<std::int32_t>(i);
    }
  }
  const std::int32_t idx = static_cast<std::int32_t>(g_slots.size());
  g_slots.push_back(OutSlot{true, std::move(data), meta});
  return idx;
}

std::string_view slice_arg(const char*& p, std::uint32_t len) {
  std::string_view sv(p, len);
  p += len;
  return sv;
}

std::optional<std::string> call_js_script_hook(std::string_view code, std::string_view base_url,
                                               bool is_module, bool inline_event,
                                               std::string_view attrs_json, void*) {
  const std::uint32_t flags = (is_module ? 1u : 0u) | (inline_event ? 2u : 0u);
  const std::uint32_t ok = wh_script_hook(
      static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(code.data())),
      static_cast<std::uint32_t>(code.size()),
      static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(base_url.data())),
      static_cast<std::uint32_t>(base_url.size()), flags,
      static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(attrs_json.data())),
      static_cast<std::uint32_t>(attrs_json.size()));
  if (!ok) return std::nullopt;
  return std::string(g_hook_out);
}

std::optional<std::string> call_js_importmap_hook(std::string_view json_text,
                                                  std::string_view base_url, void*) {
  const std::uint32_t ok = wh_importmap_hook(
      static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(json_text.data())),
      static_cast<std::uint32_t>(json_text.size()),
      static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(base_url.data())),
      static_cast<std::uint32_t>(base_url.size()));
  if (!ok) return std::nullopt;
  return std::string(g_hook_out);
}

MediaTypeId classify_media_type(std::string_view mt) {
  if (mt == "text/html") return MT_TEXT_HTML;
  if (mt == "application/xhtml+xml") return MT_XHTML;
  if (mt == "text/css") return MT_TEXT_CSS;
  if (mt == "application/javascript") return MT_APP_JS;
  if (mt == "text/javascript") return MT_TEXT_JS;
  if (mt == "application/x-javascript") return MT_APP_XJS;
  if (mt == "text/ecmascript") return MT_TEXT_ECMA;
  if (mt == "application/ecmascript") return MT_APP_ECMA;
  return MT_OTHER;
}

}  // namespace

extern "C" {

__attribute__((export_name("rw_alloc")))
void* rw_alloc(std::uint32_t size) {
  return std::malloc(size == 0 ? 1u : size);
}

__attribute__((export_name("rw_dealloc")))
void rw_dealloc(void* ptr) {
  std::free(ptr);
}

__attribute__((export_name("rw_acquire_in")))
std::uint8_t* rw_acquire_in(std::uint32_t needed) {
  if (g_depth == 0) {
    if (g_in_buf.size() < needed) {
      g_in_buf.resize(needed);
    }
    return reinterpret_cast<std::uint8_t*>(g_in_buf.data());
  }
  return static_cast<std::uint8_t*>(std::malloc(needed == 0 ? 1u : needed));
}

__attribute__((export_name("rw_release_in")))
void rw_release_in(std::uint8_t* ptr) {
  if (!ptr) return;
  if (reinterpret_cast<char*>(ptr) == g_in_buf.data()) return;
  std::free(ptr);
}

__attribute__((export_name("rw_hook_out_buf")))
std::uint8_t* rw_hook_out_buf(std::uint32_t len) {
  g_hook_out.resize(len);
  return reinterpret_cast<std::uint8_t*>(g_hook_out.data());
}

__attribute__((export_name("rw_slot_ptr")))
std::uint32_t rw_slot_ptr(std::int32_t slot) {
  if (slot < 0 || static_cast<std::size_t>(slot) >= g_slots.size()) return 0;
  return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_slots[slot].data.data()));
}

__attribute__((export_name("rw_slot_len")))
std::uint32_t rw_slot_len(std::int32_t slot) {
  if (slot < 0 || static_cast<std::size_t>(slot) >= g_slots.size()) return 0;
  return static_cast<std::uint32_t>(g_slots[slot].data.size());
}

__attribute__((export_name("rw_slot_meta")))
std::uint32_t rw_slot_meta(std::int32_t slot) {
  if (slot < 0 || static_cast<std::size_t>(slot) >= g_slots.size()) return 0;
  return g_slots[slot].meta;
}

__attribute__((export_name("rw_release_slot")))
void rw_release_slot(std::int32_t slot) {
  if (slot < 0 || static_cast<std::size_t>(slot) >= g_slots.size()) return;
  g_slots[slot].in_use = false;
  if (slot > 0 && g_slots[slot].data.capacity() > 262144u) {
    std::string().swap(g_slots[slot].data);
  } else {
    g_slots[slot].data.clear();
  }
}

__attribute__((export_name("rw_encode_target_url")))
std::int32_t rw_encode_target_url(std::uint32_t ptr, std::uint32_t len) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(ptr));
  return store_slot(encode_target_url(std::string_view(p, len)));
}

__attribute__((export_name("rw_decode_target_url")))
std::int32_t rw_decode_target_url(std::uint32_t ptr, std::uint32_t len) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(ptr));
  auto res = decode_target_url(std::string_view(p, len));
  if (!res) return -1;
  return store_slot(std::move(*res));
}

__attribute__((export_name("rw_resolve_reference")))
std::int32_t rw_resolve_reference(std::uint32_t base_ptr, std::uint32_t len_raw,
                                  std::uint32_t len_base) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view raw = slice_arg(p, len_raw);
  const std::string_view base_str = slice_arg(p, len_base);
  const DocumentBase base = parse_document_base(base_str);
  auto res = resolve_reference_str(raw, base);
  if (!res) return -1;
  return store_slot(std::move(*res));
}

__attribute__((export_name("rw_rewrite_url")))
std::int32_t rw_rewrite_url(std::uint32_t base_ptr, std::uint32_t len_raw,
                            std::uint32_t len_doc, std::uint32_t len_pbase,
                            std::uint32_t len_pprefix, std::uint32_t len_tok,
                            std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view raw = slice_arg(p, len_raw);
  const std::string_view doc = slice_arg(p, len_doc);
  const std::string_view pbase = slice_arg(p, len_pbase);
  const std::string_view pprefix = slice_arg(p, len_pprefix);
  const std::string_view tok = slice_arg(p, len_tok);
  const DocumentBase base = parse_document_base(doc);
  auto abs = resolve_reference(raw, base);
  if (!abs) return -1;
  return store_slot(
      proxy_url(pbase, pprefix, tok, *abs, (flags & FLAG_ENCODE_TARGET) != 0));
}

__attribute__((export_name("rw_rewrite_css")))
std::int32_t rw_rewrite_css(std::uint32_t base_ptr, std::uint32_t len_css,
                            std::uint32_t len_doc, std::uint32_t len_pbase,
                            std::uint32_t len_pprefix, std::uint32_t len_tok,
                            std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view css = slice_arg(p, len_css);
  const std::string_view doc = slice_arg(p, len_doc);
  const std::string_view pbase = slice_arg(p, len_pbase);
  const std::string_view pprefix = slice_arg(p, len_pprefix);
  const std::string_view tok = slice_arg(p, len_tok);
  const DocumentBase base = parse_document_base(doc);
  std::string out =
      rewrite_css(css, base, pbase, pprefix, tok, (flags & FLAG_ENCODE_TARGET) != 0);
  if (out == css) return -1;
  return store_slot(std::move(out));
}

__attribute__((export_name("rw_rewrite_js")))
std::int32_t rw_rewrite_js(std::uint32_t base_ptr, std::uint32_t len_src,
                           std::uint32_t len_rt, std::uint32_t len_base,
                           std::uint32_t len_pbase, std::uint32_t len_pprefix,
                           std::uint32_t len_tok, std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view src = slice_arg(p, len_src);
  JsRewriteOptions opts;
  opts.runtime_name = slice_arg(p, len_rt);
  opts.base_url = slice_arg(p, len_base);
  opts.proxy_base = slice_arg(p, len_pbase);
  opts.proxy_prefix = slice_arg(p, len_pprefix);
  opts.token = slice_arg(p, len_tok);
  opts.encode_target = (flags & FLAG_ENCODE_TARGET) != 0;
  opts.is_module = (flags & FLAG_IS_MODULE) != 0;
  opts.inline_event = (flags & 0x100u) != 0;

  auto res = rewrite_js(src, opts);
  if (!res) return -1;
  return store_slot(std::move(*res));
}

__attribute__((export_name("rw_rewrite_import_map")))
std::int32_t rw_rewrite_import_map(std::uint32_t base_ptr, std::uint32_t len_json,
                                   std::uint32_t len_base, std::uint32_t len_pbase,
                                   std::uint32_t len_pprefix, std::uint32_t len_tok,
                                   std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view json = slice_arg(p, len_json);
  const std::string_view base = slice_arg(p, len_base);
  const std::string_view pbase = slice_arg(p, len_pbase);
  const std::string_view pprefix = slice_arg(p, len_pprefix);
  const std::string_view tok = slice_arg(p, len_tok);
  auto res =
      rewrite_import_map(json, base, pbase, pprefix, tok, (flags & FLAG_ENCODE_TARGET) != 0);
  if (!res) return -1;
  return store_slot(std::move(*res));
}

__attribute__((export_name("rw_rewrite_html")))
std::int32_t rw_rewrite_html(std::uint32_t base_ptr, std::uint32_t len_html,
                             std::uint32_t len_doc, std::uint32_t len_pbase,
                             std::uint32_t len_pprefix, std::uint32_t len_tok,
                             std::uint32_t len_rt, std::uint32_t len_boot,
                             std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view html = slice_arg(p, len_html);
  HtmlRewriteOptions opts;
  opts.document_url = slice_arg(p, len_doc);
  opts.proxy_base = slice_arg(p, len_pbase);
  opts.proxy_prefix = slice_arg(p, len_pprefix);
  opts.token = slice_arg(p, len_tok);
  opts.runtime_name = slice_arg(p, len_rt);
  opts.bootstrap_html = slice_arg(p, len_boot);
  opts.encode_target = (flags & FLAG_ENCODE_TARGET) != 0;
  opts.xml = (flags & FLAG_XML) != 0;
  opts.js_enabled = (flags & FLAG_JS_ENABLED) != 0;
  opts.builtin_js = (flags & FLAG_BUILTIN_JS) != 0;
  opts.importmap_enabled = (flags & FLAG_IMPORTMAP_ENABLED) != 0;
  opts.builtin_importmap = (flags & FLAG_BUILTIN_IMPORTMAP) != 0;
  opts.script_hook = (opts.js_enabled && !opts.builtin_js) ? call_js_script_hook : nullptr;
  opts.importmap_hook =
      (opts.importmap_enabled && !opts.builtin_importmap) ? call_js_importmap_hook : nullptr;

  auto res = rewrite_html(html, opts);
  if (!res) return -1;
  return store_slot(std::move(*res));
}

__attribute__((export_name("rw_rewrite_document")))
std::int32_t rw_rewrite_document(std::uint32_t base_ptr, std::uint32_t len_body,
                                 std::uint32_t len_ct, std::uint32_t len_cs,
                                 std::uint32_t len_doc, std::uint32_t len_pbase,
                                 std::uint32_t len_pprefix, std::uint32_t len_tok,
                                 std::uint32_t len_rt, std::uint32_t len_boot,
                                 std::uint32_t flags) {
  DepthGuard dg;
  const char* p = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(base_ptr));
  const std::string_view raw_body = slice_arg(p, len_body);
  const std::string_view ct = slice_arg(p, len_ct);
  const std::string_view cs_override = slice_arg(p, len_cs);
  const std::string_view doc_url = slice_arg(p, len_doc);
  const std::string_view pbase = slice_arg(p, len_pbase);
  const std::string_view pprefix = slice_arg(p, len_pprefix);
  const std::string_view tok = slice_arg(p, len_tok);
  const std::string_view rt = slice_arg(p, len_rt);
  const std::string_view boot = slice_arg(p, len_boot);

  const ParsedContentType parsed_ct = parse_content_type(ct);
  const MediaTypeId mt_id = classify_media_type(parsed_ct.media_type);
  const bool is_html = (mt_id == MT_TEXT_HTML || mt_id == MT_XHTML);
  const bool is_css = (mt_id == MT_TEXT_CSS);
  const bool is_js = (mt_id >= MT_APP_JS && mt_id <= MT_APP_ECMA);
  const bool js_enabled = (flags & FLAG_JS_ENABLED) != 0;

  if (!is_html && !is_css && !(is_js && js_enabled)) return -1;

  const std::string_view charset_raw = cs_override.empty() ? std::string_view(parsed_ct.charset)
                                                           : cs_override;
  const Encoding encoding = parse_encoding(charset_raw);
  if (encoding == Encoding::Unsupported) return -1;

  DecodedText decoded;
  if ((flags & FLAG_BODY_IS_STRING) != 0) {
    decoded.utf8.assign(raw_body);
    decoded.encoding = Encoding::Utf8;
    decoded.utf16_little = true;
  } else {
    auto opt = decode_body(raw_body, encoding);
    if (!opt) return -1;
    decoded = std::move(*opt);
  }

  std::string rewritten_utf8;
  TextKind kind = TextKind::Html;
  const bool encode_target = (flags & FLAG_ENCODE_TARGET) != 0;

  if (is_css) {
    kind = TextKind::Css;
    const DocumentBase base = parse_document_base(doc_url);
    rewritten_utf8 = rewrite_css(decoded.utf8, base, pbase, pprefix, tok, encode_target);
  } else if (is_js) {
    kind = TextKind::Js;
    if ((flags & FLAG_BUILTIN_JS) != 0) {
      JsRewriteOptions jopts;
      jopts.runtime_name = rt;
      jopts.base_url = doc_url;
      jopts.proxy_base = pbase;
      jopts.proxy_prefix = pprefix;
      jopts.token = tok;
      jopts.encode_target = encode_target;
      jopts.is_module = (flags & FLAG_IS_MODULE) != 0;
      auto res = rewrite_js(decoded.utf8, jopts);
      rewritten_utf8 = res ? std::move(*res) : std::move(decoded.utf8);
    } else {
      auto res = call_js_script_hook(decoded.utf8, doc_url, (flags & FLAG_IS_MODULE) != 0,
                                     false, "{}", nullptr);
      if (!res) return -1;
      rewritten_utf8 = std::move(*res);
    }
  } else {
    HtmlRewriteOptions hopts;
    hopts.document_url = doc_url;
    hopts.proxy_base = pbase;
    hopts.proxy_prefix = pprefix;
    hopts.token = tok;
    hopts.runtime_name = rt;
    hopts.bootstrap_html = boot;
    hopts.encode_target = encode_target;
    hopts.xml = (mt_id == MT_XHTML);
    hopts.js_enabled = js_enabled;
    hopts.builtin_js = (flags & FLAG_BUILTIN_JS) != 0;
    hopts.importmap_enabled = (flags & FLAG_IMPORTMAP_ENABLED) != 0;
    hopts.builtin_importmap = (flags & FLAG_BUILTIN_IMPORTMAP) != 0;
    hopts.script_hook = (hopts.js_enabled && !hopts.builtin_js) ? call_js_script_hook : nullptr;
    hopts.importmap_hook =
        (hopts.importmap_enabled && !hopts.builtin_importmap) ? call_js_importmap_hook : nullptr;

    auto res = rewrite_html(decoded.utf8, hopts);
    rewritten_utf8 = res ? std::move(*res) : std::move(decoded.utf8);
  }

  std::string out_bytes =
      encode_body(rewritten_utf8, decoded.encoding, decoded.utf16_little, kind);
  const std::uint32_t meta = (static_cast<std::uint32_t>(mt_id) << 8) |
                             static_cast<std::uint32_t>(decoded.encoding) |
                             (decoded.utf16_little ? (1u << 16) : 0u);
  return store_slot(std::move(out_bytes), meta);
}

}  // extern "C"
