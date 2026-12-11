#include "html.hpp"

#include "ascii.hpp"
#include "css.hpp"
#include "js_rewriter.hpp"
#include "url.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace wormhole::wasm_rewriter {
namespace {

std::optional<std::uint32_t> named_entity(std::string_view name) {
  if (ascii_ieq(name, "amp")) return static_cast<std::uint32_t>('&');
  if (ascii_ieq(name, "lt")) return static_cast<std::uint32_t>('<');
  if (ascii_ieq(name, "gt")) return static_cast<std::uint32_t>('>');
  if (ascii_ieq(name, "quot")) return static_cast<std::uint32_t>('"');
  if (ascii_ieq(name, "apos")) return static_cast<std::uint32_t>('\'');
  if (ascii_ieq(name, "nbsp")) return static_cast<std::uint32_t>(0xA0u);
  return std::nullopt;
}

std::optional<std::uint32_t> numeric_entity(std::string_view body) {
  if (body.empty()) return std::nullopt;
  int base = 10;
  std::size_t i = 0;
  if (body[0] == 'x' || body[0] == 'X') {
    base = 16;
    i = 1;
    if (i >= body.size()) return std::nullopt;
  }
  std::uint32_t cp = 0;
  bool any = false;
  for (; i < body.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(body[i]);
    int digit = -1;
    if (is_ascii_digit(c)) digit = c - '0';
    else if (base == 16 && c >= 'a' && c <= 'f') digit = c - 'a' + 10;
    else if (base == 16 && c >= 'A' && c <= 'F') digit = c - 'A' + 10;
    else return std::nullopt;
    any = true;
    cp = cp * static_cast<std::uint32_t>(base) + static_cast<std::uint32_t>(digit);
    if (cp > 0x10FFFFu) return static_cast<std::uint32_t>(0xFFFDu);
  }
  if (!any) return std::nullopt;
  if (cp == 0 || (cp >= 0xD800u && cp <= 0xDFFFu)) return static_cast<std::uint32_t>(0xFFFDu);
  return cp;
}

std::string decode_entities(std::string_view in) {
  if (in.find('&') == std::string_view::npos) return std::string(in);
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size();) {
    if (in[i] != '&') {
      out.push_back(in[i]);
      ++i;
      continue;
    }
    const auto semi = in.find(';', i + 1);
    if (semi == std::string_view::npos || semi - i > 32) {
      out.push_back('&');
      ++i;
      continue;
    }
    const std::string_view ent = in.substr(i + 1, semi - (i + 1));
    std::optional<std::uint32_t> cp;
    if (!ent.empty() && ent[0] == '#') cp = numeric_entity(ent.substr(1));
    else cp = named_entity(ent);
    if (!cp) {
      out.push_back('&');
      ++i;
      continue;
    }
    append_utf8(out, *cp);
    i = semi + 1;
  }
  return out;
}

std::string escape_attr(std::string_view s, char quote) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '&') out += "&amp;";
    else if (c == '"' && quote == '"') out += "&quot;";
    else if (c == '\'' && quote == '\'') out += "&#39;";
    else if (c == '<') out += "&lt;";
    else out.push_back(static_cast<char>(c));
  }
  return out;
}

bool needs_attr_quotes(std::string_view value) {
  if (value.empty()) return true;
  for (unsigned char c : value) {
    if (is_html_ws(c) || c == '"' || c == '\'' || c == '=' || c == '<' || c == '>' || c == '`') {
      return true;
    }
  }
  return false;
}

std::string format_attr_value(std::string_view value, char quote) {
  if (quote == 0 && needs_attr_quotes(value)) {
    return "\"" + escape_attr(value, '"') + "\"";
  }
  return escape_attr(value, quote);
}

bool is_plain_url_attr(std::string_view tag, std::string_view attr) {
  if (ascii_ieq(attr, "href") || ascii_ieq(attr, "src") || ascii_ieq(attr, "action") ||
      ascii_ieq(attr, "poster") || ascii_ieq(attr, "cite") || ascii_ieq(attr, "formaction") ||
      ascii_ieq(attr, "background") || ascii_ieq(attr, "xlink:href")) {
    return true;
  }
  return ascii_ieq(attr, "data") && ascii_ieq(tag, "object");
}

bool is_srcset_attr(std::string_view attr) {
  return ascii_ieq(attr, "srcset") || ascii_ieq(attr, "imagesrcset");
}

bool is_on_event_attr(std::string_view attr) {
  if (attr.size() < 3 || ascii_lower_char(static_cast<unsigned char>(attr[0])) != 'o' ||
      ascii_lower_char(static_cast<unsigned char>(attr[1])) != 'n') {
    return false;
  }
  for (std::size_t i = 2; i < attr.size(); ++i) {
    const char c = ascii_lower_char(static_cast<unsigned char>(attr[i]));
    if (c < 'a' || c > 'z') return false;
  }
  return true;
}

bool name_is(std::string_view name, std::string_view lit) { return ascii_ieq(name, lit); }

bool is_void_element(std::string_view name) {
  return name_is(name, "area") || name_is(name, "base") || name_is(name, "br") ||
         name_is(name, "col") || name_is(name, "embed") || name_is(name, "hr") ||
         name_is(name, "img") || name_is(name, "input") || name_is(name, "link") ||
         name_is(name, "meta") || name_is(name, "param") || name_is(name, "source") ||
         name_is(name, "track") || name_is(name, "wbr");
}

bool is_raw_text_element(std::string_view name) {
  return name_is(name, "script") || name_is(name, "textarea") || name_is(name, "title") ||
         name_is(name, "xmp") || name_is(name, "noembed") || name_is(name, "noframes") ||
         name_is(name, "plaintext");
}

std::string normalize_script_type(std::string_view raw_type) {
  if (raw_type.empty()) return "";
  const auto semi = raw_type.find(';');
  const std::string_view media =
      (semi == std::string_view::npos) ? raw_type : raw_type.substr(0, semi);
  return ascii_lower(trim_ws(media));
}

bool is_js_script_type(std::string_view t) {
  return t.empty() || t == "text/javascript" || t == "application/javascript" ||
         t == "application/x-javascript" || t == "text/ecmascript" ||
         t == "application/ecmascript" || t == "module";
}

std::optional<std::string_view> extract_javascript_url_code(std::string_view decoded) {
  const std::string cleaned = preprocess_url_input(decoded);
  const auto scheme = extract_url_scheme(cleaned);
  if (!scheme || !ascii_ieq(*scheme, "javascript")) return std::nullopt;
  const auto colon = decoded.find(':');
  if (colon == std::string_view::npos) return std::nullopt;
  return decoded.substr(colon + 1);
}

bool is_trivial_javascript_url(std::string_view js_code) {
  std::string_view t = trim_ws(js_code);
  if (t.empty()) return true;
  if (!starts_with_ci(t, "void")) return false;
  std::size_t i = 4;
  while (i < t.size() && is_html_ws(static_cast<unsigned char>(t[i]))) ++i;
  if (i >= t.size()) return false;
  if (t[i] == '(') {
    ++i;
    while (i < t.size() && is_html_ws(static_cast<unsigned char>(t[i]))) ++i;
    if (i >= t.size() || t[i] != '0') return false;
    ++i;
    while (i < t.size() && is_html_ws(static_cast<unsigned char>(t[i]))) ++i;
    if (i >= t.size() || t[i] != ')') return false;
    ++i;
  } else if (t[i] == '0') {
    ++i;
  } else {
    return false;
  }
  while (i < t.size() && is_html_ws(static_cast<unsigned char>(t[i]))) ++i;
  if (i < t.size() && t[i] == ';') {
    ++i;
    while (i < t.size() && is_html_ws(static_cast<unsigned char>(t[i]))) ++i;
  }
  return i == t.size();
}

std::optional<std::string> rewrite_refresh_content(std::string_view content,
                                                   const DocumentBase& base,
                                                   std::string_view proxy_base,
                                                   std::string_view proxy_prefix,
                                                   std::string_view token, bool encode_target) {
  std::size_t i = 0;
  const std::size_t n = content.size();
  while (i < n && is_html_ws(static_cast<unsigned char>(content[i]))) ++i;
  if (i >= n || !is_ascii_digit(static_cast<unsigned char>(content[i]))) return std::nullopt;
  while (i < n && is_ascii_digit(static_cast<unsigned char>(content[i]))) ++i;
  if (i < n && content[i] == '.') {
    ++i;
    while (i < n && is_ascii_digit(static_cast<unsigned char>(content[i]))) ++i;
  }
  while (i < n && is_html_ws(static_cast<unsigned char>(content[i]))) ++i;
  if (i >= n || content[i] != ';') return std::nullopt;
  ++i;
  while (i < n && is_html_ws(static_cast<unsigned char>(content[i]))) ++i;
  if (i + 3 <= n && ascii_ieq(content.substr(i, 3), "url")) {
    std::size_t j = i + 3;
    while (j < n && is_html_ws(static_cast<unsigned char>(content[j]))) ++j;
    if (j < n && content[j] == '=') {
      i = j + 1;
      while (i < n && is_html_ws(static_cast<unsigned char>(content[i]))) ++i;
    }
  }
  char q = 0;
  if (i < n && (content[i] == '"' || content[i] == '\'')) {
    q = content[i];
    ++i;
  }
  const std::size_t url_start = i;
  std::size_t url_end = n;
  if (q != 0) {
    url_end = i;
    while (url_end < n && content[url_end] != q) ++url_end;
  } else {
    while (url_end > url_start && is_html_ws(static_cast<unsigned char>(content[url_end - 1]))) {
      --url_end;
    }
  }
  const std::string_view raw_url = content.substr(url_start, url_end - url_start);
  auto resolved = resolve_reference(raw_url, base);
  if (!resolved) return std::nullopt;
  std::string rebuilt;
  rebuilt.reserve(content.size() + 64);
  rebuilt.append(content.data(), url_start);
  rebuilt += proxy_url(proxy_base, proxy_prefix, token, *resolved, encode_target);
  if (q != 0 && url_end < n && content[url_end] == q) {
    rebuilt.push_back(q);
    rebuilt.append(content.data() + url_end + 1, n - (url_end + 1));
  } else {
    rebuilt.append(content.data() + url_end, n - url_end);
  }
  return rebuilt;
}

struct AttrView {
  std::size_t space_begin = 0;
  std::size_t name_begin = 0;
  std::size_t name_end = 0;
  std::size_t attr_end = 0;
  bool has_value = false;
  char quote = 0;
  std::size_t value_begin = 0;
  std::size_t value_end = 0;
};

struct TagView {
  bool end_tag = false;
  bool self_closing = false;
  std::size_t name_begin = 0;
  std::size_t name_end = 0;
  std::size_t end = 0;
  std::vector<AttrView> attrs;
};

std::string_view slice_between(std::string_view html, std::size_t begin, std::size_t end) {
  return html.substr(begin, end - begin);
}

std::string_view tag_name_of(std::string_view html, const TagView& tag) {
  return slice_between(html, tag.name_begin, tag.name_end);
}

std::string_view attr_name_of(std::string_view html, const AttrView& attr) {
  return slice_between(html, attr.name_begin, attr.name_end);
}

bool value_needs_escape(std::string_view value, char quote) {
  for (unsigned char c : value) {
    if (c == '&' || c == '<') return true;
    if (quote == '"' && c == '"') return true;
    if (quote == '\'' && c == '\'') return true;
  }
  return false;
}

void append_escape_into(std::string& out, std::string_view value, char quote) {
  for (unsigned char c : value) {
    if (c == '&') out += "&amp;";
    else if (c == '"' && quote == '"') out += "&quot;";
    else if (c == '\'' && quote == '\'') out += "&#39;";
    else if (c == '<') out += "&lt;";
    else out.push_back(static_cast<char>(c));
  }
}

void append_formatted_attr(std::string& out, std::string_view value, char quote) {
  if (quote == 0 && needs_attr_quotes(value)) {
    out.push_back('"');
    if (value_needs_escape(value, '"')) append_escape_into(out, value, '"');
    else out.append(value);
    out.push_back('"');
    return;
  }
  if (value_needs_escape(value, quote)) append_escape_into(out, value, quote);
  else out.append(value);
}

bool append_proxied_attr(std::string& out, std::string_view decoded, char quote,
                         const DocumentBase& base, const ProxyHead& head) {
  if ((quote == '"' || quote == '\'') && head.attr_safe &&
      append_verbatim_proxy(out, head, decoded)) {
    return true;
  }
  std::string proxied;
  if (!append_verbatim_proxy(proxied, head, decoded)) {
    auto abs = resolve_reference(decoded, base);
    if (!abs) return false;
    const std::string serialized = abs->serialize();
    proxied.reserve(head.prefix.size() + serialized.size());
    append_proxy_absolute(proxied, head, serialized);
  }
  append_formatted_attr(out, proxied, quote);
  return true;
}

bool append_srcset(std::string& out, std::string_view input, const DocumentBase& base,
                   const ProxyHead& head) {
  std::size_t i = 0;
  const std::size_t n = input.size();
  while (i < n) {
    const std::size_t sep = i;
    while (i < n && (is_html_ws(static_cast<unsigned char>(input[i])) || input[i] == ',')) ++i;
    out.append(input.data() + sep, i - sep);
    if (i >= n) break;
    const std::size_t token_start = i;
    while (i < n && !is_html_ws(static_cast<unsigned char>(input[i]))) ++i;
    const std::size_t token_end = i;
    std::size_t url_end = token_end;
    while (url_end > token_start && input[url_end - 1] == ',') --url_end;
    const bool ended_with_comma = (url_end != token_end);
    const std::string_view raw_url = input.substr(token_start, url_end - token_start);
    if (!append_proxied_attr(out, raw_url, '"', base, head)) out.append(raw_url);
    if (ended_with_comma) {
      i = url_end;
      continue;
    }
    const std::size_t desc_start = i;
    while (i < n && input[i] != ',') ++i;
    out.append(input.data() + desc_start, i - desc_start);
  }
  return true;
}

bool parse_html_tag(std::string_view html, std::size_t i, TagView& tag) {
  const std::size_t n = html.size();
  if (i >= n || html[i] != '<') return false;
  std::size_t p = i + 1;
  tag.end_tag = false;
  tag.self_closing = false;
  tag.attrs.clear();

  if (p < n && html[p] == '/') {
    tag.end_tag = true;
    ++p;
    while (p < n && is_html_ws(static_cast<unsigned char>(html[p]))) ++p;
  }
  if (p >= n || !is_ascii_alpha(static_cast<unsigned char>(html[p]))) return false;
  tag.name_begin = p;
  while (p < n) {
    const unsigned char c = static_cast<unsigned char>(html[p]);
    if (is_ascii_alnum(c) || c == '-' || c == ':' || c == '_') ++p;
    else break;
  }
  tag.name_end = p;

  while (p < n) {
    const std::size_t space_begin = p;
    while (p < n && is_html_ws(static_cast<unsigned char>(html[p]))) ++p;
    if (p >= n) break;
    if (html[p] == '>') {
      ++p;
      break;
    }
    if (html[p] == '/') {
      std::size_t q = p + 1;
      while (q < n && is_html_ws(static_cast<unsigned char>(html[q]))) ++q;
      if (q < n && html[q] == '>') {
        tag.self_closing = true;
        p = q + 1;
        break;
      }
    }
    const std::size_t name_at = p;
    while (p < n) {
      const unsigned char c = static_cast<unsigned char>(html[p]);
      if (c == '=' || c == '>' || c == '/' || is_html_ws(c)) break;
      ++p;
    }
    if (p == name_at) {
      ++p;
      continue;
    }
    AttrView attr;
    attr.space_begin = space_begin;
    attr.name_begin = name_at;
    attr.name_end = p;
    while (p < n && is_html_ws(static_cast<unsigned char>(html[p]))) ++p;
    if (p < n && html[p] == '=') {
      ++p;
      while (p < n && is_html_ws(static_cast<unsigned char>(html[p]))) ++p;
      attr.has_value = true;
      if (p < n && (html[p] == '"' || html[p] == '\'')) {
        attr.quote = html[p];
        ++p;
        attr.value_begin = p;
        while (p < n && html[p] != attr.quote) ++p;
        attr.value_end = p;
        if (p < n) ++p;
      } else {
        attr.value_begin = p;
        while (p < n && !is_html_ws(static_cast<unsigned char>(html[p])) && html[p] != '>') ++p;
        attr.value_end = p;
      }
    }
    attr.attr_end = p;
    tag.attrs.push_back(attr);
  }
  tag.end = p;
  return true;
}

std::size_t find_html_end_tag(std::string_view html, std::size_t from, std::string_view tag_name) {
  const std::size_t n = html.size();
  const std::size_t mlen = 2 + tag_name.size();
  for (std::size_t i = from; i + mlen <= n; ++i) {
    if (html[i] != '<' || html[i + 1] != '/') continue;
    if (!ascii_ieq(html.substr(i + 2, tag_name.size()), tag_name)) continue;
    const std::size_t j = i + mlen;
    if (j >= n) return i;
    const unsigned char c = static_cast<unsigned char>(html[j]);
    if (is_html_ws(c) || c == '>' || c == '/') return i;
  }
  return std::string_view::npos;
}

std::string build_attrs_json(std::string_view html, const std::vector<AttrView>& attrs) {
  std::string out = "{";
  bool first = true;
  for (const auto& a : attrs) {
    if (!first) out.push_back(',');
    first = false;
    out += encode_json_string(ascii_lower(attr_name_of(html, a)));
    out.push_back(':');
    if (a.has_value) {
      out += encode_json_string(
          decode_entities(slice_between(html, a.value_begin, a.value_end)));
    } else {
      out += "\"\"";
    }
  }
  out.push_back('}');
  return out;
}

}  // namespace

std::optional<std::string> rewrite_html(std::string_view html, const HtmlRewriteOptions& opts) {
  const DocumentBase document_base = parse_document_base(opts.document_url);
  DocumentBase current_base = document_base;
  std::string current_base_str;
  bool base_ready = false;
  auto ensure_base_str = [&]() -> const std::string& {
    if (!base_ready) {
      current_base_str = current_base.valid ? current_base.url.serialize()
                                            : std::string(opts.document_url);
      base_ready = true;
    }
    return current_base_str;
  };

  const ProxyHead head =
      make_proxy_head(opts.proxy_base, opts.proxy_prefix, opts.token, opts.encode_target);

  std::string out;
  out.reserve(html.size() + html.size() / 2 + opts.bootstrap_html.size() + 32);
  bool mutated = false;
  std::size_t copy_from = 0;

  auto flush_to = [&](std::size_t pos) {
    if (pos > copy_from) out.append(html.data() + copy_from, pos - copy_from);
    copy_from = pos;
  };

  struct Snap {
    std::size_t out_size;
    std::size_t copy_from;
    bool mutated;
  };
  auto snap = [&]() { return Snap{out.size(), copy_from, mutated}; };
  auto restore = [&](const Snap& s) {
    out.resize(s.out_size);
    copy_from = s.copy_from;
    mutated = s.mutated;
  };
  auto try_replace = [&](std::size_t begin, std::size_t end, auto&& write) {
    const Snap saved = snap();
    flush_to(begin);
    const std::size_t at = out.size();
    if (!write() || slice_between(out, at, out.size()) == slice_between(html, begin, end)) {
      restore(saved);
      return false;
    }
    copy_from = end;
    mutated = true;
    return true;
  };

  bool boot_done = opts.bootstrap_html.empty();
  int boot_rank = -1;
  std::size_t boot_at = 0;
  bool boot_at_set = false;
  auto note_boot = [&](int rank, std::size_t source_pos) {
    if (boot_done || rank <= boot_rank) return;
    boot_rank = rank;
    if (rank == 2) {
      flush_to(source_pos);
      out.append(opts.bootstrap_html);
      mutated = true;
      boot_done = true;
      return;
    }
    if (!mutated && copy_from == 0) boot_at = source_pos;
    else {
      flush_to(source_pos);
      boot_at = out.size();
    }
    boot_at_set = true;
  };

  auto invoke_script_hook = [&](std::string_view code, bool is_module, bool inline_event,
                                const std::vector<AttrView>& attrs) -> std::optional<std::string> {
    if (opts.builtin_js) {
      JsRewriteOptions jopts;
      jopts.runtime_name = opts.runtime_name;
      jopts.base_url = ensure_base_str();
      jopts.proxy_base = opts.proxy_base;
      jopts.proxy_prefix = opts.proxy_prefix;
      jopts.token = opts.token;
      jopts.encode_target = opts.encode_target;
      jopts.is_module = is_module;
      jopts.inline_event = inline_event;
      return rewrite_js(code, jopts);
    }
    if (opts.script_hook) {
      const std::string attrs_json = build_attrs_json(html, attrs);
      return opts.script_hook(code, ensure_base_str(), is_module, inline_event, attrs_json,
                              opts.hook_user);
    }
    return std::nullopt;
  };

  auto invoke_importmap_hook = [&](std::string_view body) -> std::optional<std::string> {
    if (opts.builtin_importmap) {
      return rewrite_import_map(body, ensure_base_str(), opts.proxy_base, opts.proxy_prefix,
                                opts.token, opts.encode_target);
    }
    if (opts.importmap_hook) return opts.importmap_hook(body, ensure_base_str(), opts.hook_user);
    return std::nullopt;
  };

  const std::size_t n = html.size();
  std::size_t i = 0;
  TagView tag;
  bool seen_base = false;
  const bool allow_repeat =
      opts.bootstrap_html.empty() && opts.script_hook == nullptr && opts.importmap_hook == nullptr;
  bool block_repeat = false;
  bool repeat_checked = false;

  while (i < n) {
    if (html[i] != '<') {
      const auto next_lt = html.find('<', i + 1);
      i = (next_lt == std::string_view::npos) ? n : next_lt;
      continue;
    }
    if (i + 4 <= n && html[i + 1] == '!' && html[i + 2] == '-' && html[i + 3] == '-') {
      const auto end = html.find("-->", i + 4);
      i = (end == std::string_view::npos) ? n : end + 3;
      continue;
    }
    if (opts.xml && starts_with_ci(html.substr(i), "<![cdata[")) {
      const auto end = html.find("]]>", i + 9);
      i = (end == std::string_view::npos) ? n : end + 3;
      continue;
    }
    if (i + 1 < n && (html[i + 1] == '!' || html[i + 1] == '?')) {
      if (allow_repeat && !block_repeat && !repeat_checked && i > 0 && i <= n / 2 &&
          starts_with_ci(html.substr(i), "<!doctype") &&
          std::memcmp(html.data(), html.data() + i, i) == 0) {
        repeat_checked = true;
        const std::size_t period = i;
        std::size_t total = 1;
        std::size_t pos = period;
        while (pos + period <= n &&
               std::memcmp(html.data(), html.data() + pos, period) == 0) {
          ++total;
          pos += period;
        }
        if (total > 1) {
          flush_to(period);
          const std::size_t one = out.size();
          if (one > 0) {
            const std::string tmpl(out);
            out.reserve(one * total);
            for (std::size_t r = 1; r < total; ++r) out.append(tmpl);
          }
          i = period * total;
          copy_from = i;
          continue;
        }
      } else if (allow_repeat && !repeat_checked && i > 0 &&
                 starts_with_ci(html.substr(i), "<!doctype")) {
        repeat_checked = true;
      }
      const auto end = html.find('>', i + 2);
      const std::size_t next_pos = (end == std::string_view::npos) ? n : end + 1;
      if (starts_with_ci(html.substr(i), "<!doctype")) note_boot(0, next_pos);
      i = next_pos;
      continue;
    }

    if (!parse_html_tag(html, i, tag)) {
      ++i;
      continue;
    }
    const std::size_t tag_end = tag.end;
    i = tag_end;
    if (tag.end_tag) continue;

    const std::string_view tname = tag_name_of(html, tag);
    bool is_refresh = false;
    if (name_is(tname, "meta")) {
      for (const auto& attr : tag.attrs) {
        if (!attr.has_value || !name_is(attr_name_of(html, attr), "http-equiv")) continue;
        const std::string val = ascii_lower(trim_ws(
            decode_entities(slice_between(html, attr.value_begin, attr.value_end))));
        if (val == "refresh") is_refresh = true;
        else if (opts.js_enabled &&
                 (val == "content-security-policy" ||
                  val == "content-security-policy-report-only")) {
          try_replace(attr.name_begin, attr.name_end, [&]() {
            out.append("data-wormhole-csp-disabled");
            return true;
          });
        }
      }
      if (opts.js_enabled) {
        for (const auto& attr : tag.attrs) {
          if (!attr.has_value || !name_is(attr_name_of(html, attr), "name")) continue;
          const std::string val = ascii_lower(trim_ws(
              decode_entities(slice_between(html, attr.value_begin, attr.value_end))));
          if (val == "referrer") {
            try_replace(attr.name_begin, attr.name_end, [&]() {
              out.append("data-wormhole-referrer-disabled");
              return true;
            });
          }
        }
      }
    }

    for (const auto& attr : tag.attrs) {
      const std::string_view aname = attr_name_of(html, attr);
      if (opts.js_enabled && (name_is(tname, "script") || name_is(tname, "link")) &&
          name_is(aname, "integrity")) {
        const bool can_eat_space =
            attr.space_begin < attr.name_begin &&
            (attr.attr_end >= n || is_html_ws(static_cast<unsigned char>(html[attr.attr_end])) ||
             html[attr.attr_end] == '>' || html[attr.attr_end] == '/');
        const std::size_t begin = can_eat_space ? attr.space_begin : attr.name_begin;
        try_replace(begin, attr.attr_end, [&]() { return true; });
        continue;
      }
      if (!attr.has_value) continue;
      const std::string_view raw = slice_between(html, attr.value_begin, attr.value_end);
      const bool is_base_href = name_is(tname, "base") && name_is(aname, "href");
      const DocumentBase& base_for = is_base_href ? document_base : current_base;

      if (name_is(aname, "style")) {
        const std::string decoded = decode_entities(raw);
        const std::string css = rewrite_css(decoded, base_for, head);
        if (css != decoded) {
          try_replace(attr.value_begin, attr.value_end, [&]() {
            append_formatted_attr(out, css, attr.quote);
            return true;
          });
        }
      } else if (is_srcset_attr(aname)) {
        if (raw.find('&') == std::string_view::npos && head.attr_safe) {
          const std::size_t saved_size = out.size();
          const std::size_t saved_copy = copy_from;
          const bool saved_mut = mutated;
          flush_to(attr.value_begin);
          const std::size_t at = out.size();
          append_srcset(out, raw, base_for, head);
          if (slice_between(out, at, out.size()) == raw) {
            out.resize(saved_size);
            copy_from = saved_copy;
            mutated = saved_mut;
          } else {
            copy_from = attr.value_end;
            mutated = true;
          }
        } else {
          const std::string decoded = decode_entities(raw);
          try_replace(attr.value_begin, attr.value_end, [&]() {
            append_srcset(out, decoded, base_for, head);
            return true;
          });
        }
      } else if (name_is(tname, "meta") && name_is(aname, "content") && is_refresh) {
        const std::string decoded = decode_entities(raw);
        if (auto rebuilt = rewrite_refresh_content(decoded, base_for, opts.proxy_base,
                                                   opts.proxy_prefix, opts.token,
                                                   opts.encode_target)) {
          if (*rebuilt != decoded) {
            try_replace(attr.value_begin, attr.value_end, [&]() {
              append_formatted_attr(out, *rebuilt, attr.quote);
              return true;
            });
          }
        }
      } else if (is_plain_url_attr(tname, aname)) {
        std::optional<std::string> decoded_keep;
        std::string_view decoded = raw;
        if (raw.find('&') != std::string_view::npos) {
          decoded_keep = decode_entities(raw);
          decoded = *decoded_keep;
        }
        std::optional<std::string_view> js_code;
        if (opts.js_enabled) js_code = extract_javascript_url_code(decoded);
        if (js_code) {
          if (!is_trivial_javascript_url(*js_code)) {
            if (auto rewritten_js = invoke_script_hook(*js_code, false, true, tag.attrs)) {
              if (*rewritten_js != *js_code) {
                const std::string formatted = format_attr_value("javascript:" + *rewritten_js, attr.quote);
                try_replace(attr.value_begin, attr.value_end, [&]() {
                  out.append(formatted);
                  return true;
                });
              }
            }
          }
        } else if ((attr.quote == '"' || attr.quote == '\'') && head.attr_safe &&
                   decoded.data() == raw.data() && is_verbatim_http_url(raw) &&
                   !targets_proxy_origin(head, raw)) {
          flush_to(attr.value_begin);
          out.append(head.prefix);
          if (head.encode_target) append_encode_target_url(out, raw);
          else out.append(raw);
          copy_from = attr.value_end;
          mutated = true;
        } else {
          try_replace(attr.value_begin, attr.value_end, [&]() {
            return append_proxied_attr(out, decoded, attr.quote, base_for, head);
          });
        }
      } else if (opts.js_enabled && is_on_event_attr(aname)) {
        const std::string decoded = decode_entities(raw);
        if (!trim_ws(decoded).empty()) {
          if (auto rewritten_ev = invoke_script_hook(decoded, false, true, tag.attrs)) {
            if (*rewritten_ev != decoded) {
              const std::string formatted = format_attr_value(*rewritten_ev, attr.quote);
              try_replace(attr.value_begin, attr.value_end, [&]() {
                out.append(formatted);
                return true;
              });
            }
          }
        }
      }
    }

    if (name_is(tname, "head")) note_boot(2, tag_end);
    else if (name_is(tname, "html")) note_boot(1, tag_end);

    if (!seen_base && name_is(tname, "base")) {
      block_repeat = true;
      for (const auto& a : tag.attrs) {
        if (name_is(attr_name_of(html, a), "href") && a.has_value) {
          const std::string decoded =
              decode_entities(slice_between(html, a.value_begin, a.value_end));
          seen_base = true;
          if (auto resolved = resolve_reference(decoded, document_base)) {
            resolved->has_fragment = false;
            resolved->fragment.clear();
            current_base.valid = true;
            current_base.url = *resolved;
            current_base_str = current_base.url.serialize();
            base_ready = true;
          }
          break;
        }
      }
    }

    const bool closed_empty = tag.self_closing && (opts.xml || is_void_element(tname));
    if (closed_empty || is_void_element(tname)) continue;
    if (!name_is(tname, "style") && !is_raw_text_element(tname)) continue;

    const std::size_t content_begin = i;
    const std::size_t end_at = find_html_end_tag(html, content_begin, tname);
    const std::size_t content_end = (end_at == std::string_view::npos) ? n : end_at;
    const std::string_view body = slice_between(html, content_begin, content_end);

    if (name_is(tname, "style")) {
      const std::string css = rewrite_css(body, current_base, head);
      if (css != body) {
        flush_to(content_begin);
        out.append(css);
        copy_from = content_end;
        mutated = true;
      }
    } else if (name_is(tname, "script") && (opts.js_enabled || opts.importmap_enabled)) {
      std::string raw_type;
      for (const auto& a : tag.attrs) {
        if (name_is(attr_name_of(html, a), "type") && a.has_value) {
          raw_type = decode_entities(slice_between(html, a.value_begin, a.value_end));
          break;
        }
      }
      const std::string script_type = normalize_script_type(raw_type);
      if (script_type == "importmap") {
        if (auto rewritten_map = invoke_importmap_hook(body)) {
          if (*rewritten_map != body) {
            flush_to(content_begin);
            out.append(*rewritten_map);
            copy_from = content_end;
            mutated = true;
          }
        }
      } else if (opts.js_enabled && is_js_script_type(script_type)) {
        if (!trim_ws(body).empty()) {
          if (auto rewritten_script =
                  invoke_script_hook(body, script_type == "module", false, tag.attrs)) {
            if (*rewritten_script != body) {
              flush_to(content_begin);
              out.append(*rewritten_script);
              copy_from = content_end;
              mutated = true;
            }
          }
        }
      }
    }

    if (end_at == std::string_view::npos) {
      i = n;
      continue;
    }
    TagView end_tag;
    i = parse_html_tag(html, end_at, end_tag) ? end_tag.end : end_at;
  }

  if (!opts.bootstrap_html.empty() && !boot_done) {
    if (!boot_at_set) boot_at = 0;
    if (!mutated) {
      std::string result;
      result.reserve(html.size() + opts.bootstrap_html.size());
      result.append(html.data(), boot_at);
      result.append(opts.bootstrap_html);
      result.append(html.data() + boot_at, html.size() - boot_at);
      return result;
    }
    out.insert(boot_at, opts.bootstrap_html);
    mutated = true;
  }
  if (!mutated) return std::nullopt;
  flush_to(n);
  return out;
}

}  // namespace wormhole::wasm_rewriter
