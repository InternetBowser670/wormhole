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
  if (attr == "href" || attr == "src" || attr == "action" || attr == "poster" || attr == "cite" ||
      attr == "formaction" || attr == "background" || attr == "xlink:href") {
    return true;
  }
  return attr == "data" && tag == "object";
}

bool is_srcset_attr(std::string_view attr) { return attr == "srcset" || attr == "imagesrcset"; }

bool is_on_event_attr(std::string_view attr) {
  if (attr.size() < 3 || attr[0] != 'o' || attr[1] != 'n') return false;
  for (std::size_t i = 2; i < attr.size(); ++i) {
    if (attr[i] < 'a' || attr[i] > 'z') return false;
  }
  return true;
}

bool is_void_element(std::string_view name) {
  return name == "area" || name == "base" || name == "br" || name == "col" || name == "embed" ||
         name == "hr" || name == "img" || name == "input" || name == "link" || name == "meta" ||
         name == "param" || name == "source" || name == "track" || name == "wbr";
}

bool is_raw_text_element(std::string_view name) {
  return name == "script" || name == "textarea" || name == "title" || name == "xmp" ||
         name == "noembed" || name == "noframes" || name == "plaintext";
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

std::string rewrite_srcset(std::string_view input, const DocumentBase& base,
                           std::string_view proxy_base, std::string_view proxy_prefix,
                           std::string_view token, bool encode_target) {
  std::string out;
  out.reserve(input.size() * 2 + 8);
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
    if (auto abs = resolve_reference(raw_url, base)) {
      out += proxy_url(proxy_base, proxy_prefix, token, *abs, encode_target);
    } else {
      out.append(raw_url);
    }

    if (ended_with_comma) {
      i = url_end;
      continue;
    }
    const std::size_t desc_start = i;
    while (i < n && input[i] != ',') ++i;
    out.append(input.data() + desc_start, i - desc_start);
  }
  return out;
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

struct Attr {
  std::string name;
  std::size_t space_begin = 0;
  std::size_t name_begin = 0;
  std::size_t name_end = 0;
  std::size_t attr_end = 0;
  bool has_value = false;
  char quote = 0;
  std::size_t value_begin = 0;
  std::size_t value_end = 0;
};

struct Tag {
  bool end_tag = false;
  bool self_closing = false;
  std::string name;
  std::size_t end = 0;
  std::vector<Attr> attrs;
};

bool parse_html_tag(std::string_view html, std::size_t i, Tag& tag) {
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
  const std::size_t name_start = p;
  while (p < n) {
    const unsigned char c = static_cast<unsigned char>(html[p]);
    if (is_ascii_alnum(c) || c == '-' || c == ':' || c == '_') ++p;
    else break;
  }
  tag.name = ascii_lower(html.substr(name_start, p - name_start));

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
    const std::size_t name_end = p;
    Attr attr;
    attr.name = ascii_lower(html.substr(name_at, name_end - name_at));
    attr.space_begin = space_begin;
    attr.name_begin = name_at;
    attr.name_end = name_end;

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
    tag.attrs.push_back(std::move(attr));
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

struct Edit {
  std::size_t begin = 0;
  std::size_t end = 0;
  std::string repl;
};

std::string build_attrs_json(std::string_view html, const std::vector<Attr>& attrs) {
  std::string out = "{";
  bool first = true;
  for (const auto& a : attrs) {
    if (!first) out.push_back(',');
    first = false;
    out += encode_json_string(a.name);
    out.push_back(':');
    if (a.has_value) {
      out += encode_json_string(decode_entities(html.substr(a.value_begin, a.value_end - a.value_begin)));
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
  std::string current_base_str = document_base.valid ? document_base.url.serialize()
                                                     : std::string(opts.document_url);

  bool seen_base = false;
  std::size_t head_insert_pos = std::string_view::npos;
  std::size_t html_insert_pos = std::string_view::npos;
  std::size_t doctype_insert_pos = std::string_view::npos;
  std::vector<Edit> edits;

  auto add_value_edit = [&](const Attr& attr, std::string formatted) {
    const std::string_view raw = html.substr(attr.value_begin, attr.value_end - attr.value_begin);
    if (formatted != raw) {
      edits.push_back(Edit{attr.value_begin, attr.value_end, std::move(formatted)});
    }
  };

  auto invoke_script_hook = [&](std::string_view code, bool is_module, bool inline_event,
                                const std::vector<Attr>& attrs) -> std::optional<std::string> {
    if (opts.builtin_js) {
      JsRewriteOptions jopts;
      jopts.runtime_name = opts.runtime_name;
      jopts.base_url = current_base_str;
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
      return opts.script_hook(code, current_base_str, is_module, inline_event, attrs_json,
                              opts.hook_user);
    }
    return std::nullopt;
  };

  auto invoke_importmap_hook = [&](std::string_view body) -> std::optional<std::string> {
    if (opts.builtin_importmap) {
      return rewrite_import_map(body, current_base_str, opts.proxy_base, opts.proxy_prefix,
                                opts.token, opts.encode_target);
    }
    if (opts.importmap_hook) {
      return opts.importmap_hook(body, current_base_str, opts.hook_user);
    }
    return std::nullopt;
  };

  const std::size_t n = html.size();
  std::size_t i = 0;
  Tag tag;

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
      const auto end = html.find('>', i + 2);
      const std::size_t next_pos = (end == std::string_view::npos) ? n : end + 1;
      if (doctype_insert_pos == std::string_view::npos &&
          starts_with_ci(html.substr(i), "<!doctype")) {
        doctype_insert_pos = next_pos;
      }
      i = next_pos;
      continue;
    }

    if (!parse_html_tag(html, i, tag)) {
      ++i;
      continue;
    }
    i = tag.end;
    if (tag.end_tag) continue;

    if (tag.name == "head" && head_insert_pos == std::string_view::npos) {
      head_insert_pos = tag.end;
    } else if (tag.name == "html" && html_insert_pos == std::string_view::npos) {
      html_insert_pos = tag.end;
    }

    bool is_refresh = false;
    if (tag.name == "meta") {
      for (const auto& attr : tag.attrs) {
        if (!attr.has_value) continue;
        if (attr.name == "http-equiv") {
          const std::string val =
              ascii_lower(trim_ws(decode_entities(html.substr(attr.value_begin, attr.value_end - attr.value_begin))));
          if (val == "refresh") {
            is_refresh = true;
          } else if (opts.js_enabled &&
                     (val == "content-security-policy" ||
                      val == "content-security-policy-report-only")) {
            edits.push_back(Edit{attr.name_begin, attr.name_end, "data-wormhole-csp-disabled"});
          }
        } else if (opts.js_enabled && attr.name == "name") {
          const std::string val =
              ascii_lower(trim_ws(decode_entities(html.substr(attr.value_begin, attr.value_end - attr.value_begin))));
          if (val == "referrer") {
            edits.push_back(Edit{attr.name_begin, attr.name_end, "data-wormhole-referrer-disabled"});
          }
        }
      }
    }

    for (const auto& attr : tag.attrs) {
      if (opts.js_enabled && (tag.name == "script" || tag.name == "link") &&
          attr.name == "integrity") {
        const bool can_eat_space =
            attr.space_begin < attr.name_begin &&
            (attr.attr_end >= n || is_html_ws(static_cast<unsigned char>(html[attr.attr_end])) ||
             html[attr.attr_end] == '>' || html[attr.attr_end] == '/');
        edits.push_back(Edit{can_eat_space ? attr.space_begin : attr.name_begin, attr.attr_end, ""});
        continue;
      }
      if (!attr.has_value) continue;
      const std::string_view raw = html.substr(attr.value_begin, attr.value_end - attr.value_begin);
      const bool is_base_href = (tag.name == "base" && attr.name == "href");
      const DocumentBase& base_for = is_base_href ? document_base : current_base;

      if (attr.name == "style") {
        const std::string decoded = decode_entities(raw);
        const std::string css = rewrite_css(decoded, base_for, opts.proxy_base, opts.proxy_prefix,
                                            opts.token, opts.encode_target);
        if (css != decoded) add_value_edit(attr, format_attr_value(css, attr.quote));
      } else if (is_srcset_attr(attr.name)) {
        const std::string decoded = decode_entities(raw);
        const std::string rewritten = rewrite_srcset(
            decoded, base_for, opts.proxy_base, opts.proxy_prefix, opts.token, opts.encode_target);
        if (rewritten != decoded) add_value_edit(attr, format_attr_value(rewritten, attr.quote));
      } else if (tag.name == "meta" && attr.name == "content" && is_refresh) {
        const std::string decoded = decode_entities(raw);
        if (auto rebuilt = rewrite_refresh_content(decoded, base_for, opts.proxy_base,
                                                   opts.proxy_prefix, opts.token,
                                                   opts.encode_target)) {
          if (*rebuilt != decoded) add_value_edit(attr, format_attr_value(*rebuilt, attr.quote));
        }
      } else if (is_plain_url_attr(tag.name, attr.name)) {
        const std::string decoded = decode_entities(raw);
        std::optional<std::string_view> js_code;
        if (opts.js_enabled) js_code = extract_javascript_url_code(decoded);
        if (js_code) {
          if (!is_trivial_javascript_url(*js_code)) {
            if (auto rewritten_js = invoke_script_hook(*js_code, false, true, tag.attrs)) {
              if (*rewritten_js != *js_code) {
                add_value_edit(attr, format_attr_value("javascript:" + *rewritten_js, attr.quote));
              }
            }
          }
        } else {
          if (auto resolved = resolve_reference(decoded, base_for)) {
            const std::string proxied =
                proxy_url(opts.proxy_base, opts.proxy_prefix, opts.token, *resolved,
                          opts.encode_target);
            add_value_edit(attr, format_attr_value(proxied, attr.quote));
          }
        }
      } else if (opts.js_enabled && is_on_event_attr(attr.name)) {
        const std::string decoded = decode_entities(raw);
        if (!trim_ws(decoded).empty()) {
          if (auto rewritten_ev = invoke_script_hook(decoded, false, true, tag.attrs)) {
            if (*rewritten_ev != decoded) {
              add_value_edit(attr, format_attr_value(*rewritten_ev, attr.quote));
            }
          }
        }
      }
    }

    if (tag.name == "base" && !seen_base) {
      for (const auto& a : tag.attrs) {
        if (a.name == "href" && a.has_value) {
          seen_base = true;
          const std::string decoded =
              decode_entities(html.substr(a.value_begin, a.value_end - a.value_begin));
          if (auto resolved = resolve_reference(decoded, document_base)) {
            resolved->has_fragment = false;
            resolved->fragment.clear();
            current_base.valid = true;
            current_base.url = *resolved;
            current_base_str = current_base.url.serialize();
          }
          break;
        }
      }
    }

    const bool closed_empty = tag.self_closing && (opts.xml || is_void_element(tag.name));
    if (closed_empty || is_void_element(tag.name)) continue;
    if (tag.name != "style" && !is_raw_text_element(tag.name)) continue;

    const std::size_t content_begin = i;
    const std::size_t end_at = find_html_end_tag(html, content_begin, tag.name);
    const std::size_t content_end = (end_at == std::string_view::npos) ? n : end_at;
    const std::string_view body = html.substr(content_begin, content_end - content_begin);

    if (tag.name == "style") {
      const std::string css = rewrite_css(body, current_base, opts.proxy_base, opts.proxy_prefix,
                                          opts.token, opts.encode_target);
      if (css != body) {
        edits.push_back(Edit{content_begin, content_end, css});
      }
    } else if (tag.name == "script" && (opts.js_enabled || opts.importmap_enabled)) {
      std::string raw_type;
      for (const auto& a : tag.attrs) {
        if (a.name == "type" && a.has_value) {
          raw_type = decode_entities(html.substr(a.value_begin, a.value_end - a.value_begin));
          break;
        }
      }
      const std::string script_type = normalize_script_type(raw_type);
      if (script_type == "importmap") {
        if (auto rewritten_map = invoke_importmap_hook(body)) {
          if (*rewritten_map != body) {
            edits.push_back(Edit{content_begin, content_end, std::move(*rewritten_map)});
          }
        }
      } else if (opts.js_enabled && is_js_script_type(script_type)) {
        if (!trim_ws(body).empty()) {
          if (auto rewritten_script =
                  invoke_script_hook(body, script_type == "module", false, tag.attrs)) {
            if (*rewritten_script != body) {
              edits.push_back(Edit{content_begin, content_end, std::move(*rewritten_script)});
            }
          }
        }
      }
    }

    if (end_at == std::string_view::npos) {
      i = n;
      continue;
    }
    Tag end_tag;
    i = parse_html_tag(html, end_at, end_tag) ? end_tag.end : end_at;
  }

  if (!opts.bootstrap_html.empty()) {
    const std::size_t insert_pos =
        (head_insert_pos != std::string_view::npos)
            ? head_insert_pos
            : (html_insert_pos != std::string_view::npos)
                  ? html_insert_pos
                  : (doctype_insert_pos != std::string_view::npos) ? doctype_insert_pos : 0;
    edits.push_back(Edit{insert_pos, insert_pos, std::string(opts.bootstrap_html)});
  }

  if (edits.empty()) return std::nullopt;

  // Single-pass ascending chunked reserve + memcpy output (fixes O(N*E) slice bug).
  std::sort(edits.begin(), edits.end(), [](const Edit& a, const Edit& b) {
    if (a.begin != b.begin) return a.begin < b.begin;
    return a.end < b.end;
  });

  std::size_t out_len = n;
  std::size_t check_cursor = 0;
  for (const auto& e : edits) {
    if (e.begin < check_cursor || e.end < e.begin || e.end > n) continue;
    out_len = out_len + e.repl.size() - (e.end - e.begin);
    check_cursor = e.end;
  }

  std::string out;
  out.reserve(out_len);
  std::size_t cursor = 0;
  for (const auto& e : edits) {
    if (e.begin < cursor || e.end < e.begin || e.end > n) continue;
    if (e.begin > cursor) {
      out.append(html.data() + cursor, e.begin - cursor);
    }
    if (!e.repl.empty()) {
      out.append(e.repl);
    }
    cursor = e.end;
  }
  if (cursor < n) {
    out.append(html.data() + cursor, n - cursor);
  }
  return out;
}

}  // namespace wormhole::wasm_rewriter
