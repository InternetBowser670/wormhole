#include "html.hpp"

#include "ascii.hpp"
#include "css.hpp"
#include "url.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace wormhole::rewriter {
namespace {

void append_utf8(std::string& out, std::uint32_t cp) {
  if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = 0xFFFD;
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::optional<std::uint32_t> named_entity(std::string_view name) {
  if (ascii_ieq(name, "amp")) return static_cast<std::uint32_t>('&');
  if (ascii_ieq(name, "lt")) return static_cast<std::uint32_t>('<');
  if (ascii_ieq(name, "gt")) return static_cast<std::uint32_t>('>');
  if (ascii_ieq(name, "quot")) return static_cast<std::uint32_t>('"');
  if (ascii_ieq(name, "apos")) return static_cast<std::uint32_t>('\'');
  if (ascii_ieq(name, "nbsp")) return static_cast<std::uint32_t>(0xA0);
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
    if (cp > 0x10FFFF) return static_cast<std::uint32_t>(0xFFFD);
  }
  if (!any) return std::nullopt;
  if (cp == 0 || (cp >= 0xD800 && cp <= 0xDFFF)) return static_cast<std::uint32_t>(0xFFFD);
  return cp;
}

void decode_entities_into(std::string_view in, std::string& out) {
  out.clear();
  out.reserve(in.size());
  std::size_t span = 0;
  for (std::size_t i = 0; i < in.size();) {
    const auto amp = in.find('&', i);
    if (amp == std::string_view::npos) {
      out.append(in.data() + span, in.size() - span);
      return;
    }
    const auto semi = in.find(';', amp + 1);
    if (semi == std::string_view::npos || semi - amp > 32) {
      i = amp + 1;
      continue;
    }
    const std::string_view ent = in.substr(amp + 1, semi - (amp + 1));
    std::optional<std::uint32_t> cp;
    if (!ent.empty() && ent[0] == '#') cp = numeric_entity(ent.substr(1));
    else cp = named_entity(ent);
    if (!cp) {
      i = amp + 1;
      continue;
    }
    if (amp > span) out.append(in.data() + span, amp - span);
    append_utf8(out, *cp);
    i = semi + 1;
    span = i;
  }
  if (span < in.size()) out.append(in.data() + span, in.size() - span);
}

std::string_view decode_entities_if_needed(std::string_view in, std::string& scratch) {
  if (in.find('&') == std::string_view::npos) return in;
  decode_entities_into(in, scratch);
  return scratch;
}

void escape_attr_append(std::string& out, std::string_view s, char quote) {
  std::size_t span = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    std::string_view repl;
    if (c == '&') repl = "&amp;";
    else if (c == '"' && quote == '"') repl = "&quot;";
    else if (c == '\'' && quote == '\'') repl = "&#39;";
    else if (c == '<') repl = "&lt;";
    else continue;
    if (i > span) out.append(s.data() + span, i - span);
    out.append(repl);
    span = i + 1;
  }
  if (span < s.size()) out.append(s.data() + span, s.size() - span);
}

bool needs_quotes(std::string_view value) {
  if (value.empty()) return true;
  for (unsigned char c : value) {
    if (is_html_ws(c) || c == '"' || c == '\'' || c == '=' || c == '<' || c == '>' || c == '`') {
      return true;
    }
  }
  return false;
}

std::string format_attr(std::string_view value, char quote) {
  std::string out;
  if (quote == 0 && needs_quotes(value)) {
    out.reserve(value.size() + 2);
    out.push_back('"');
    escape_attr_append(out, value, '"');
    out.push_back('"');
    return out;
  }
  out.reserve(value.size());
  escape_attr_append(out, value, quote);
  return out;
}

bool is_plain_url_attr(std::string_view tag_lc, std::string_view attr_lc) {
  if (attr_lc.empty()) return false;
  switch (attr_lc.size()) {
    case 3:
      return attr_lc == "src";
    case 4:
      return attr_lc == "href" || attr_lc == "cite" || (attr_lc == "data" && tag_lc == "object");
    case 6:
      return attr_lc == "action" || attr_lc == "poster";
    case 10:
      return attr_lc == "formaction" || attr_lc == "background" || attr_lc == "xlink:href";
    default:
      return false;
  }
}

bool is_srcset_attr(std::string_view attr_lc) {
  return attr_lc == "srcset" || attr_lc == "imagesrcset";
}

bool is_void_element(std::string_view name_lc) {
  switch (name_lc.size()) {
    case 2:
      return name_lc == "br" || name_lc == "hr";
    case 3:
      return name_lc == "col" || name_lc == "img" || name_lc == "wbr";
    case 4:
      return name_lc == "area" || name_lc == "base" || name_lc == "link" || name_lc == "meta";
    case 5:
      return name_lc == "embed" || name_lc == "input" || name_lc == "param" || name_lc == "track";
    case 6:
      return name_lc == "source";
    default:
      return false;
  }
}

bool is_raw_text(std::string_view name_lc) {
  switch (name_lc.size()) {
    case 3:
      return name_lc == "xmp";
    case 5:
      return name_lc == "title";
    case 6:
      return name_lc == "script";
    case 7:
      return name_lc == "noembed";
    case 8:
      return name_lc == "textarea" || name_lc == "noframes";
    case 9:
      return name_lc == "plaintext";
    default:
      return false;
  }
}

std::string_view lower_to_stack(std::string_view in, char* buf, std::size_t cap) {
  if (in.size() > cap) return {};
  for (std::size_t i = 0; i < in.size(); ++i) {
    buf[i] = ascii_lower_char(static_cast<unsigned char>(in[i]));
  }
  return std::string_view(buf, in.size());
}

struct Edit {
  std::size_t begin = 0;
  std::size_t end = 0;
  std::string repl;
};

struct Attr {
  std::string_view name;
  bool has_value = false;
  char quote = 0;
  std::size_t value_begin = 0;
  std::size_t value_end = 0;
};

struct Tag {
  bool end_tag = false;
  bool self_closing = false;
  std::string_view name;
  std::size_t end = 0;
  std::vector<Attr> attrs;

  void reset() {
    end_tag = false;
    self_closing = false;
    name = {};
    end = 0;
    attrs.clear();
  }
};

std::string rewrite_srcset(std::string_view input, const DocumentBase& base, std::string_view origin,
                           std::string_view token, std::string_view proxy_prefix,
                           bool encode_target) {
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
    const bool ended_with_comma = url_end != token_end;
    const std::string_view url = input.substr(token_start, url_end - token_start);
    if (auto abs = resolve_reference(url, base)) out += proxy_url(origin, token, *abs, proxy_prefix, encode_target);
    else out.append(url);

    if (ended_with_comma) {
      // Commas are separators. Rewind so the next loop keeps them, plus the following space.
      i = url_end;
      continue;
    }
    const std::size_t desc = i;
    while (i < n && input[i] != ',') ++i;
    out.append(input.data() + desc, i - desc);
  }
  return out;
}

// Rewrites the URL inside a meta refresh content value. nullopt leaves the attribute alone.
std::optional<std::string> rewrite_refresh(std::string_view content, const DocumentBase& base,
                                           std::string_view origin, std::string_view token,
                                           std::string_view proxy_prefix, bool encode_target) {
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
  rebuilt += proxy_url(origin, token, *resolved, proxy_prefix, encode_target);
  if (q != 0 && url_end < n && content[url_end] == q) {
    rebuilt.push_back(q);
    rebuilt.append(content.substr(url_end + 1));
  } else {
    rebuilt.append(content.substr(url_end));
  }
  return rebuilt;
}

class HtmlRewriter {
 public:
  HtmlRewriter(std::string_view html, std::string_view document_url, std::string_view origin,
               std::string_view token, bool xml, std::string_view proxy_prefix, bool encode_target)
      : html_(html),
        document_base_(parse_document_base(document_url)),
        current_base_(document_base_),
        origin_(origin),
        token_(token),
        proxy_prefix_(proxy_prefix),
        encode_target_(encode_target),
        xml_(xml) {
    tag_.attrs.reserve(16);
  }

  std::string run() {
    std::size_t i = 0;
    while (i < html_.size()) {
      const auto lt = html_.find('<', i);
      if (lt == std::string_view::npos) break;
      i = lt;
      if (i + 4 <= html_.size() && html_[i + 1] == '!' && html_[i + 2] == '-' && html_[i + 3] == '-') {
        const auto end = html_.find("-->", i + 4);
        i = end == std::string_view::npos ? html_.size() : end + 3;
        continue;
      }
      if (xml_ && starts_with_ci(html_.substr(i), "<![CDATA[")) {
        const auto end = html_.find("]]>", i + 9);
        i = end == std::string_view::npos ? html_.size() : end + 3;
        continue;
      }
      if (i + 1 < html_.size() && (html_[i + 1] == '!' || html_[i + 1] == '?')) {
        const auto end = html_.find('>', i + 2);
        i = end == std::string_view::npos ? html_.size() : end + 1;
        continue;
      }
      if (!parse_tag(i, tag_, true)) {
        ++i;
        continue;
      }
      i = tag_.end;
      if (tag_.end_tag) continue;
      char tag_buf[16];
      const std::string_view tag_lc = lower_to_stack(tag_.name, tag_buf, sizeof(tag_buf));
      handle_start(tag_, tag_lc);
      if (tag_lc.empty()) continue;
      const bool void_el = is_void_element(tag_lc);
      const bool closed_empty = tag_.self_closing && (xml_ || void_el);
      if (closed_empty || void_el) continue;
      const bool is_style = tag_lc == "style";
      if (!is_style && !is_raw_text(tag_lc)) continue;
      const std::size_t content_begin = i;
      const std::size_t end_at = find_end_tag(content_begin, tag_.name);
      const std::size_t content_end = end_at == std::string_view::npos ? html_.size() : end_at;
      if (is_style) {
        const std::string_view body = html_.substr(content_begin, content_end - content_begin);
        std::string css = rewrite_css(body, current_base_, origin_, token_, proxy_prefix_, encode_target_);
        if (css != body) edits_.push_back(Edit{content_begin, content_end, std::move(css)});
      }
      if (end_at == std::string_view::npos) {
        i = html_.size();
        continue;
      }
      if (parse_tag(end_at, end_tag_, false)) i = end_tag_.end;
      else i = end_at;
    }
    return apply();
  }

 private:
  std::string_view html_;
  DocumentBase document_base_;
  DocumentBase current_base_;
  std::string_view origin_;
  std::string_view token_;
  std::string_view proxy_prefix_;
  bool encode_target_ = false;
  bool xml_ = false;
  bool seen_base_ = false;
  std::vector<Edit> edits_;
  Tag tag_;
  Tag end_tag_;
  std::string entity_scratch_;

  std::string_view slice(const Attr& attr) const {
    return html_.substr(attr.value_begin, attr.value_end - attr.value_begin);
  }

  bool parse_tag(std::size_t i, Tag& tag, bool collect_attrs) const {
    if (i >= html_.size() || html_[i] != '<') return false;
    tag.reset();
    std::size_t p = i + 1;
    if (p < html_.size() && html_[p] == '/') {
      tag.end_tag = true;
      ++p;
      while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
    }
    if (p >= html_.size() || !is_ascii_alpha(static_cast<unsigned char>(html_[p]))) return false;
    const std::size_t name_start = p;
    while (p < html_.size()) {
      const unsigned char c = static_cast<unsigned char>(html_[p]);
      if (is_ascii_alnum(c) || c == '-' || c == ':' || c == '_') ++p;
      else break;
    }
    tag.name = html_.substr(name_start, p - name_start);
    const bool keep_attrs = collect_attrs && !tag.end_tag;
    while (p < html_.size()) {
      while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
      if (p >= html_.size()) break;
      if (html_[p] == '>') {
        ++p;
        break;
      }
      if (html_[p] == '/') {
        std::size_t q = p + 1;
        while (q < html_.size() && is_html_ws(static_cast<unsigned char>(html_[q]))) ++q;
        if (q < html_.size() && html_[q] == '>') {
          tag.self_closing = true;
          p = q + 1;
          break;
        }
      }
      const std::size_t name_at = p;
      while (p < html_.size()) {
        const unsigned char c = static_cast<unsigned char>(html_[p]);
        if (c == '=' || c == '>' || c == '/' || is_html_ws(c)) break;
        ++p;
      }
      if (p == name_at) {
        ++p;
        continue;
      }
      Attr attr;
      attr.name = html_.substr(name_at, p - name_at);
      while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
      if (p < html_.size() && html_[p] == '=') {
        ++p;
        while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
        attr.has_value = true;
        if (p < html_.size() && (html_[p] == '"' || html_[p] == '\'')) {
          attr.quote = html_[p];
          ++p;
          attr.value_begin = p;
          const auto close = html_.find(attr.quote, p);
          p = close == std::string_view::npos ? html_.size() : close;
          attr.value_end = p;
          if (p < html_.size()) ++p;
        } else {
          attr.value_begin = p;
          while (p < html_.size() && !is_html_ws(static_cast<unsigned char>(html_[p])) &&
                 html_[p] != '>') {
            ++p;
          }
          attr.value_end = p;
        }
      }
      if (keep_attrs) tag.attrs.push_back(attr);
    }
    tag.end = p;
    return true;
  }

  std::size_t find_end_tag(std::size_t from, std::string_view name) const {
    std::size_t pos = from;
    while (pos < html_.size()) {
      const auto i = html_.find('<', pos);
      if (i == std::string_view::npos || i + 2 + name.size() > html_.size()) break;
      if (html_[i + 1] == '/' && ascii_ieq(html_.substr(i + 2, name.size()), name)) {
        const std::size_t j = i + 2 + name.size();
        if (j >= html_.size()) return i;
        const unsigned char c = static_cast<unsigned char>(html_[j]);
        if (is_html_ws(c) || c == '>' || c == '/') return i;
      }
      pos = i + 1;
    }
    return std::string_view::npos;
  }

  void add_value_edit(const Attr& attr, std::string formatted) {
    const std::string_view raw = slice(attr);
    if (formatted == raw) return;
    edits_.push_back(Edit{attr.value_begin, attr.value_end, std::move(formatted)});
  }

  void handle_start(const Tag& tag, std::string_view tag_lc) {
    const bool is_meta = tag_lc == "meta";
    const bool is_base = tag_lc == "base";
    bool refresh = false;
    if (is_meta) {
      for (const Attr& attr : tag.attrs) {
        if (!attr.has_value || !ascii_ieq(attr.name, "http-equiv")) continue;
        const std::string_view value = trim_ws(decode_entities_if_needed(slice(attr), entity_scratch_));
        if (ascii_ieq(value, "refresh")) refresh = true;
      }
    }

    const Attr* base_href_attr = nullptr;
    for (const Attr& attr : tag.attrs) {
      if (!attr.has_value) continue;
      char attr_buf[16];
      const std::string_view attr_lc = lower_to_stack(attr.name, attr_buf, sizeof(attr_buf));
      if (attr_lc.empty()) continue;

      const bool is_href = attr_lc == "href";
      const bool base_href = is_base && is_href;
      if (base_href && base_href_attr == nullptr) base_href_attr = &attr;

      const DocumentBase& base_for = base_href ? document_base_ : current_base_;
      if (attr_lc == "style") {
        const std::string_view decoded = decode_entities_if_needed(slice(attr), entity_scratch_);
        const std::string css = rewrite_css(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_);
        if (css != decoded) add_value_edit(attr, format_attr(css, attr.quote));
      } else if (is_srcset_attr(attr_lc)) {
        const std::string_view decoded = decode_entities_if_needed(slice(attr), entity_scratch_);
        const std::string rewritten = rewrite_srcset(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_);
        if (rewritten != decoded) add_value_edit(attr, format_attr(rewritten, attr.quote));
      } else if (is_meta && refresh && attr_lc == "content") {
        const std::string_view decoded = decode_entities_if_needed(slice(attr), entity_scratch_);
        if (auto rebuilt = rewrite_refresh(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_)) {
          if (*rebuilt != decoded) add_value_edit(attr, format_attr(*rebuilt, attr.quote));
        }
      } else if (is_plain_url_attr(tag_lc, attr_lc)) {
        const std::string_view decoded = decode_entities_if_needed(slice(attr), entity_scratch_);
        if (auto resolved = resolve_reference(decoded, base_for)) {
          add_value_edit(attr,
                         format_attr(proxy_url(origin_, token_, *resolved, proxy_prefix_, encode_target_), attr.quote));
        }
      }
    }

    // The first <base href> changes resolution for later URLs only. Its own href
    // was resolved against the document URL above.
    if (is_base && !seen_base_ && base_href_attr != nullptr) {
      seen_base_ = true;
      const std::string_view decoded = decode_entities_if_needed(slice(*base_href_attr), entity_scratch_);
      if (auto resolved = resolve_reference(decoded, document_base_)) {
        resolved->has_fragment = false;
        resolved->fragment.clear();
        current_base_.valid = true;
        current_base_.url = std::move(*resolved);
      }
    }
  }

  std::string apply() {
    if (edits_.empty()) return std::string(html_);
    bool sorted = true;
    for (std::size_t k = 1; k < edits_.size(); ++k) {
      if (edits_[k].begin < edits_[k - 1].begin) {
        sorted = false;
        break;
      }
    }
    if (!sorted) {
      std::sort(edits_.begin(), edits_.end(),
                [](const Edit& a, const Edit& b) { return a.begin < b.begin; });
    }
    std::size_t out_len = html_.size();
    std::size_t cursor = 0;
    for (const Edit& edit : edits_) {
      if (edit.begin > edit.end || edit.end > html_.size() || edit.begin < cursor) continue;
      out_len = out_len - (edit.end - edit.begin) + edit.repl.size();
      cursor = edit.end;
    }
    std::string out;
    out.reserve(out_len);
    cursor = 0;
    for (const Edit& edit : edits_) {
      if (edit.begin > edit.end || edit.end > html_.size() || edit.begin < cursor) continue;
      if (edit.begin > cursor) out.append(html_.data() + cursor, edit.begin - cursor);
      out.append(edit.repl);
      cursor = edit.end;
    }
    if (cursor < html_.size()) out.append(html_.data() + cursor, html_.size() - cursor);
    return out;
  }
};

}  // namespace

std::string rewrite_html(std::string_view html, std::string_view document_url, std::string_view origin,
                         std::string_view token, bool xml, std::string_view proxy_prefix,
                         bool encode_target) {
  return HtmlRewriter(html, document_url, origin, token, xml, proxy_prefix, encode_target).run();
}

}  // namespace wormhole::rewriter
