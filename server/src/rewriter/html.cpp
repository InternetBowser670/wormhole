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

std::string decode_entities(std::string_view in) {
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
  if (quote == 0 && needs_quotes(value)) return "\"" + escape_attr(value, '"') + "\"";
  return escape_attr(value, quote);
}

bool is_plain_url_attr(const std::string& tag, const std::string& attr) {
  if (attr == "href" || attr == "src" || attr == "action" || attr == "poster" || attr == "cite" ||
      attr == "formaction" || attr == "background" || attr == "xlink:href") {
    return true;
  }
  return attr == "data" && tag == "object";
}

bool is_srcset_attr(const std::string& attr) { return attr == "srcset" || attr == "imagesrcset"; }

bool is_void_element(const std::string& name) {
  return name == "area" || name == "base" || name == "br" || name == "col" || name == "embed" ||
         name == "hr" || name == "img" || name == "input" || name == "link" || name == "meta" ||
         name == "param" || name == "source" || name == "track" || name == "wbr";
}

bool is_raw_text(const std::string& name) {
  return name == "script" || name == "textarea" || name == "title" || name == "xmp" ||
         name == "noembed" || name == "noframes" || name == "plaintext";
}

struct Edit {
  std::size_t begin = 0;
  std::size_t end = 0;
  std::string repl;
};

struct Attr {
  std::string name;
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
    out.append(input.substr(sep, i - sep));
    if (i >= n) break;

    const std::size_t token_start = i;
    while (i < n && !is_html_ws(static_cast<unsigned char>(input[i]))) ++i;
    const std::size_t token_end = i;
    std::size_t url_end = token_end;
    while (url_end > token_start && input[url_end - 1] == ',') --url_end;
    const bool ended_with_comma = url_end != token_end;
    const std::string url(input.substr(token_start, url_end - token_start));
    if (auto abs = resolve_reference(url, base)) out += proxy_url(origin, token, *abs, proxy_prefix, encode_target);
    else out += url;

    if (ended_with_comma) {
      // Commas are separators. Rewind so the next loop keeps them, plus the following space.
      i = url_end;
      continue;
    }
    const std::size_t desc = i;
    while (i < n && input[i] != ',') ++i;
    out.append(input.substr(desc, i - desc));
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
  const std::string raw_url(content.substr(url_start, url_end - url_start));
  auto resolved = resolve_reference(raw_url, base);
  if (!resolved) return std::nullopt;
  std::string rebuilt;
  rebuilt.reserve(content.size() + 64);
  rebuilt.append(content.substr(0, url_start));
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
        xml_(xml) {}

  std::string run() {
    std::size_t i = 0;
    while (i < html_.size()) {
      if (html_[i] != '<') {
        ++i;
        continue;
      }
      if (starts_with_ci(html_.substr(i), "<!--")) {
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
      Tag tag;
      if (!parse_tag(i, tag)) {
        ++i;
        continue;
      }
      i = tag.end;
      if (tag.end_tag) continue;
      handle_start(tag);
      const bool closed_empty = tag.self_closing && (xml_ || is_void_element(tag.name));
      if (closed_empty || is_void_element(tag.name)) continue;
      if (tag.name != "style" && !is_raw_text(tag.name)) continue;
      const std::size_t content_begin = i;
      const std::size_t end_at = find_end_tag(content_begin, tag.name);
      const std::size_t content_end = end_at == std::string_view::npos ? html_.size() : end_at;
      if (tag.name == "style") {
        const std::string_view body = html_.substr(content_begin, content_end - content_begin);
        std::string css = rewrite_css(body, current_base_, origin_, token_, proxy_prefix_, encode_target_);
        if (css != body) edits_.push_back(Edit{content_begin, content_end, std::move(css)});
      }
      if (end_at == std::string_view::npos) {
        i = html_.size();
        continue;
      }
      Tag end_tag;
      if (parse_tag(end_at, end_tag)) i = end_tag.end;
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

  std::string_view slice(const Attr& attr) const {
    return html_.substr(attr.value_begin, attr.value_end - attr.value_begin);
  }

  bool parse_tag(std::size_t i, Tag& tag) const {
    if (i >= html_.size() || html_[i] != '<') return false;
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
    tag.name = ascii_lower(html_.substr(name_start, p - name_start));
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
      attr.name = ascii_lower(html_.substr(name_at, p - name_at));
      while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
      if (p < html_.size() && html_[p] == '=') {
        ++p;
        while (p < html_.size() && is_html_ws(static_cast<unsigned char>(html_[p]))) ++p;
        attr.has_value = true;
        if (p < html_.size() && (html_[p] == '"' || html_[p] == '\'')) {
          attr.quote = html_[p];
          ++p;
          attr.value_begin = p;
          while (p < html_.size() && html_[p] != attr.quote) ++p;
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
      tag.attrs.push_back(std::move(attr));
    }
    tag.end = p;
    return true;
  }

  std::size_t find_end_tag(std::size_t from, const std::string& name) const {
    const std::string marker = "</" + name;
    for (std::size_t i = from; i + marker.size() <= html_.size(); ++i) {
      if (html_[i] != '<') continue;
      if (!starts_with_ci(html_.substr(i), marker)) continue;
      const std::size_t j = i + marker.size();
      if (j >= html_.size()) return i;
      const unsigned char c = static_cast<unsigned char>(html_[j]);
      if (is_html_ws(c) || c == '>' || c == '/') return i;
    }
    return std::string_view::npos;
  }

  void add_value_edit(const Attr& attr, std::string formatted) {
    const std::string_view raw = slice(attr);
    if (formatted == raw) return;
    edits_.push_back(Edit{attr.value_begin, attr.value_end, std::move(formatted)});
  }

  void handle_start(const Tag& tag) {
    bool refresh = false;
    if (tag.name == "meta") {
      for (const Attr& attr : tag.attrs) {
        if (attr.name != "http-equiv" || !attr.has_value) continue;
        const std::string value = ascii_lower(trim_ws(decode_entities(slice(attr))));
        if (value == "refresh") refresh = true;
      }
    }

    for (const Attr& attr : tag.attrs) {
      if (!attr.has_value) continue;
      const std::string_view raw = slice(attr);
      const bool base_href = tag.name == "base" && attr.name == "href";
      const DocumentBase& base_for = base_href ? document_base_ : current_base_;
      if (attr.name == "style") {
        const std::string decoded = decode_entities(raw);
        const std::string css = rewrite_css(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_);
        if (css != decoded) add_value_edit(attr, format_attr(css, attr.quote));
      } else if (is_srcset_attr(attr.name)) {
        const std::string decoded = decode_entities(raw);
        const std::string rewritten = rewrite_srcset(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_);
        if (rewritten != decoded) add_value_edit(attr, format_attr(rewritten, attr.quote));
      } else if (tag.name == "meta" && attr.name == "content" && refresh) {
        const std::string decoded = decode_entities(raw);
        if (auto rebuilt = rewrite_refresh(decoded, base_for, origin_, token_, proxy_prefix_, encode_target_)) {
          if (*rebuilt != decoded) add_value_edit(attr, format_attr(*rebuilt, attr.quote));
        }
      } else if (is_plain_url_attr(tag.name, attr.name)) {
        const std::string decoded = decode_entities(raw);
        if (auto resolved = resolve_reference(decoded, base_for)) {
          add_value_edit(attr,
                         format_attr(proxy_url(origin_, token_, *resolved, proxy_prefix_, encode_target_), attr.quote));
        }
      }
    }

    // The first <base href> changes resolution for later URLs only. Its own href
    // was resolved against the document URL above.
    if (tag.name == "base" && !seen_base_) {
      const Attr* href = nullptr;
      for (const Attr& attr : tag.attrs) {
        if (attr.name == "href" && attr.has_value) {
          href = &attr;
          break;
        }
      }
      if (href != nullptr) {
        seen_base_ = true;
        const std::string decoded = decode_entities(slice(*href));
        if (auto resolved = resolve_reference(decoded, document_base_)) {
          resolved->has_fragment = false;
          resolved->fragment.clear();
          current_base_.valid = true;
          current_base_.url = std::move(*resolved);
        }
      }
    }
  }

  std::string apply() const {
    std::vector<Edit> edits = edits_;
    std::sort(edits.begin(), edits.end(),
              [](const Edit& a, const Edit& b) { return a.begin > b.begin; });
    std::string out(html_);
    for (const Edit& edit : edits) {
      if (edit.begin > edit.end || edit.end > out.size()) continue;
      out.replace(edit.begin, edit.end - edit.begin, edit.repl);
    }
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
