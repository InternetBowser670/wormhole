#include "css.hpp"

#include "ascii.hpp"

#include <array>
#include <cstdint>
#include <string>

namespace wormhole::rewriter {
namespace {

bool ident_char(unsigned char c) {
  return is_ascii_alnum(c) || c == '_' || c == '-' || c >= 0x80;
}

void append_utf8(std::string& out, std::uint32_t cp) {
  if (cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = 0xFFFD;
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

// One CSS escape at i, which points at the character after the backslash. Advances i.
void consume_css_escape(std::string_view css, std::size_t& i, std::string& decoded) {
  if (i >= css.size()) return;
  const unsigned char c = static_cast<unsigned char>(css[i]);
  if (c == '\r') {
    ++i;
    if (i < css.size() && css[i] == '\n') ++i;
    return;
  }
  if (c == '\n' || c == '\f') {
    ++i;
    return;
  }
  if (is_hex_digit(c)) {
    std::uint32_t cp = 0;
    int count = 0;
    while (i < css.size() && count < 6 && is_hex_digit(static_cast<unsigned char>(css[i]))) {
      cp = (cp << 4) | static_cast<std::uint32_t>(hex_value(static_cast<unsigned char>(css[i])));
      ++i;
      ++count;
    }
    if (i < css.size() && is_html_ws(static_cast<unsigned char>(css[i]))) {
      if (css[i] == '\r') {
        ++i;
        if (i < css.size() && css[i] == '\n') ++i;
      } else {
        ++i;
      }
    }
    append_utf8(decoded, cp);
    return;
  }
  decoded.push_back(css[i]);
  ++i;
}

std::string css_escape_url(std::string_view url, char quote) {
  std::string out;
  out.reserve(url.size());
  std::size_t span = 0;
  for (std::size_t i = 0; i < url.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(url[i]);
    if (c == '\\' || c == static_cast<unsigned char>(quote) || c == '\n' || c == '\r' || c == '\f') {
      if (i > span) out.append(url.data() + span, i - span);
      out.push_back('\\');
      if (c == '\n') out.push_back('a');
      else if (c == '\r') out.push_back('d');
      else if (c == '\f') out.push_back('c');
      else out.push_back(static_cast<char>(c));
      if (c == '\n' || c == '\r' || c == '\f') out.push_back(' ');
      span = i + 1;
    }
  }
  if (span < url.size()) out.append(url.data() + span, url.size() - span);
  return out;
}

bool unquoted_url_safe(std::string_view url) {
  if (url.empty()) return false;
  for (unsigned char c : url) {
    if (is_html_ws(c) || c == '"' || c == '\'' || c == '(' || c == ')' || c == '\\' || c < 0x20 ||
        c == 0x7F) {
      return false;
    }
  }
  return true;
}

bool at_url_fn(std::string_view css, std::size_t i) {
  if (i > 0 && ident_char(static_cast<unsigned char>(css[i - 1]))) return false;
  if (i + 4 > css.size()) return false;
  if (!ascii_ieq(css.substr(i, 3), "url")) return false;
  return css[i + 3] == '(';
}

bool at_import(std::string_view css, std::size_t i) {
  if (i > 0 && ident_char(static_cast<unsigned char>(css[i - 1]))) return false;
  if (i + 7 > css.size()) return false;
  if (!ascii_ieq(css.substr(i, 7), "@import")) return false;
  if (i + 7 < css.size() && ident_char(static_cast<unsigned char>(css[i + 7]))) return false;
  return true;
}

// Advances i past a quoted CSS string, including its quotes, with no URL rewrite.
void skip_quoted(std::string_view css, std::size_t& i) {
  const char quote = css[i];
  ++i;
  while (i < css.size()) {
    if (css[i] == '\\') {
      ++i;
      if (i < css.size()) ++i;
      continue;
    }
    if (css[i] == quote) {
      ++i;
      break;
    }
    ++i;
  }
}

bool read_quoted_url(std::string_view css, std::size_t& i, char quote, std::string& url,
                     std::string_view& direct_view) {
  const std::size_t start = i;
  while (i < css.size()) {
    const char c = css[i];
    if (c == quote) {
      direct_view = css.substr(start, i - start);
      ++i;
      return true;
    }
    if (c == '\\') {
      url.assign(css.data() + start, i - start);
      while (i < css.size()) {
        if (css[i] == quote) {
          ++i;
          direct_view = url;
          return true;
        }
        if (css[i] == '\\') {
          ++i;
          consume_css_escape(css, i, url);
          continue;
        }
        url.push_back(css[i]);
        ++i;
      }
      return false;
    }
    ++i;
  }
  return false;
}

void emit_rewritten_url(std::string& out, const AbsoluteUrl& abs, std::string_view origin,
                        std::string_view token, std::string_view proxy_prefix, bool encode_target,
                        char quote, std::string_view ws_before, std::string_view ws_after,
                        std::string_view fn_name) {
  const std::string proxied = proxy_url(origin, token, abs, proxy_prefix, encode_target);
  out.append(fn_name);
  out.push_back('(');
  out.append(ws_before);
  if (quote != 0) {
    out.push_back(quote);
    out += css_escape_url(proxied, quote);
    out.push_back(quote);
  } else if (unquoted_url_safe(proxied)) {
    out += proxied;
  } else {
    out.push_back('"');
    out += css_escape_url(proxied, '"');
    out.push_back('"');
  }
  out.append(ws_after);
  out.push_back(')');
}

// Table of bytes that can start a CSS comment, quoted string, url(), or @import.
constexpr auto make_css_interesting_table() {
  std::array<unsigned char, 256> t{};
  t[static_cast<unsigned char>('/')] = 1;
  t[static_cast<unsigned char>('"')] = 1;
  t[static_cast<unsigned char>('\'')] = 1;
  t[static_cast<unsigned char>('u')] = 1;
  t[static_cast<unsigned char>('U')] = 1;
  t[static_cast<unsigned char>('@')] = 1;
  return t;
}
constexpr auto kCssInteresting = make_css_interesting_table();

}  // namespace

std::string rewrite_css(std::string_view css, const DocumentBase& base, std::string_view origin,
                        std::string_view token, std::string_view proxy_prefix, bool encode_target) {
  std::string out;
  std::string url_scratch;
  std::size_t copy_from = 0;
  bool want_import_string = false;
  std::size_t i = 0;
  const std::size_t n = css.size();

  auto flush_to = [&](std::size_t to) {
    if (out.empty()) out.reserve(n + 64);
    if (to > copy_from) out.append(css.data() + copy_from, to - copy_from);
  };

  while (i < n) {
    if (want_import_string && is_html_ws(static_cast<unsigned char>(css[i]))) {
      ++i;
      continue;
    }
    if (css[i] == '/' && i + 1 < n && css[i + 1] == '*') {
      const auto end = css.find("*/", i + 2);
      i = end == std::string_view::npos ? n : end + 2;
      continue;
    }
    if (want_import_string && (css[i] == '"' || css[i] == '\'')) {
      want_import_string = false;
      const char quote = css[i];
      const std::size_t start = i;
      ++i;
      std::string_view url_view;
      if (read_quoted_url(css, i, quote, url_scratch, url_view)) {
        if (auto abs = resolve_reference(url_view, base)) {
          flush_to(start);
          out.push_back(quote);
          out += css_escape_url(proxy_url(origin, token, *abs, proxy_prefix, encode_target), quote);
          out.push_back(quote);
          copy_from = i;
        }
      }
      continue;
    }
    want_import_string = false;
    if (at_url_fn(css, i)) {
      const std::size_t start = i;
      const std::string_view fn = css.substr(i, 3);
      std::size_t p = i + 4;  // after '('
      const std::size_t ws1 = p;
      while (p < n && is_html_ws(static_cast<unsigned char>(css[p]))) ++p;
      const std::string_view before = css.substr(ws1, p - ws1);
      bool parsed = p < n;
      char quote = 0;
      std::string_view url_view;
      if (parsed) {
        if (css[p] == '"' || css[p] == '\'') {
          quote = css[p];
          ++p;
          parsed = read_quoted_url(css, p, quote, url_scratch, url_view);
        } else {
          const std::size_t ustart = p;
          bool has_esc = false;
          while (p < n && css[p] != ')' && !is_html_ws(static_cast<unsigned char>(css[p]))) {
            if (css[p] == '\\') {
              has_esc = true;
              url_scratch.assign(css.data() + ustart, p - ustart);
              while (p < n && css[p] != ')' && !is_html_ws(static_cast<unsigned char>(css[p]))) {
                if (css[p] == '\\') {
                  ++p;
                  consume_css_escape(css, p, url_scratch);
                  continue;
                }
                url_scratch.push_back(css[p]);
                ++p;
              }
              break;
            }
            ++p;
          }
          url_view = has_esc ? std::string_view(url_scratch) : css.substr(ustart, p - ustart);
        }
      }
      const std::size_t ws2 = p;
      while (p < n && is_html_ws(static_cast<unsigned char>(css[p]))) ++p;
      if (parsed && p < n && css[p] == ')') {
        const std::string_view after = css.substr(ws2, p - ws2);
        ++p;
        if (auto abs = resolve_reference(url_view, base)) {
          flush_to(start);
          emit_rewritten_url(out, *abs, origin, token, proxy_prefix, encode_target, quote, before, after, fn);
          copy_from = p;
        }
        i = p;
        continue;
      }
    }
    if (at_import(css, i)) {
      i += 7;
      want_import_string = true;
      continue;
    }
    if (css[i] == '"' || css[i] == '\'') {
      skip_quoted(css, i);
      continue;
    }
    ++i;
    while (i < n && !kCssInteresting[static_cast<unsigned char>(css[i])]) ++i;
  }

  if (copy_from == 0) return std::string(css);
  if (copy_from < n) out.append(css.data() + copy_from, n - copy_from);
  return out;
}

}  // namespace wormhole::rewriter
