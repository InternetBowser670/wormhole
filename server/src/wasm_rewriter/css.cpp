#include "css.hpp"

#include "ascii.hpp"

#include <cstdint>

namespace wormhole::wasm_rewriter {
namespace {

bool ident_char(unsigned char c) {
  return is_ascii_alnum(c) || c == '_' || c == '-' || c >= 0x80u;
}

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
    if (cp == 0 || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
    append_utf8(decoded, cp);
    return;
  }
  decoded.push_back(css[i]);
  ++i;
}

std::string css_escape_url(std::string_view url, char quote) {
  std::string out;
  out.reserve(url.size());
  for (unsigned char c : url) {
    if (c == '\\' || c == static_cast<unsigned char>(quote) || c == '\n' || c == '\r' ||
        c == '\f') {
      out.push_back('\\');
      if (c == '\n') out += "a ";
      else if (c == '\r') out += "d ";
      else if (c == '\f') out += "c ";
      else out.push_back(static_cast<char>(c));
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

bool unquoted_url_safe(std::string_view url) {
  if (url.empty()) return false;
  for (unsigned char c : url) {
    if (is_html_ws(c) || c == '"' || c == '\'' || c == '(' || c == ')' || c == '\\' ||
        c < 0x20u || c == 0x7Fu) {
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

void copy_quoted(std::string_view css, std::size_t& i, std::string& out) {
  const char quote = css[i];
  const std::size_t start = i;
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
  out.append(css.data() + start, i - start);
}

bool read_quoted_url(std::string_view css, std::size_t& i, char quote, std::string& url) {
  while (i < css.size()) {
    if (css[i] == quote) {
      ++i;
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

void emit_rewritten_url(std::string& out, const AbsoluteUrl& abs, const ProxyHead& head,
                        char quote, std::string_view ws_before, std::string_view ws_after,
                        std::string_view fn_name) {
  std::string proxied;
  proxied.reserve(head.prefix.size() + abs.scheme.size() + abs.host.size() + abs.path.size() + 16);
  append_proxy_absolute(proxied, head, abs.serialize());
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

bool consume_url(std::string_view css, std::size_t& i, std::string& out, const DocumentBase& base,
                 const ProxyHead& head) {
  if (!at_url_fn(css, i)) return false;
  const std::size_t start = i;
  const std::string_view fn = css.substr(i, 3);
  std::size_t p = i + 4;
  if (p < css.size() && css[p] != '"' && css[p] != '\'' &&
      !is_html_ws(static_cast<unsigned char>(css[p]))) {
    const std::size_t u0 = p;
    while (p < css.size() && css[p] != ')' && css[p] != '\\' &&
           !is_html_ws(static_cast<unsigned char>(css[p]))) {
      ++p;
    }
    if (head.css_unquoted_safe && p < css.size() && css[p] == ')' &&
        is_verbatim_http_url(css.substr(u0, p - u0)) &&
        !targets_proxy_origin(head, css.substr(u0, p - u0))) {
      out.append(css.data() + i, 4);
      append_verbatim_proxy(out, head, css.substr(u0, p - u0));
      out.push_back(')');
      i = p + 1;
      return true;
    }
    p = i + 4;
  }
  const std::size_t ws1 = p;
  while (p < css.size() && is_html_ws(static_cast<unsigned char>(css[p]))) ++p;
  const std::string_view before = css.substr(ws1, p - ws1);
  if (p >= css.size()) return false;

  char quote = 0;
  std::string url;
  if (css[p] == '"' || css[p] == '\'') {
    quote = css[p];
    ++p;
    if (!read_quoted_url(css, p, quote, url)) return false;
  } else {
    while (p < css.size() && css[p] != ')' && !is_html_ws(static_cast<unsigned char>(css[p]))) {
      if (css[p] == '\\') {
        ++p;
        consume_css_escape(css, p, url);
        continue;
      }
      url.push_back(css[p]);
      ++p;
    }
  }
  const std::size_t ws2 = p;
  while (p < css.size() && is_html_ws(static_cast<unsigned char>(css[p]))) ++p;
  if (p >= css.size() || css[p] != ')') return false;
  ++p;
  const std::string_view after = css.substr(ws2, (p - 1) - ws2);

  if (auto abs = resolve_reference(url, base)) {
    emit_rewritten_url(out, *abs, head, quote, before, after, fn);
  } else {
    out.append(css.data() + start, p - start);
  }
  i = p;
  return true;
}

void consume_import_string(std::string_view css, std::size_t& i, std::string& out,
                           const DocumentBase& base, const ProxyHead& head) {
  const char quote = css[i];
  const std::size_t start = i;
  ++i;
  std::string url;
  if (!read_quoted_url(css, i, quote, url)) {
    out.append(css.data() + start, i - start);
    return;
  }
  if (auto abs = resolve_reference(url, base)) {
    std::string proxied;
    proxied.reserve(head.prefix.size() + url.size() + 16);
    append_proxy_absolute(proxied, head, abs->serialize());
    out.push_back(quote);
    out += css_escape_url(proxied, quote);
    out.push_back(quote);
  } else {
    out.append(css.data() + start, i - start);
  }
}

}  // namespace

std::string rewrite_css(std::string_view css, const DocumentBase& base, const ProxyHead& head) {
  std::string out;
  out.reserve(css.size() + 32);
  bool want_import_string = false;
  std::size_t i = 0;
  const std::size_t n = css.size();
  while (i < n) {
    if (want_import_string && is_html_ws(static_cast<unsigned char>(css[i]))) {
      out.push_back(css[i]);
      ++i;
      continue;
    }
    if (css[i] == '/' && i + 1 < n && css[i + 1] == '*') {
      const auto end = css.find("*/", i + 2);
      const std::size_t stop = (end == std::string_view::npos) ? n : end + 2;
      out.append(css.data() + i, stop - i);
      i = stop;
      continue;
    }
    if (want_import_string && (css[i] == '"' || css[i] == '\'')) {
      want_import_string = false;
      consume_import_string(css, i, out, base, head);
      continue;
    }
    want_import_string = false;
    if ((css[i] == 'u' || css[i] == 'U') &&
        consume_url(css, i, out, base, head)) {
      continue;
    }
    if (css[i] == '@' && at_import(css, i)) {
      out.append(css.data() + i, 7);
      i += 7;
      want_import_string = true;
      continue;
    }
    if (css[i] == '"' || css[i] == '\'') {
      copy_quoted(css, i, out);
      continue;
    }
    out.push_back(css[i]);
    ++i;
  }
  return out;
}

std::string rewrite_css(std::string_view css, const DocumentBase& base,
                        std::string_view proxy_base, std::string_view proxy_prefix,
                        std::string_view token, bool encode_target) {
  return rewrite_css(css, base, make_proxy_head(proxy_base, proxy_prefix, token, encode_target));
}

}  // namespace wormhole::wasm_rewriter
