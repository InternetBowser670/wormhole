#include "url.hpp"

#include "ascii.hpp"

#include <cstdint>

namespace wormhole::rewriter {
namespace {

std::string preprocess(std::string_view raw) {
  std::string s;
  s.reserve(raw.size());
  for (unsigned char c : raw) {
    // WHATWG URL parser drops tab and newlines before parsing.
    if (c == '\t' || c == '\n' || c == '\r') continue;
    s.push_back(static_cast<char>(c));
  }
  std::size_t begin = 0;
  std::size_t end = s.size();
  while (begin < end && static_cast<unsigned char>(s[begin]) <= 0x20) ++begin;
  while (end > begin && static_cast<unsigned char>(s[end - 1]) <= 0x20) --end;
  return s.substr(begin, end - begin);
}

void replace_backslash(std::string& s) {
  for (char& c : s) {
    if (c == '\\') c = '/';
  }
}

std::optional<std::string> extract_scheme(std::string_view s) {
  if (s.empty() || !is_ascii_alpha(static_cast<unsigned char>(s[0]))) return std::nullopt;
  std::size_t i = 1;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (is_ascii_alnum(c) || c == '+' || c == '-' || c == '.') {
      ++i;
      continue;
    }
    if (c == ':') return std::string(s.substr(0, i));
    return std::nullopt;
  }
  return std::nullopt;
}

bool is_special_scheme(std::string_view scheme) { return scheme == "http" || scheme == "https"; }

bool is_left_alone_scheme(std::string_view scheme) {
  return scheme == "data" || scheme == "blob" || scheme == "javascript" || scheme == "mailto";
}

std::string percent_decode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] == '%' && i + 2 < s.size() && is_hex_digit(static_cast<unsigned char>(s[i + 1])) &&
        is_hex_digit(static_cast<unsigned char>(s[i + 2]))) {
      const int v = hex_value(static_cast<unsigned char>(s[i + 1])) * 16 +
                    hex_value(static_cast<unsigned char>(s[i + 2]));
      out.push_back(static_cast<char>(v));
      i += 3;
    } else {
      out.push_back(s[i]);
      ++i;
    }
  }
  return out;
}

// Percent-encoded "." / ".." become dot segments so remove_dot_segments sees them.
// Other encodings are preserved (%2f stays a single segment).
std::string canonicalize_dot_segments(std::string_view path) {
  std::string out;
  out.reserve(path.size());
  std::size_t i = 0;
  while (i < path.size()) {
    if (path[i] == '/') {
      out.push_back('/');
      ++i;
      continue;
    }
    const std::size_t start = i;
    while (i < path.size() && path[i] != '/') ++i;
    const std::string_view seg = path.substr(start, i - start);
    const std::string decoded = percent_decode(seg);
    if (decoded == "." || decoded == "..") out += decoded;
    else out.append(seg);
  }
  return out;
}

void pop_segment(std::string& output) {
  if (output.empty()) return;
  const auto pos = output.rfind('/');
  if (pos == std::string::npos) output.clear();
  else output.erase(pos);
}

std::string remove_dot_segments(const std::string& in_path) {
  std::string input = in_path;
  std::string output;
  while (!input.empty()) {
    if (input.rfind("../", 0) == 0) {
      input.erase(0, 3);
    } else if (input.rfind("./", 0) == 0) {
      input.erase(0, 2);
    } else if (input.rfind("/./", 0) == 0) {
      input.replace(0, 3, "/");
    } else if (input == "/.") {
      input = "/";
    } else if (input.rfind("/../", 0) == 0) {
      input.replace(0, 4, "/");
      pop_segment(output);
    } else if (input == "/..") {
      input = "/";
      pop_segment(output);
    } else if (input == "." || input == "..") {
      input.clear();
    } else {
      const std::size_t start = input[0] == '/' ? 1 : 0;
      const auto pos = input.find('/', start);
      if (pos == std::string::npos) {
        output += input;
        input.clear();
      } else {
        output.append(input, 0, pos);
        input.erase(0, pos);
      }
    }
  }
  return output;
}

bool is_url_safe(unsigned char c, bool query) {
  if (is_ascii_alnum(c)) return true;
  switch (c) {
    case '-':
    case '.':
    case '_':
    case '~':
    case '!':
    case '$':
    case '&':
    case '\'':
    case '(':
    case ')':
    case '*':
    case '+':
    case ',':
    case ';':
    case '=':
    case ':':
    case '@':
    case '%':
    case '/':
    case '?':
      return true;
    case '#':
      return query;
    default:
      return false;
  }
}

std::string percent_encode(std::string_view s, bool query) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (is_url_safe(c, query)) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 0xF]);
    }
  }
  return out;
}

std::string finish_path(std::string_view path) {
  std::string normalized = remove_dot_segments(canonicalize_dot_segments(path));
  if (normalized.empty()) normalized = "/";
  if (normalized.front() != '/') normalized.insert(normalized.begin(), '/');
  return percent_encode(normalized, false);
}

std::string merge_paths(const std::string& base_path, std::string_view rel) {
  const auto slash = base_path.rfind('/');
  std::string prefix = slash == std::string::npos ? "/" : base_path.substr(0, slash + 1);
  prefix.append(rel);
  return prefix;
}

struct SplitFrag {
  std::string main;
  bool has_fragment = false;
  std::string fragment;
};

SplitFrag split_fragment(std::string_view s) {
  SplitFrag out;
  const auto hash = s.find('#');
  if (hash == std::string_view::npos) {
    out.main.assign(s);
    return out;
  }
  out.has_fragment = true;
  out.main.assign(s.substr(0, hash));
  out.fragment = percent_encode(s.substr(hash + 1), true);
  return out;
}

bool parse_port(std::string_view text, std::string& port_out) {
  if (text.empty()) {
    port_out.clear();
    return true;
  }
  std::uint32_t value = 0;
  for (unsigned char c : text) {
    if (!is_ascii_digit(c)) return false;
    value = value * 10u + static_cast<std::uint32_t>(c - '0');
    if (value > 65535u) return false;
  }
  port_out = std::to_string(value);
  return true;
}

void drop_default_port(AbsoluteUrl& url) {
  if ((url.scheme == "http" && url.port == "80") || (url.scheme == "https" && url.port == "443")) {
    url.port.clear();
  }
}

// `authority_and_rest` is the text after "scheme://", backslashes already normalized.
std::optional<AbsoluteUrl> parse_special(std::string scheme, std::string_view authority_and_rest) {
  auto frag = split_fragment(authority_and_rest);
  std::string_view main = frag.main;
  AbsoluteUrl url;
  url.scheme = std::move(scheme);
  url.has_fragment = frag.has_fragment;
  url.fragment = std::move(frag.fragment);

  const auto qpos = main.find('?');
  std::string_view before_q = main;
  if (qpos != std::string_view::npos) {
    url.has_query = true;
    url.query = percent_encode(main.substr(qpos + 1), true);
    before_q = main.substr(0, qpos);
  }

  const auto path_pos = before_q.find('/');
  std::string_view authority = path_pos == std::string_view::npos ? before_q : before_q.substr(0, path_pos);
  std::string_view path = path_pos == std::string_view::npos ? std::string_view{} : before_q.substr(path_pos);

  const auto at = authority.rfind('@');
  std::string_view hostport = authority;
  if (at != std::string_view::npos) {
    url.has_userinfo = true;
    url.userinfo.assign(authority.substr(0, at));
    hostport = authority.substr(at + 1);
  }

  std::string_view host;
  std::string_view port_text;
  if (!hostport.empty() && hostport.front() == '[') {
    const auto end = hostport.find(']');
    if (end == std::string_view::npos) return std::nullopt;
    host = hostport.substr(0, end + 1);
    if (end + 1 < hostport.size()) {
      if (hostport[end + 1] != ':') return std::nullopt;
      port_text = hostport.substr(end + 2);
    }
  } else {
    const auto colon = hostport.rfind(':');
    if (colon != std::string_view::npos) {
      host = hostport.substr(0, colon);
      port_text = hostport.substr(colon + 1);
    } else {
      host = hostport;
    }
  }
  if (host.empty()) return std::nullopt;
  url.host = ascii_lower(host);
  if (!parse_port(port_text, url.port)) return std::nullopt;
  drop_default_port(url);
  url.path = finish_path(path.empty() ? "/" : path);
  return url;
}

std::optional<AbsoluteUrl> resolve_relative(std::string_view rest, const AbsoluteUrl& base) {
  auto frag = split_fragment(rest);
  std::string_view main = frag.main;
  AbsoluteUrl url = base;
  url.has_fragment = frag.has_fragment;
  url.fragment = std::move(frag.fragment);

  const auto qpos = main.find('?');
  bool has_query = false;
  std::string query;
  std::string_view path = main;
  if (qpos != std::string_view::npos) {
    has_query = true;
    query = percent_encode(main.substr(qpos + 1), true);
    path = main.substr(0, qpos);
  }

  if (path.empty()) {
    url.path = base.path.empty() ? "/" : base.path;
    if (has_query) {
      url.has_query = true;
      url.query = std::move(query);
    } else {
      url.has_query = base.has_query;
      url.query = base.query;
    }
  } else if (path.front() == '/') {
    url.path = finish_path(path);
    url.has_query = has_query;
    url.query = has_query ? std::move(query) : std::string{};
  } else {
    url.path = finish_path(merge_paths(base.path.empty() ? "/" : base.path, path));
    url.has_query = has_query;
    url.query = has_query ? std::move(query) : std::string{};
  }
  return url;
}

std::optional<AbsoluteUrl> parse_no_authority(std::string scheme, std::string rest) {
  std::size_t i = 0;
  while (i < rest.size() && rest[i] == '/') ++i;
  return parse_special(std::move(scheme), std::string_view(rest).substr(i));
}

}  // namespace

std::string AbsoluteUrl::serialize_without_fragment() const {
  std::string out;
  out.reserve(scheme.size() + userinfo.size() + host.size() + port.size() + path.size() + query.size() + 8);
  out += scheme;
  out += "://";
  if (has_userinfo) {
    out += userinfo;
    out.push_back('@');
  }
  out += host;
  if (!port.empty()) {
    out.push_back(':');
    out += port;
  }
  out += path.empty() ? "/" : path;
  if (has_query) {
    out.push_back('?');
    out += query;
  }
  return out;
}

DocumentBase parse_document_base(std::string_view document_url) {
  DocumentBase base;
  const std::string cleaned = preprocess(document_url);
  const auto scheme = extract_scheme(cleaned);
  if (!scheme) return base;
  const std::string sl = ascii_lower(*scheme);
  if (!is_special_scheme(sl)) return base;
  std::string rest = cleaned.substr(scheme->size() + 1);
  replace_backslash(rest);
  if (rest.rfind("//", 0) != 0) return base;
  auto parsed = parse_special(sl, std::string_view(rest).substr(2));
  if (!parsed) return base;
  parsed->has_fragment = false;
  parsed->fragment.clear();
  base.valid = true;
  base.url = std::move(*parsed);
  return base;
}

std::optional<AbsoluteUrl> resolve_reference(std::string_view raw, const DocumentBase& base) {
  const std::string cleaned = preprocess(raw);
  if (cleaned.empty()) {
    if (!base.valid) return std::nullopt;
    AbsoluteUrl url = base.url;
    url.has_fragment = false;
    url.fragment.clear();
    return url;
  }
  // Fragment-only links stay on the proxied document. Do not rewrite them.
  if (cleaned.front() == '#') return std::nullopt;

  if (const auto scheme = extract_scheme(cleaned)) {
    const std::string sl = ascii_lower(*scheme);
    if (is_left_alone_scheme(sl) || !is_special_scheme(sl)) return std::nullopt;
    std::string rest = cleaned.substr(scheme->size() + 1);
    replace_backslash(rest);
    if (rest.rfind("//", 0) == 0) return parse_special(sl, std::string_view(rest).substr(2));
    // Same special scheme without "//" is a path relative to the base ("https:foo").
    if (base.valid && sl == base.url.scheme) return resolve_relative(rest, base.url);
    return parse_no_authority(sl, std::move(rest));
  }

  if (!base.valid) return std::nullopt;
  std::string rest = cleaned;
  replace_backslash(rest);
  if (rest.rfind("//", 0) == 0) return parse_special(base.url.scheme, std::string_view(rest).substr(2));
  return resolve_relative(rest, base.url);
}

std::string proxy_url(std::string_view origin, std::string_view token, const AbsoluteUrl& url) {
  std::string out;
  const std::string target = url.serialize_without_fragment();
  out.reserve(origin.size() + token.size() + target.size() + url.fragment.size() + 8);
  out.append(origin);
  out.append("/p/");
  out.append(token);
  out.push_back('/');
  out.append(target);
  if (url.has_fragment) {
    out.push_back('#');
    out.append(url.fragment);
  }
  return out;
}

}  // namespace wormhole::rewriter
