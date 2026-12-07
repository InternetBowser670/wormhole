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
  if (path.find('%') == std::string_view::npos) {
    return std::string(path);
  }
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
    if (seg.find('%') == std::string_view::npos) {
      out.append(seg);
    } else {
      const std::string decoded = percent_decode(seg);
      if (decoded == "." || decoded == "..") out += decoded;
      else out.append(seg);
    }
  }
  return out;
}

void pop_segment(std::string& output) {
  if (output.empty()) return;
  const auto pos = output.rfind('/');
  if (pos == std::string::npos) output.clear();
  else output.erase(pos);
}

std::string remove_dot_segments(std::string_view in_path) {
  std::string_view input = in_path;
  std::string output;
  output.reserve(in_path.size());
  while (!input.empty()) {
    if (input.starts_with("../")) {
      input.remove_prefix(3);
    } else if (input.starts_with("./")) {
      input.remove_prefix(2);
    } else if (input.starts_with("/./")) {
      input.remove_prefix(2);
    } else if (input == "/.") {
      input = "/";
    } else if (input.starts_with("/../")) {
      input.remove_prefix(3);
      pop_segment(output);
    } else if (input == "/..") {
      input = "/";
      pop_segment(output);
    } else if (input == "." || input == "..") {
      input = {};
    } else {
      const std::size_t start = input[0] == '/' ? 1 : 0;
      const auto pos = input.find('/', start);
      if (pos == std::string_view::npos) {
        output.append(input);
        break;
      } else {
        output.append(input.data(), pos);
        input.remove_prefix(pos);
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

std::string encode_target_url(std::string_view target_url) {
  static constexpr char k_b64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((target_url.size() + 2) / 3) * 4);
  std::size_t i = 0;
  const std::size_t n = target_url.size();
  while (i + 3 <= n) {
    const std::uint32_t v = (std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16) |
                            (std::uint32_t(static_cast<unsigned char>(target_url[i + 1])) << 8) |
                            std::uint32_t(static_cast<unsigned char>(target_url[i + 2]));
    out.push_back(k_b64url[(v >> 18) & 0x3Fu]);
    out.push_back(k_b64url[(v >> 12) & 0x3Fu]);
    out.push_back(k_b64url[(v >> 6) & 0x3Fu]);
    out.push_back(k_b64url[v & 0x3Fu]);
    i += 3;
  }
  const std::size_t rem = n - i;
  if (rem == 1) {
    const std::uint32_t v = std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16;
    out.push_back(k_b64url[(v >> 18) & 0x3Fu]);
    out.push_back(k_b64url[(v >> 12) & 0x3Fu]);
  } else if (rem == 2) {
    const std::uint32_t v = (std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16) |
                            (std::uint32_t(static_cast<unsigned char>(target_url[i + 1])) << 8);
    out.push_back(k_b64url[(v >> 18) & 0x3Fu]);
    out.push_back(k_b64url[(v >> 12) & 0x3Fu]);
    out.push_back(k_b64url[(v >> 6) & 0x3Fu]);
  }
  return out;
}

std::optional<std::string> decode_target_url(std::string_view encoded) {
  if (encoded.empty()) return std::nullopt;
  auto b64_val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
  };
  const std::size_t rem = encoded.size() % 4;
  if (rem == 1) return std::nullopt;
  std::string out;
  out.reserve((encoded.size() / 4) * 3 + 2);
  std::size_t i = 0;
  while (i + 4 <= encoded.size()) {
    const int a = b64_val(static_cast<unsigned char>(encoded[i]));
    const int b = b64_val(static_cast<unsigned char>(encoded[i + 1]));
    const int c = b64_val(static_cast<unsigned char>(encoded[i + 2]));
    const int d = b64_val(static_cast<unsigned char>(encoded[i + 3]));
    if (a < 0 || b < 0 || c < 0 || d < 0) return std::nullopt;
    const std::uint32_t v = (std::uint32_t(a) << 18) | (std::uint32_t(b) << 12) |
                            (std::uint32_t(c) << 6) | std::uint32_t(d);
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
    i += 4;
  }
  if (rem == 2) {
    const int a = b64_val(static_cast<unsigned char>(encoded[i]));
    const int b = b64_val(static_cast<unsigned char>(encoded[i + 1]));
    if (a < 0 || b < 0 || (b & 0x0F) != 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
  } else if (rem == 3) {
    const int a = b64_val(static_cast<unsigned char>(encoded[i]));
    const int b = b64_val(static_cast<unsigned char>(encoded[i + 1]));
    const int c = b64_val(static_cast<unsigned char>(encoded[i + 2]));
    if (a < 0 || b < 0 || c < 0 || (c & 0x03) != 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
    out.push_back(static_cast<char>(((b & 0x0F) << 4) | (c >> 2)));
  }
  for (unsigned char ch : out) {
    if (ch < 0x20 || ch == 0x7F) return std::nullopt;
  }
  return out;
}

std::optional<std::string> decode_proxy_target(std::string_view raw_target) {
  if (raw_target.size() >= 2 && raw_target[0] == 'e' && raw_target[1] == '/') {
    std::string_view rest = raw_target.substr(2);
    const auto hash = rest.find('#');
    if (hash != std::string_view::npos) rest = rest.substr(0, hash);
    std::string_view extra_query;
    bool has_extra_query = false;
    const auto qpos = rest.find('?');
    if (qpos != std::string_view::npos) {
      has_extra_query = true;
      extra_query = rest.substr(qpos + 1);
      rest = rest.substr(0, qpos);
    }
    auto decoded = decode_target_url(rest);
    if (!decoded) return std::nullopt;
    if (has_extra_query) {
      const auto decoded_hash = decoded->find('#');
      if (decoded_hash != std::string::npos) decoded->resize(decoded_hash);
      decoded->push_back(decoded->find('?') == std::string::npos ? '?' : '&');
      decoded->append(extra_query);
    }
    return decoded;
  }
  std::string out(raw_target);
  if (starts_with_ci(out, "https:/") && out.size() > 7 && out[7] != '/') {
    out.insert(7, 1, '/');
  } else if (starts_with_ci(out, "http:/") && out.size() > 6 && out[6] != '/') {
    out.insert(6, 1, '/');
  }
  return out;
}

std::string format_proxy_url(std::string_view public_base, std::string_view proxy_prefix,
                             std::string_view token, std::string_view absolute_url,
                             bool encode_target) {
  while (!public_base.empty() && public_base.back() == '/') public_base.remove_suffix(1);
  if (proxy_prefix.empty()) proxy_prefix = "/p";
  while (proxy_prefix.size() > 1 && proxy_prefix.back() == '/') proxy_prefix.remove_suffix(1);
  const auto hash = absolute_url.find('#');
  const std::string_view bare = hash == std::string_view::npos ? absolute_url : absolute_url.substr(0, hash);
  const std::string_view fragment = hash == std::string_view::npos ? std::string_view{} : absolute_url.substr(hash);
  std::string out;
  if (encode_target) {
    const std::string encoded = encode_target_url(bare);
    out.reserve(public_base.size() + proxy_prefix.size() + token.size() + encoded.size() + fragment.size() + 6);
    out.append(public_base);
    if (proxy_prefix.front() != '/') out.push_back('/');
    out.append(proxy_prefix);
    out.push_back('/');
    out.append(token);
    out.append("/e/");
    out.append(encoded);
  } else {
    out.reserve(public_base.size() + proxy_prefix.size() + token.size() + bare.size() + fragment.size() + 4);
    out.append(public_base);
    if (proxy_prefix.front() != '/') out.push_back('/');
    out.append(proxy_prefix);
    out.push_back('/');
    out.append(token);
    out.push_back('/');
    out.append(bare);
  }
  out.append(fragment);
  return out;
}

namespace {

bool same_document_origin(const AbsoluteUrl& a, const AbsoluteUrl& b) {
  return a.scheme == b.scheme && a.host == b.host && a.port == b.port;
}

std::string proxy_route_prefix(const AbsoluteUrl& base, std::string_view proxy_prefix) {
  std::string prefix(proxy_prefix.empty() ? std::string_view{"/p"} : proxy_prefix);
  if (prefix.empty() || prefix.front() != '/') prefix.insert(prefix.begin(), '/');
  while (prefix.size() > 1 && prefix.back() == '/') prefix.pop_back();
  std::string route = base.scheme + "://" + base.host;
  if (!base.port.empty()) {
    route.push_back(':');
    route += base.port;
  }
  if (!base.path.empty() && base.path != "/") {
    route += base.path;
    if (route.back() == '/') route.pop_back();
  }
  route += prefix;
  route.push_back('/');
  return route;
}

std::string collapse_proxy_target(std::string_view public_base, std::string_view proxy_prefix,
                                  std::string absolute) {
  const DocumentBase base_doc = parse_document_base(public_base);
  if (!base_doc.valid) return absolute;
  const std::string route = proxy_route_prefix(base_doc.url, proxy_prefix);
  for (int depth = 0; depth < 8; ++depth) {
    const auto hash = absolute.find('#');
    const std::string fragment = hash == std::string::npos ? std::string() : absolute.substr(hash);
    const std::string_view body =
        hash == std::string::npos ? std::string_view(absolute) : std::string_view(absolute).substr(0, hash);
    const DocumentBase doc = parse_document_base(body);
    if (!doc.valid || !same_document_origin(base_doc.url, doc.url)) break;
    const std::string serialized = doc.url.serialize_without_fragment();
    if (serialized.size() < route.size() || serialized.compare(0, route.size(), route) != 0) break;
    std::string_view rest(serialized.data() + route.size(), serialized.size() - route.size());
    const auto slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0) break;
    rest.remove_prefix(slash + 1);
    if (rest.size() >= 6 && rest.compare(0, 6, "popup/") == 0) rest.remove_prefix(6);
    if (rest.empty()) break;
    auto decoded = decode_proxy_target(rest);
    if (!decoded || decoded->empty() || *decoded == absolute) break;
    if (decoded->find('#') == std::string::npos) decoded->append(fragment);
    absolute = std::move(*decoded);
  }
  return absolute;
}

}  // namespace

std::string proxy_url(std::string_view origin, std::string_view token, const AbsoluteUrl& url,
                      std::string_view proxy_prefix, bool encode_target) {
  const std::string target = url.serialize_without_fragment();
  std::string full = target;
  if (url.has_fragment) {
    full.push_back('#');
    full.append(url.fragment);
  }
  full = collapse_proxy_target(origin, proxy_prefix, std::move(full));
  const DocumentBase base_doc = parse_document_base(origin);
  const auto hash = full.find('#');
  const std::string_view body =
      hash == std::string::npos ? std::string_view(full) : std::string_view(full).substr(0, hash);
  const DocumentBase got = parse_document_base(body);
  if (base_doc.valid && got.valid && same_document_origin(base_doc.url, got.url)) return full;
  return format_proxy_url(origin, proxy_prefix, token, full, encode_target);
}

}  // namespace wormhole::rewriter
