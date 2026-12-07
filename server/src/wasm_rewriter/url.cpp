#include "url.hpp"

#include "ascii.hpp"

#include <cstdint>

namespace wormhole::wasm_rewriter {
namespace {

bool is_special_scheme(std::string_view scheme) { return scheme == "http" || scheme == "https"; }

bool is_left_alone_scheme(std::string_view scheme) {
  return scheme == "data" || scheme == "blob" || scheme == "javascript" || scheme == "mailto";
}

void replace_backslash(std::string& s) {
  for (char& c : s) {
    if (c == '\\') c = '/';
  }
}

std::string percent_decode_bytes(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] == '%' && i + 2 < s.size() &&
        is_hex_digit(static_cast<unsigned char>(s[i + 1])) &&
        is_hex_digit(static_cast<unsigned char>(s[i + 2]))) {
      const int v = (hex_value(static_cast<unsigned char>(s[i + 1])) << 4) |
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
    if (seg.find('%') != std::string_view::npos) {
      const std::string decoded = percent_decode_bytes(seg);
      if (decoded == "." || decoded == "..") {
        out += decoded;
        continue;
      }
    }
    out.append(seg);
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
  output.reserve(in_path.size());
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

enum class EncodeSet { Path, Query, Fragment };

bool is_whatwg_safe(unsigned char c, EncodeSet set) {
  if (is_ascii_alnum(c)) return true;
  if (c == '%') return true;
  switch (c) {
    case '!':
    case '$':
    case '&':
    case '(':
    case ')':
    case '*':
    case '+':
    case ',':
    case '-':
    case '.':
    case '/':
    case ':':
    case ';':
    case '=':
    case '@':
    case '_':
    case '~':
      return true;
    case '\'':
      return set == EncodeSet::Path;
    case '[':
    case ']':
    case '|':
      return true;
    case '^':
    case '{':
    case '}':
      return set != EncodeSet::Path;
    case '`':
      return set == EncodeSet::Query;
    case '?':
    case '#':
      return set == EncodeSet::Query || set == EncodeSet::Fragment;
    default:
      return false;
  }
}

std::string percent_encode_whatwg(std::string_view s, EncodeSet set) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (is_whatwg_safe(c, set)) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 0x0Fu]);
    }
  }
  return out;
}

std::string finish_path(std::string_view path) {
  std::string normalized = remove_dot_segments(canonicalize_dot_segments(path));
  if (normalized.empty()) normalized = "/";
  if (normalized.front() != '/') normalized.insert(normalized.begin(), '/');
  return percent_encode_whatwg(normalized, EncodeSet::Path);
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
  out.fragment = percent_encode_whatwg(s.substr(hash + 1), EncodeSet::Fragment);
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
  char buf[8];
  int len = 0;
  if (value == 0) {
    buf[len++] = '0';
  } else {
    while (value > 0) {
      buf[len++] = static_cast<char>('0' + (value % 10u));
      value /= 10u;
    }
  }
  port_out.clear();
  while (len > 0) port_out.push_back(buf[--len]);
  return true;
}

void drop_default_port(AbsoluteUrl& url) {
  if ((url.scheme == "http" && url.port == "80") ||
      (url.scheme == "https" && url.port == "443")) {
    url.port.clear();
  }
}

bool validate_host(std::string_view host) {
  if (host.empty()) return false;
  if (host.front() == '[') {
    return host.size() >= 3 && host.back() == ']';
  }
  for (unsigned char c : host) {
    if (c <= 0x20 || c == '#' || c == '%' || c == '/' || c == ':' || c == '<' || c == '>' ||
        c == '?' || c == '@' || c == '[' || c == '\\' || c == ']' || c == '^' || c == '|') {
      return false;
    }
  }
  return true;
}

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
    url.query = percent_encode_whatwg(main.substr(qpos + 1), EncodeSet::Query);
    before_q = main.substr(0, qpos);
  }

  const auto path_pos = before_q.find('/');
  std::string_view authority =
      path_pos == std::string_view::npos ? before_q : before_q.substr(0, path_pos);
  std::string_view path =
      path_pos == std::string_view::npos ? std::string_view{} : before_q.substr(path_pos);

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
  if (!validate_host(host)) return std::nullopt;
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
    query = percent_encode_whatwg(main.substr(qpos + 1), EncodeSet::Query);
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

bool is_valid_utf8(std::string_view s) {
  const auto* p = reinterpret_cast<const unsigned char*>(s.data());
  const std::size_t n = s.size();
  std::size_t i = 0;
  while (i < n) {
    const unsigned char c = p[i];
    if (c <= 0x7Fu) {
      ++i;
      continue;
    }
    std::size_t need = 0;
    if (c >= 0xC2u && c <= 0xDFu) need = 1;
    else if (c >= 0xE0u && c <= 0xEFu) need = 2;
    else if (c >= 0xF0u && c <= 0xF4u) need = 3;
    else return false;
    if (i + need >= n) return false;
    for (std::size_t k = 1; k <= need; ++k) {
      const unsigned char cc = p[i + k];
      if ((cc & 0xC0u) != 0x80u) return false;
      if (k == 1) {
        if (c == 0xE0u && cc < 0xA0u) return false;
        if (c == 0xEDu && cc > 0x9Fu) return false;
        if (c == 0xF0u && cc < 0x90u) return false;
        if (c == 0xF4u && cc > 0x8Fu) return false;
      }
    }
    i += 1 + need;
  }
  return true;
}

}  // namespace

std::string preprocess_url_input(std::string_view raw) {
  std::string s;
  s.reserve(raw.size());
  for (unsigned char c : raw) {
    if (c == '\t' || c == '\n' || c == '\r') continue;
    s.push_back(static_cast<char>(c));
  }
  std::size_t begin = 0;
  std::size_t end = s.size();
  while (begin < end && static_cast<unsigned char>(s[begin]) <= 0x20u) ++begin;
  while (end > begin && static_cast<unsigned char>(s[end - 1]) <= 0x20u) --end;
  if (begin == 0 && end == s.size()) return s;
  return s.substr(begin, end - begin);
}

std::optional<std::string_view> extract_url_scheme(std::string_view s) {
  if (s.empty() || !is_ascii_alpha(static_cast<unsigned char>(s[0]))) return std::nullopt;
  std::size_t i = 1;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (is_ascii_alnum(c) || c == '+' || c == '-' || c == '.') {
      ++i;
      continue;
    }
    if (c == ':') return s.substr(0, i);
    return std::nullopt;
  }
  return std::nullopt;
}

std::string AbsoluteUrl::serialize_without_fragment() const {
  std::string out;
  out.reserve(scheme.size() + userinfo.size() + host.size() + port.size() + path.size() +
              query.size() + 8);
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

std::string AbsoluteUrl::serialize() const {
  std::string out = serialize_without_fragment();
  if (has_fragment) {
    out.push_back('#');
    out += fragment;
  }
  return out;
}

DocumentBase parse_document_base(std::string_view document_url) {
  DocumentBase base;
  const std::string cleaned = preprocess_url_input(document_url);
  const auto scheme = extract_url_scheme(cleaned);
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
  const std::string cleaned = preprocess_url_input(raw);
  if (cleaned.empty()) {
    if (!base.valid) return std::nullopt;
    AbsoluteUrl url = base.url;
    url.has_fragment = false;
    url.fragment.clear();
    return url;
  }
  if (cleaned.front() == '#') return std::nullopt;

  if (const auto scheme = extract_url_scheme(cleaned)) {
    const std::string sl = ascii_lower(*scheme);
    if (is_left_alone_scheme(sl) || !is_special_scheme(sl)) return std::nullopt;
    std::string rest = cleaned.substr(scheme->size() + 1);
    replace_backslash(rest);
    if (rest.rfind("//", 0) == 0) return parse_special(sl, std::string_view(rest).substr(2));
    if (base.valid && sl == base.url.scheme) return resolve_relative(rest, base.url);
    return parse_no_authority(sl, std::move(rest));
  }

  if (!base.valid) return std::nullopt;
  std::string rest = cleaned;
  replace_backslash(rest);
  if (rest.rfind("//", 0) == 0) return parse_special(base.url.scheme, std::string_view(rest).substr(2));
  return resolve_relative(rest, base.url);
}

std::optional<std::string> resolve_reference_str(std::string_view raw, const DocumentBase& base) {
  auto abs = resolve_reference(raw, base);
  if (!abs) return std::nullopt;
  return abs->serialize();
}

std::string encode_uri_component(std::string_view s) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (is_ascii_alnum(c) || c == '-' || c == '_' || c == '.' || c == '!' || c == '~' ||
        c == '*' || c == '\'' || c == '(' || c == ')') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 0x0Fu]);
    }
  }
  return out;
}

void append_encode_target_url(std::string& out, std::string_view target_url) {
  static constexpr char kB64[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const std::size_t n = target_url.size();
  std::size_t i = 0;
  while (i + 3 <= n) {
    const std::uint32_t v = (std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16) |
                            (std::uint32_t(static_cast<unsigned char>(target_url[i + 1])) << 8) |
                            std::uint32_t(static_cast<unsigned char>(target_url[i + 2]));
    out.push_back(kB64[(v >> 18) & 0x3Fu]);
    out.push_back(kB64[(v >> 12) & 0x3Fu]);
    out.push_back(kB64[(v >> 6) & 0x3Fu]);
    out.push_back(kB64[v & 0x3Fu]);
    i += 3;
  }
  const std::size_t rem = n - i;
  if (rem == 1) {
    const std::uint32_t v = std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16;
    out.push_back(kB64[(v >> 18) & 0x3Fu]);
    out.push_back(kB64[(v >> 12) & 0x3Fu]);
  } else if (rem == 2) {
    const std::uint32_t v = (std::uint32_t(static_cast<unsigned char>(target_url[i])) << 16) |
                            (std::uint32_t(static_cast<unsigned char>(target_url[i + 1])) << 8);
    out.push_back(kB64[(v >> 18) & 0x3Fu]);
    out.push_back(kB64[(v >> 12) & 0x3Fu]);
    out.push_back(kB64[(v >> 6) & 0x3Fu]);
  }
}

std::string encode_target_url(std::string_view target_url) {
  std::string out;
  out.reserve(((target_url.size() + 2) / 3) * 4);
  append_encode_target_url(out, target_url);
  return out;
}

std::optional<std::string> decode_target_url(std::string_view encoded) {
  if (encoded.empty()) return std::nullopt;
  const std::size_t rem = encoded.size() % 4;
  if (rem == 1) return std::nullopt;
  auto b64_val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
  };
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
    if (a < 0 || b < 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
  } else if (rem == 3) {
    const int a = b64_val(static_cast<unsigned char>(encoded[i]));
    const int b = b64_val(static_cast<unsigned char>(encoded[i + 1]));
    const int c = b64_val(static_cast<unsigned char>(encoded[i + 2]));
    if (a < 0 || b < 0 || c < 0) return std::nullopt;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
    out.push_back(static_cast<char>(((b & 0x0F) << 4) | (c >> 2)));
  }
  if (!is_valid_utf8(out)) return std::nullopt;
  return out;
}

namespace {

std::optional<std::string> decode_nested_target(std::string_view raw_target) {
  if (raw_target.size() >= 2 && raw_target[0] == 'e' && raw_target[1] == '/') {
    std::string_view rest = raw_target.substr(2);
    const auto hash = rest.find('#');
    std::string fragment;
    if (hash != std::string_view::npos) {
      fragment.assign(rest.substr(hash));
      rest = rest.substr(0, hash);
    }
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
    if (decoded->find('#') == std::string::npos) decoded->append(fragment);
    return decoded;
  }
  std::string out(raw_target);
  if (out.size() > 7 && out.compare(0, 6, "https:") == 0 && out[6] == '/' && out[7] != '/') {
    out.insert(7, 1, '/');
  } else if (out.size() > 6 && out.compare(0, 5, "http:") == 0 && out[5] == '/' && out[6] != '/') {
    out.insert(6, 1, '/');
  }
  return out;
}

bool starts_with_proxy_origin(std::string_view url, std::string_view origin) {
  if (origin.empty() || url.size() < origin.size()) return false;
  for (std::size_t i = 0; i < origin.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(url[i]);
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
    if (c != static_cast<unsigned char>(origin[i])) return false;
  }
  if (url.size() == origin.size()) return true;
  const char next = url[origin.size()];
  if (next == '/' || next == '?' || next == '#') return true;
  if (next != ':') return false;
  std::size_t i = origin.size() + 1;
  int port = 0;
  if (i >= url.size() || url[i] < '0' || url[i] > '9') return false;
  while (i < url.size() && url[i] >= '0' && url[i] <= '9') {
    port = port * 10 + (url[i] - '0');
    if (port > 65535) return false;
    ++i;
  }
  const bool https = origin.size() >= 5 && origin.compare(0, 5, "https") == 0;
  if (port != (https ? 443 : 80)) return false;
  if (i == url.size()) return true;
  const char boundary = url[i];
  return boundary == '/' || boundary == '?' || boundary == '#';
}

std::string collapse_proxy_target(const ProxyHead& head, std::string_view absolute) {
  std::string current(absolute);
  if (head.route.empty()) return current;
  for (int depth = 0; depth < 8; ++depth) {
    if (!starts_with_proxy_origin(current, head.origin)) break;
    const auto hash = current.find('#');
    const std::string fragment = hash == std::string::npos ? std::string() : current.substr(hash);
    const std::string_view body = hash == std::string::npos
                                       ? std::string_view(current)
                                       : std::string_view(current).substr(0, hash);
    const DocumentBase doc = parse_document_base(body);
    if (!doc.valid) break;
    const std::string serialized = doc.url.serialize_without_fragment();
    if (serialized.size() < head.route.size() ||
        serialized.compare(0, head.route.size(), head.route) != 0) {
      break;
    }
    std::string_view rest(serialized.data() + head.route.size(),
                          serialized.size() - head.route.size());
    const auto slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0) break;
    rest.remove_prefix(slash + 1);
    if (rest.size() >= 6 && rest.compare(0, 6, "popup/") == 0) rest.remove_prefix(6);
    if (rest.empty()) break;
    auto decoded = decode_nested_target(rest);
    if (!decoded || decoded->empty()) break;
    if (decoded->find('#') == std::string::npos) decoded->append(fragment);
    if (*decoded == current) break;
    current = std::move(*decoded);
  }
  return current;
}

}  // namespace

ProxyHead make_proxy_head(std::string_view proxy_base, std::string_view proxy_prefix,
                          std::string_view token, bool encode_target) {
  proxy_base = trim_ws(proxy_base);
  while (!proxy_base.empty() && proxy_base.back() == '/') proxy_base.remove_suffix(1);
  proxy_prefix = trim_ws(proxy_prefix);
  if (proxy_prefix.empty()) proxy_prefix = "/frame/v2";
  while (proxy_prefix.size() > 1 && proxy_prefix.back() == '/') proxy_prefix.remove_suffix(1);
  const std::string enc_token = encode_uri_component(trim_ws(token));

  ProxyHead head;
  head.encode_target = encode_target;
  const DocumentBase base_doc = parse_document_base(proxy_base);
  if (base_doc.valid) {
    head.origin = base_doc.url.scheme + "://" + base_doc.url.host;
    if (!base_doc.url.port.empty()) {
      head.origin.push_back(':');
      head.origin += base_doc.url.port;
    }
    std::string base_path = base_doc.url.path;
    if (base_path == "/") base_path.clear();
    head.route = head.origin + base_path;
    if (proxy_prefix.front() != '/') head.route.push_back('/');
    head.route.append(proxy_prefix);
    if (head.route.empty() || head.route.back() != '/') head.route.push_back('/');
  }
  head.prefix.reserve(proxy_base.size() + proxy_prefix.size() + enc_token.size() + 8);
  head.prefix.append(proxy_base);
  if (proxy_prefix.front() != '/') head.prefix.push_back('/');
  head.prefix.append(proxy_prefix);
  head.prefix.push_back('/');
  head.prefix.append(enc_token);
  if (encode_target) head.prefix.append("/e/");
  else head.prefix.push_back('/');
  for (unsigned char c : head.prefix) {
    if (c == '&' || c == '<' || c == '"' || c == '\'' || c == '>' || c == '`' || c == '=' ||
        is_html_ws(c)) {
      head.attr_safe = false;
    }
    if (is_html_ws(c) || c == '"' || c == '\'' || c == '(' || c == ')' || c == '\\' || c < 0x20u ||
        c == 0x7Fu) {
      head.css_unquoted_safe = false;
    }
  }
  return head;
}

bool targets_proxy_origin(const ProxyHead& head, std::string_view url) {
  return starts_with_proxy_origin(url, head.origin);
}

void append_proxy_absolute(std::string& out, const ProxyHead& head, std::string_view absolute_url) {
  std::string collapsed_storage;
  std::string_view absolute = absolute_url;
  if (targets_proxy_origin(head, absolute_url)) {
    collapsed_storage = collapse_proxy_target(head, absolute_url);
    if (targets_proxy_origin(head, collapsed_storage)) {
      out.append(collapsed_storage);
      return;
    }
    absolute = collapsed_storage;
  }
  const auto hash = absolute.find('#');
  const std::string_view bare = hash == std::string_view::npos ? absolute : absolute.substr(0, hash);
  const std::string_view fragment =
      hash == std::string_view::npos ? std::string_view{} : absolute.substr(hash);
  out.append(head.prefix);
  if (head.encode_target) append_encode_target_url(out, bare);
  else out.append(bare);
  out.append(fragment);
}

bool is_verbatim_http_url(std::string_view raw) {
  std::size_t i = 0;
  if (raw.size() >= 8 && raw[0] == 'h' && raw[1] == 't' && raw[2] == 't' && raw[3] == 'p' &&
      raw[4] == 's' && raw[5] == ':' && raw[6] == '/' && raw[7] == '/') {
    i = 8;
  } else if (raw.size() >= 7 && raw[0] == 'h' && raw[1] == 't' && raw[2] == 't' && raw[3] == 'p' &&
             raw[4] == ':' && raw[5] == '/' && raw[6] == '/') {
    i = 7;
  } else {
    return false;
  }
  const std::size_t host_start = i;
  while (i < raw.size() && raw[i] != '/') {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                    c == '_';
    if (!ok) return false;
    ++i;
  }
  if (i == host_start || i >= raw.size() || raw[i] != '/') return false;
  while (i < raw.size()) {
    if (raw[i] == '/') {
      ++i;
      continue;
    }
    const std::size_t seg = i;
    while (i < raw.size() && raw[i] != '/') {
      const unsigned char c = static_cast<unsigned char>(raw[i]);
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_' || c == '.' || c == '~';
      if (!ok) return false;
      ++i;
    }
    const std::size_t seglen = i - seg;
    if (seglen == 1 && raw[seg] == '.') return false;
    if (seglen == 2 && raw[seg] == '.' && raw[seg + 1] == '.') return false;
  }
  return true;
}

bool append_verbatim_proxy(std::string& out, const ProxyHead& head, std::string_view raw) {
  if (!is_verbatim_http_url(raw) || targets_proxy_origin(head, raw)) return false;
  out.append(head.prefix);
  if (head.encode_target) append_encode_target_url(out, raw);
  else out.append(raw);
  return true;
}

std::string format_proxy_url(std::string_view proxy_base, std::string_view proxy_prefix,
                             std::string_view token, std::string_view absolute_url,
                             bool encode_target) {
  const ProxyHead head = make_proxy_head(proxy_base, proxy_prefix, token, encode_target);
  std::string out;
  out.reserve(head.prefix.size() + absolute_url.size() + 8);
  append_proxy_absolute(out, head, absolute_url);
  return out;
}

std::string proxy_url(std::string_view proxy_base, std::string_view proxy_prefix,
                      std::string_view token, const AbsoluteUrl& url, bool encode_target) {
  return format_proxy_url(proxy_base, proxy_prefix, token, url.serialize(), encode_target);
}

std::string rewrite_url(std::string_view raw_url, const DocumentBase& base,
                        std::string_view proxy_base, std::string_view proxy_prefix,
                        std::string_view token, bool encode_target) {
  auto abs = resolve_reference(raw_url, base);
  if (!abs) return std::string(raw_url);
  return proxy_url(proxy_base, proxy_prefix, token, *abs, encode_target);
}

}  // namespace wormhole::wasm_rewriter
