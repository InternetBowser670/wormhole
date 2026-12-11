#include "cookie.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

extern "C" __attribute__((import_module("env"), import_name("wh_date_parse"))) double wh_date_parse(
    const std::uint8_t* data, std::uint32_t len);

namespace wormhole::wasm_proto {
namespace {

using sv = std::string_view;

constexpr std::uint32_t kHostOnly = 1u;
constexpr std::uint32_t kSecure = 2u;
constexpr std::uint32_t kHttpOnly = 4u;
constexpr std::uint32_t kHasExpiry = 8u;
constexpr std::uint32_t kSameShift = 4u;

struct Cookie {
  std::uint32_t name_off = 0;
  std::uint32_t name_len = 0;
  std::uint32_t value_off = 0;
  std::uint32_t value_len = 0;
  std::uint32_t domain_off = 0;
  std::uint32_t domain_len = 0;
  std::uint32_t path_off = 0;
  std::uint32_t path_len = 0;
  std::uint32_t flags = 0;
  std::uint32_t order = 0;
  std::uint32_t hash = 0;
  double expires_at = 0;
  double created = 0;
};

struct Hit {
  std::uint32_t hash = 0;
  std::uint32_t index = 0;
};

bool is_trim(unsigned char c) {
  return c == 9 || c == 10 || c == 11 || c == 12 || c == 13 || c == 32 || c == 160;
}

sv trim_sv(sv s) {
  while (!s.empty() && is_trim(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && is_trim(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

bool has_ctl(sv s) {
  for (unsigned char c : s) {
    if (c <= 0x1f || c == 0x7f) return true;
  }
  return false;
}

bool eq_sv(sv a, sv b) { return a == b; }

bool is_ipv4(sv host) {
  int dots = 0;
  int val = 0;
  int digits = 0;
  if (host.empty()) return false;
  for (unsigned char c : host) {
    if (c == '.') {
      if (digits < 1 || digits > 3 || val > 255) return false;
      ++dots;
      val = 0;
      digits = 0;
      if (dots > 3) return false;
    } else if (c >= '0' && c <= '9') {
      if (digits == 0) val = 0;
      val = val * 10 + (c - '0');
      ++digits;
      if (digits > 3) return false;
    } else {
      return false;
    }
  }
  if (digits < 1 || digits > 3 || val > 255) return false;
  return dots == 3;
}

bool is_ip(sv host) { return host.find(':') != sv::npos || is_ipv4(host); }

bool domain_matches(sv host, sv domain) {
  if (host.empty() || domain.empty()) return false;
  if (host == domain) return true;
  if (is_ip(host) || host.size() <= domain.size()) return false;
  if (host[host.size() - domain.size() - 1] != '.') return false;
  return host.substr(host.size() - domain.size()) == domain;
}

void ascii_lower_inplace(std::string& s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
}

bool canonical_host(sv raw, std::string& out) {
  raw = trim_sv(raw);
  if (raw.empty()) {
    out.clear();
    return false;
  }
  if (raw.front() == '[') {
    const auto close = raw.find(']');
    if (close == sv::npos || close < 2) {
      out.clear();
      return false;
    }
    raw = raw.substr(1, close - 1);
  }
  out.assign(raw.begin(), raw.end());
  ascii_lower_inplace(out);
  const auto first = out.find(':');
  if (first != std::string::npos && out.find(':', first + 1) == std::string::npos) {
    bool digits = first + 1 < out.size();
    for (std::size_t i = first + 1; i < out.size(); ++i) {
      if (out[i] < '0' || out[i] > '9') {
        digits = false;
        break;
      }
    }
    if (digits) out.resize(first);
  }
  if (!out.empty() && out.back() == '.') out.pop_back();
  return !out.empty();
}

sv default_path(sv uri, std::string& storage) {
  if (uri.empty() || uri.front() != '/') {
    storage = "/";
    return storage;
  }
  const auto second = uri.find('/', 1);
  if (second == sv::npos) {
    storage = "/";
    return storage;
  }
  const auto last = uri.rfind('/');
  if (last == sv::npos || last == 0) {
    storage = "/";
    return storage;
  }
  storage.assign(uri.data(), last);
  return storage;
}

bool path_matches(sv req, sv cookie) {
  if (req.empty() || req.front() != '/') req = "/";
  if (cookie.empty()) cookie = "/";
  if (req == cookie) return true;
  if (req.size() >= cookie.size() && req.substr(0, cookie.size()) == cookie) {
    if (!cookie.empty() && cookie.back() == '/') return true;
    if (req.size() > cookie.size() && req[cookie.size()] == '/') return true;
  }
  return false;
}

bool starts_with(sv s, sv prefix) {
  return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ieq(sv text, const char* lit) {
  const std::size_t n = std::char_traits<char>::length(lit);
  if (text.size() != n) return false;
  for (std::size_t i = 0; i < n; ++i) {
    unsigned char c = static_cast<unsigned char>(text[i]);
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
    if (c != static_cast<unsigned char>(lit[i])) return false;
  }
  return true;
}

std::uint32_t mix_hash(std::uint32_t h, sv text) {
  h ^= static_cast<std::uint32_t>(text.size()) + 0x9e3779b9u;
  for (unsigned char c : text) h = (h ^ c) * 16777619u;
  return h;
}

std::uint32_t key_hash(bool host_only, sv domain, sv path, sv name) {
  std::uint32_t h = host_only ? 0x811c9dc5u : 0x01000193u;
  h = mix_hash(h, name);
  h = mix_hash(h, domain);
  h = mix_hash(h, path);
  return h;
}

bool canonical_into(sv raw, char* buf, std::uint32_t cap, std::uint32_t* out_len) {
  raw = trim_sv(raw);
  if (raw.empty() || raw.size() >= cap) return false;
  if (raw.front() == '[') {
    const auto close = raw.find(']');
    if (close == sv::npos || close < 2) return false;
    raw = raw.substr(1, close - 1);
    if (raw.empty() || raw.size() >= cap) return false;
  }
  for (std::size_t i = 0; i < raw.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
    buf[i] = static_cast<char>(c);
  }
  std::uint32_t n = static_cast<std::uint32_t>(raw.size());
  std::uint32_t first = n;
  std::uint32_t count = 0;
  for (std::uint32_t i = 0; i < n; ++i) {
    if (buf[i] == ':') {
      if (count == 0) first = i;
      ++count;
    }
  }
  if (count == 1 && first + 1 < n) {
    bool digits = true;
    for (std::uint32_t i = first + 1; i < n; ++i) {
      if (buf[i] < '0' || buf[i] > '9') digits = false;
    }
    if (digits) n = first;
  }
  if (n > 0 && buf[n - 1] == '.') --n;
  *out_len = n;
  return n > 0;
}

bool parse_max_age(sv text, double& secs) {
  if (text.empty()) return false;
  bool neg = false;
  if (text.front() == '-') {
    neg = true;
    text.remove_prefix(1);
    if (text.empty()) return false;
  }
  double value = 0;
  for (unsigned char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10.0 + static_cast<double>(c - '0');
  }
  secs = neg ? -value : value;
  return true;
}

void append_bytes(std::vector<std::uint8_t>& out, const void* data, std::size_t n) {
  const auto* p = static_cast<const std::uint8_t*>(data);
  out.insert(out.end(), p, p + n);
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t v) { append_bytes(out, &v, 4); }

void append_f64(std::vector<std::uint8_t>& out, double v) { append_bytes(out, &v, 8); }

std::uint8_t* alloc_copy(const std::uint8_t* data, std::uint32_t len) {
  if (len == 0) return nullptr;
  auto* p = static_cast<std::uint8_t*>(std::malloc(len));
  if (!p) return nullptr;
  std::memcpy(p, data, len);
  return p;
}

}  // namespace

struct Jar {
  std::uint32_t max_cookies = 3000;
  std::uint32_t seq = 0;
  int dirty = 0;
  std::vector<char> arena;
  std::vector<Cookie> cookies;
  std::vector<Hit> index;
  std::vector<std::int32_t> slots;
  std::vector<std::uint32_t> scratch;

  explicit Jar(std::uint32_t max_in) : max_cookies(max_in == 0 ? 3000 : max_in) { arena.reserve(8192); }

  sv view(std::uint32_t off, std::uint32_t len) const {
    if (len == 0) return {};
    return sv(arena.data() + off, len);
  }

  std::uint32_t intern(sv s) {
    const auto off = static_cast<std::uint32_t>(arena.size());
    arena.insert(arena.end(), s.begin(), s.end());
    return off;
  }

  void prune(double now_ms) {
    std::size_t w = 0;
    for (std::size_t i = 0; i < cookies.size(); ++i) {
      const Cookie& c = cookies[i];
      if ((c.flags & kHasExpiry) && c.expires_at <= now_ms) continue;
      if (w != i) cookies[w] = c;
      ++w;
    }
    if (w != cookies.size()) {
      cookies.resize(w);
      dirty = 1;
      reindex();
    }
  }

  void slot_put(std::uint32_t hash, std::uint32_t cookie_index) {
    const auto mask = static_cast<std::uint32_t>(slots.size() - 1);
    std::uint32_t slot = hash & mask;
    while (slots[slot] != 0) slot = (slot + 1) & mask;
    slots[slot] = static_cast<std::int32_t>(cookie_index) + 1;
  }

  void reindex() {
    index.clear();
    index.reserve(cookies.size());
    std::size_t cap = 8;
    const std::size_t need = cookies.size() * 2 + 1;
    while (cap < need) cap <<= 1;
    slots.assign(cap, 0);
    for (std::uint32_t i = 0; i < cookies.size(); ++i) {
      index.push_back(Hit{cookies[i].hash, i});
      slot_put(cookies[i].hash, i);
    }
  }

  int find_key(bool host_only, sv domain, sv path, sv name, std::uint32_t hash) const {
    if (slots.empty()) return -1;
    const auto mask = static_cast<std::uint32_t>(slots.size() - 1);
    std::uint32_t slot = hash & mask;
    for (std::size_t n = 0; n < slots.size(); ++n) {
      const std::int32_t id = slots[slot];
      if (id == 0) return -1;
      const Cookie& c = cookies[static_cast<std::size_t>(id - 1)];
      if (c.hash == hash) {
        const bool c_host = (c.flags & kHostOnly) != 0;
        if (c_host == host_only && c.name_len == name.size() && c.domain_len == domain.size() && c.path_len == path.size() &&
            eq_sv(view(c.name_off, c.name_len), name) && eq_sv(view(c.domain_off, c.domain_len), domain) &&
            eq_sv(view(c.path_off, c.path_len), path)) {
          return id - 1;
        }
      }
      slot = (slot + 1) & mask;
    }
    return -1;
  }

  bool selected(const Cookie& c, sv host, sv path, bool secure, bool include_http_only) const {
    if (c.flags & kHostOnly) {
      if (!eq_sv(view(c.domain_off, c.domain_len), host)) return false;
    } else if (!domain_matches(host, view(c.domain_off, c.domain_len))) {
      return false;
    }
    if ((c.flags & kSecure) && !secure) return false;
    if (!include_http_only && (c.flags & kHttpOnly)) return false;
    if (!path_matches(path, view(c.path_off, c.path_len))) return false;
    return true;
  }

  void collect(sv host, sv path, bool secure, bool include_http_only) {
    scratch.clear();
    scratch.reserve(cookies.size());
    for (std::uint32_t i = 0; i < cookies.size(); ++i) {
      if (selected(cookies[i], host, path, secure, include_http_only)) scratch.push_back(i);
    }
    std::sort(scratch.begin(), scratch.end(), [&](std::uint32_t a, std::uint32_t b) {
      const Cookie& ca = cookies[a];
      const Cookie& cb = cookies[b];
      if (ca.path_len != cb.path_len) return ca.path_len > cb.path_len;
      if (ca.created != cb.created) return ca.created < cb.created;
      return ca.order < cb.order;
    });
  }

  void write_cookie(std::vector<std::uint8_t>& out, const Cookie& c) const {
    append_u32(out, c.flags);
    append_f64(out, c.expires_at);
    append_f64(out, c.created);
    append_u32(out, c.name_len);
    append_u32(out, c.value_len);
    append_u32(out, c.domain_len);
    append_u32(out, c.path_len);
    append_bytes(out, arena.data() + c.name_off, c.name_len);
    append_bytes(out, arena.data() + c.value_off, c.value_len);
    append_bytes(out, arena.data() + c.domain_off, c.domain_len);
    append_bytes(out, arena.data() + c.path_off, c.path_len);
  }

  int accept_parsed(sv name,
                    sv value,
                    sv domain,
                    sv path,
                    std::uint32_t flags,
                    double expires_at,
                    double now_ms,
                    bool keep_identity,
                    double created,
                    std::uint32_t order) {
    const bool host_only = (flags & kHostOnly) != 0;
    const std::uint32_t hash = key_hash(host_only, domain, path, name);
    const int existing = find_key(host_only, domain, path, name, hash);
    if ((flags & kHasExpiry) && expires_at <= now_ms) {
      if (existing >= 0) {
        cookies.erase(cookies.begin() + static_cast<std::size_t>(existing));
        reindex();
        dirty = 1;
      }
      return 1;
    }
    Cookie cookie;
    cookie.name_off = intern(name);
    cookie.name_len = static_cast<std::uint32_t>(name.size());
    cookie.value_off = intern(value);
    cookie.value_len = static_cast<std::uint32_t>(value.size());
    cookie.domain_off = intern(domain);
    cookie.domain_len = static_cast<std::uint32_t>(domain.size());
    cookie.path_off = intern(path);
    cookie.path_len = static_cast<std::uint32_t>(path.size());
    cookie.flags = flags;
    cookie.hash = hash;
    cookie.expires_at = expires_at;
    if (existing >= 0) {
      if (!keep_identity) {
        cookie.created = cookies[static_cast<std::size_t>(existing)].created;
        cookie.order = cookies[static_cast<std::size_t>(existing)].order;
      } else {
        cookie.created = created;
        cookie.order = order;
      }
      cookies[static_cast<std::size_t>(existing)] = cookie;
    } else {
      if (cookies.size() >= max_cookies) {
        prune(now_ms);
        if (cookies.size() >= max_cookies && !cookies.empty()) {
          cookies.erase(cookies.begin());
          reindex();
        }
      }
      cookie.created = keep_identity ? created : now_ms;
      cookie.order = keep_identity ? order : ++seq;
      index.push_back(Hit{hash, static_cast<std::uint32_t>(cookies.size())});
      cookies.push_back(cookie);
      if (slots.size() < cookies.size() * 2) reindex();
      else slot_put(hash, static_cast<std::uint32_t>(cookies.size() - 1));
    }
    dirty = 1;
    return 1;
  }

  int set_one(sv host, sv req_path, bool req_secure, sv header, double now_ms) {
    header = trim_sv(header);
    if (header.empty() || host.empty()) return 0;
    const auto semi = header.find(';');
    const sv first = semi == sv::npos ? header : header.substr(0, semi);
    const auto eq = first.find('=');
    if (eq == sv::npos || eq == 0) return 0;
    const sv name = trim_sv(first.substr(0, eq));
    const sv value = trim_sv(first.substr(eq + 1));
    if (name.empty() || has_ctl(name) || has_ctl(value)) return 0;

    sv domain_attr;
    sv path_attr;
    double expires_at = 0;
    bool has_max_age = false;
    bool has_expires = false;
    bool secure = false;
    bool http_only = false;
    std::uint32_t same = 0;
    std::string domain_storage;
    std::string path_storage;

    sv rest = semi == sv::npos ? sv{} : header.substr(semi + 1);
    while (!rest.empty()) {
      const auto next = rest.find(';');
      sv part = trim_sv(next == sv::npos ? rest : rest.substr(0, next));
      rest = next == sv::npos ? sv{} : rest.substr(next + 1);
      if (part.empty()) continue;
      const auto aeq = part.find('=');
      sv attr_name = trim_sv(aeq == sv::npos ? part : part.substr(0, aeq));
      sv attr_val = aeq == sv::npos ? sv{} : trim_sv(part.substr(aeq + 1));
      if (ieq(attr_name, "domain")) {
        if (!attr_val.empty()) {
          if (attr_val.front() == '.') attr_val.remove_prefix(1);
          domain_attr = attr_val;
        }
      } else if (ieq(attr_name, "path")) {
        if (!attr_val.empty() && attr_val.front() == '/') path_attr = attr_val;
      } else if (ieq(attr_name, "max-age")) {
        double secs = 0;
        if (parse_max_age(attr_val, secs)) {
          has_max_age = true;
          has_expires = true;
          expires_at = secs <= 0 ? 0 : now_ms + secs * 1000.0;
        }
      } else if (ieq(attr_name, "expires")) {
        if (!has_max_age && !attr_val.empty()) {
          const double parsed = wh_date_parse(reinterpret_cast<const std::uint8_t*>(attr_val.data()),
                                              static_cast<std::uint32_t>(attr_val.size()));
          if (!std::isnan(parsed)) {
            has_expires = true;
            expires_at = parsed;
          }
        }
      } else if (ieq(attr_name, "secure")) {
        secure = true;
      } else if (ieq(attr_name, "httponly")) {
        http_only = true;
      } else if (ieq(attr_name, "samesite")) {
        if (ieq(attr_val, "strict")) same = 1;
        else if (ieq(attr_val, "none")) same = 2;
        else if (ieq(attr_val, "lax")) same = 0;
      }
    }

    if (starts_with(name, "__Secure-")) {
      if (!secure || !req_secure) return 0;
    }
    if (starts_with(name, "__Host-")) {
      if (!secure || !req_secure || !domain_attr.empty() || path_attr != "/") return 0;
    }

    sv domain = host;
    bool host_only = true;
    char canon_buf[512];
    std::uint32_t canon_len = 0;
    if (!domain_attr.empty()) {
      sv canon;
      if (!canonical_into(domain_attr, canon_buf, sizeof(canon_buf), &canon_len)) {
        if (!canonical_host(domain_attr, domain_storage) || domain_storage != std::string(host)) return 0;
        canon = domain_storage;
      } else {
        canon = sv(canon_buf, canon_len);
      }
      if (canon.empty() || is_ip(canon)) {
        if (canon != host) return 0;
      }
      if (!domain_matches(host, canon)) return 0;
      if (canon.find('.') == sv::npos && host.find('.') != sv::npos) return 0;
      host_only = false;
      domain = canon;
    }

    sv path;
    char path_buf[1024];
    if (!path_attr.empty()) {
      path = path_attr;
    } else if (req_path.empty() || req_path.front() != '/' || req_path.find('/', 1) == sv::npos || req_path.rfind('/') == 0) {
      path_buf[0] = '/';
      path = sv(path_buf, 1);
    } else {
      const auto last = req_path.rfind('/');
      if (last >= sizeof(path_buf)) {
        path = default_path(req_path, path_storage);
      } else {
        std::memcpy(path_buf, req_path.data(), last);
        path = sv(path_buf, last);
      }
    }

    std::uint32_t flags = (host_only ? kHostOnly : 0) | (secure ? kSecure : 0) | (http_only ? kHttpOnly : 0) |
                          (has_expires ? kHasExpiry : 0) | (same << kSameShift);
    return accept_parsed(name, value, domain, path, flags, expires_at, now_ms, false, 0, 0);
  }
};

Jar* jar_create(std::uint32_t max_cookies) { return new Jar(max_cookies); }

void jar_free(Jar* jar) { delete jar; }

void jar_clear(Jar* jar) {
  if (!jar) return;
  jar->cookies.clear();
  jar->arena.clear();
  jar->index.clear();
  jar->slots.clear();
  jar->dirty = 1;
}

int jar_set_many(Jar* jar,
                 const std::uint8_t* host,
                 std::uint32_t host_len,
                 const std::uint8_t* path,
                 std::uint32_t path_len,
                 int secure,
                 const std::uint8_t* blob,
                 std::uint32_t blob_len,
                 double now_ms) {
  if (!jar || !blob || blob_len < 4) return 0;
  std::uint32_t count = 0;
  std::memcpy(&count, blob, 4);
  std::uint32_t off = 4;
  const sv host_sv(host && host_len ? reinterpret_cast<const char*>(host) : "", host && host_len ? host_len : 0);
  const sv path_sv(path && path_len ? reinterpret_cast<const char*>(path) : "/", path && path_len ? path_len : 0);
  int accepted = 0;
  for (std::uint32_t i = 0; i < count; ++i) {
    if (off + 4 > blob_len) return -1;
    std::uint32_t len = 0;
    std::memcpy(&len, blob + off, 4);
    off += 4;
    if (len > blob_len - off) return -1;
    const sv header(reinterpret_cast<const char*>(blob + off), len);
    off += len;
    accepted += jar->set_one(host_sv, path_sv, secure != 0, header, now_ms);
  }
  return accepted;
}

int jar_consume_dirty(Jar* jar) {
  if (!jar) return 0;
  const int d = jar->dirty;
  jar->dirty = 0;
  return d;
}

int jar_header(Jar* jar,
               const std::uint8_t* host,
               std::uint32_t host_len,
               const std::uint8_t* path,
               std::uint32_t path_len,
               int secure,
               double now_ms,
               int include_http_only,
               std::uint8_t** out_ptr,
               std::uint32_t* out_len) {
  if (!jar || !out_ptr || !out_len) return -1;
  jar->prune(now_ms);
  const sv host_sv(host && host_len ? reinterpret_cast<const char*>(host) : "", host && host_len ? host_len : 0);
  const sv path_sv(path && path_len ? reinterpret_cast<const char*>(path) : "/", path && path_len ? path_len : 0);
  jar->collect(host_sv, path_sv, secure != 0, include_http_only != 0);
  std::uint32_t bytes = 0;
  for (std::uint32_t index : jar->scratch) {
    const Cookie& c = jar->cookies[index];
    bytes += c.name_len + c.value_len + 3;
  }
  if (!jar->scratch.empty() && bytes >= 2) bytes -= 2;
  auto* out = bytes ? static_cast<std::uint8_t*>(std::malloc(bytes)) : nullptr;
  std::uint32_t w = 0;
  for (std::size_t n = 0; n < jar->scratch.size(); ++n) {
    const Cookie& c = jar->cookies[jar->scratch[n]];
    if (n) {
      out[w++] = ';';
      out[w++] = ' ';
    }
    std::memcpy(out + w, jar->arena.data() + c.name_off, c.name_len);
    w += c.name_len;
    out[w++] = '=';
    std::memcpy(out + w, jar->arena.data() + c.value_off, c.value_len);
    w += c.value_len;
  }
  *out_ptr = out;
  *out_len = w;
  return 0;
}

int jar_match(Jar* jar,
              const std::uint8_t* host,
              std::uint32_t host_len,
              const std::uint8_t* path,
              std::uint32_t path_len,
              int secure,
              double now_ms,
              int include_http_only,
              std::uint8_t** out_ptr,
              std::uint32_t* out_len) {
  if (!jar || !out_ptr || !out_len) return -1;
  jar->prune(now_ms);
  jar->collect(sv(host && host_len ? reinterpret_cast<const char*>(host) : "", host && host_len ? host_len : 0),
               sv(path && path_len ? reinterpret_cast<const char*>(path) : "/", path && path_len ? path_len : 0),
               secure != 0,
               include_http_only != 0);
  std::vector<std::uint8_t> buf;
  buf.reserve(16 + jar->scratch.size() * 48);
  append_u32(buf, static_cast<std::uint32_t>(jar->scratch.size()));
  for (std::uint32_t index : jar->scratch) jar->write_cookie(buf, jar->cookies[index]);
  *out_ptr = alloc_copy(buf.data(), static_cast<std::uint32_t>(buf.size()));
  *out_len = static_cast<std::uint32_t>(buf.size());
  if (buf.empty()) {
    *out_ptr = nullptr;
    *out_len = 0;
  }
  return 0;
}

int jar_dump(Jar* jar, double now_ms, std::uint8_t** out_ptr, std::uint32_t* out_len) {
  if (!jar || !out_ptr || !out_len) return -1;
  std::vector<std::uint8_t> buf;
  buf.reserve(16 + jar->cookies.size() * 48);
  append_u32(buf, 0);
  std::uint32_t count = 0;
  for (const Cookie& c : jar->cookies) {
    if ((c.flags & kHasExpiry) && c.expires_at <= now_ms) continue;
    jar->write_cookie(buf, c);
    ++count;
  }
  std::memcpy(buf.data(), &count, 4);
  *out_ptr = alloc_copy(buf.data(), static_cast<std::uint32_t>(buf.size()));
  *out_len = static_cast<std::uint32_t>(buf.size());
  return 0;
}

std::uint32_t jar_size(const Jar* jar) { return jar ? static_cast<std::uint32_t>(jar->cookies.size()) : 0; }

void jar_load(Jar* jar,
              const std::uint8_t* name,
              std::uint32_t name_len,
              const std::uint8_t* value,
              std::uint32_t value_len,
              const std::uint8_t* domain,
              std::uint32_t domain_len,
              const std::uint8_t* path,
              std::uint32_t path_len,
              const std::uint8_t* same_site,
              std::uint32_t same_len,
              std::uint32_t flags,
              double expires_at,
              double creation_time) {
  if (!jar || !name || name_len == 0 || !domain || domain_len == 0) return;
  std::uint32_t same = 0;
  sv site(reinterpret_cast<const char*>(same_site ? same_site : reinterpret_cast<const std::uint8_t*>("")), same_site ? same_len : 0);
  std::string lower;
  lower.reserve(site.size());
  for (unsigned char c : site) {
    lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c));
  }
  if (lower == "strict") same = 1;
  else if (lower == "none") same = 2;
  else same = 0;
  std::uint32_t stored = flags & (kHostOnly | kSecure | kHttpOnly | kHasExpiry);
  stored |= same << kSameShift;
  jar->accept_parsed(sv(reinterpret_cast<const char*>(name), name_len),
                     sv(reinterpret_cast<const char*>(value ? value : reinterpret_cast<const std::uint8_t*>("")), value_len),
                     sv(reinterpret_cast<const char*>(domain), domain_len),
                     sv(reinterpret_cast<const char*>(path ? path : reinterpret_cast<const std::uint8_t*>("/")), path ? path_len : 1),
                     stored,
                     expires_at,
                     -1.0e300,
                     true,
                     creation_time,
                     ++jar->seq);
  jar->dirty = 0;
}

}  // namespace wormhole::wasm_proto
