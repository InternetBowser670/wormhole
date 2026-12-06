#include "jar.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::jar {
namespace {

using clock_type = std::chrono::system_clock;
using time_point = clock_type::time_point;

std::string_view trim_wsp(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

char ascii_lower_char(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool ascii_ieq(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (ascii_lower_char(a[i]) != ascii_lower_char(b[i])) return false;
  }
  return true;
}

std::string ascii_lower(std::string_view s) {
  std::string out(s.size(), '\0');
  for (std::size_t i = 0; i < s.size(); ++i) {
    out[i] = ascii_lower_char(s[i]);
  }
  return out;
}

bool is_ipv4(std::string_view host) {
  int parts = 0;
  std::size_t i = 0;
  if (host.empty()) {
    return false;
  }
  while (i < host.size()) {
    if (host[i] < '0' || host[i] > '9') {
      return false;
    }
    int value = 0;
    int digits = 0;
    while (i < host.size() && host[i] >= '0' && host[i] <= '9') {
      value = value * 10 + (host[i] - '0');
      ++digits;
      ++i;
      if (digits > 3 || value > 255) {
        return false;
      }
    }
    if (digits == 0) {
      return false;
    }
    ++parts;
    if (i == host.size()) {
      break;
    }
    if (host[i] != '.') {
      return false;
    }
    ++i;
    if (i == host.size()) {
      return false;
    }
  }
  return parts == 4;
}

// Any colon means this is not a DNS name that can suffix-match (IPv6, or junk).
bool is_ip_address(std::string_view host) {
  if (host.find(':') != std::string_view::npos) {
    return true;
  }
  return is_ipv4(host);
}

// Host as stored and compared. Brackets and a trailing :port are not part of the name.
std::string canonical_host(std::string_view host) {
  host = trim_wsp(host);
  if (!host.empty() && host.back() == '\r') {
    host.remove_suffix(1);
  }
  if (host.empty()) {
    return {};
  }
  if (host.front() == '[') {
    const auto bracket = host.find(']');
    if (bracket == std::string_view::npos || bracket < 2) {
      return {};
    }
    host = host.substr(1, bracket - 1);
  }
  std::string out = ascii_lower(host);
  const auto first_colon = out.find(':');
  if (first_colon != std::string::npos && first_colon == out.rfind(':')) {
    bool port = first_colon + 1 < out.size();
    for (std::size_t i = first_colon + 1; port && i < out.size(); ++i) {
      if (out[i] < '0' || out[i] > '9') {
        port = false;
      }
    }
    if (port) {
      out.resize(first_colon);
    }
  }
  if (!out.empty() && out.back() == '.') {
    out.pop_back();
  }
  return out;
}

// RFC 6265 section 5.1.3. `host` domain-matches `domain`.
bool domain_matches(std::string_view host, std::string_view domain) {
  if (domain.empty()) {
    return false;
  }
  if (host == domain) {
    return true;
  }
  if (is_ip_address(host) || host.size() <= domain.size()) {
    return false;
  }
  if (host.substr(host.size() - domain.size()) != domain) {
    return false;
  }
  return host[host.size() - domain.size() - 1] == '.';
}

// RFC 6265 section 5.1.4. store() has no request-uri, so callers pass an empty
// uri-path and the default directory is "/".
std::string default_path(std::string_view uri_path) {
  if (uri_path.empty() || uri_path.front() != '/') {
    return "/";
  }
  if (uri_path.find('/', 1) == std::string_view::npos) {
    return "/";
  }
  const auto slash = uri_path.rfind('/');
  if (slash == 0) {
    return "/";
  }
  return std::string{uri_path.substr(0, slash)};
}

bool path_matches(std::string_view request_path, std::string_view cookie_path) {
  if (cookie_path.empty()) {
    return false;
  }
  if (request_path == cookie_path) {
    return true;
  }
  if (request_path.size() <= cookie_path.size()) {
    return false;
  }
  if (request_path.compare(0, cookie_path.size(), cookie_path) != 0) {
    return false;
  }
  if (cookie_path.back() == '/') {
    return true;
  }
  return request_path[cookie_path.size()] == '/';
}

bool is_delimiter(unsigned char c) {
  return c == 0x09 || (c >= 0x20 && c <= 0x2F) || (c >= 0x3B && c <= 0x40) ||
         (c >= 0x5B && c <= 0x60) || (c >= 0x7B && c <= 0x7E);
}

bool parse_hms(std::string_view tok, int& hour, int& minute, int& second) {
  auto field = [&](std::size_t& i, int& out) -> bool {
    if (i >= tok.size() || tok[i] < '0' || tok[i] > '9') {
      return false;
    }
    int value = tok[i] - '0';
    ++i;
    if (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') {
      value = value * 10 + (tok[i] - '0');
      ++i;
    }
    if (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') {
      return false;
    }
    out = value;
    return true;
  };
  std::size_t i = 0;
  int h = 0;
  int m = 0;
  int s = 0;
  if (!field(i, h) || i >= tok.size() || tok[i] != ':') {
    return false;
  }
  ++i;
  if (!field(i, m) || i >= tok.size() || tok[i] != ':') {
    return false;
  }
  ++i;
  if (!field(i, s)) {
    return false;
  }
  hour = h;
  minute = m;
  second = s;
  return true;
}

bool parse_day(std::string_view tok, int& day) {
  if (tok.empty() || tok[0] < '0' || tok[0] > '9') {
    return false;
  }
  int value = tok[0] - '0';
  std::size_t i = 1;
  if (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') {
    value = value * 10 + (tok[i] - '0');
    ++i;
  }
  if (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') {
    return false;
  }
  day = value;
  return true;
}

bool parse_month(std::string_view tok, int& month) {
  if (tok.size() < 3) {
    return false;
  }
  char name[3] = {ascii_lower_char(tok[0]), ascii_lower_char(tok[1]), ascii_lower_char(tok[2])};
  static constexpr const char* kMonths[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                            "jul", "aug", "sep", "oct", "nov", "dec"};
  for (int i = 0; i < 12; ++i) {
    if (name[0] == kMonths[i][0] && name[1] == kMonths[i][1] && name[2] == kMonths[i][2]) {
      month = i + 1;
      return true;
    }
  }
  return false;
}

bool parse_year(std::string_view tok, int& year) {
  if (tok.size() < 2 || tok[0] < '0' || tok[0] > '9') {
    return false;
  }
  int value = 0;
  std::size_t i = 0;
  for (; i < tok.size() && i < 4; ++i) {
    if (tok[i] < '0' || tok[i] > '9') {
      break;
    }
    value = value * 10 + (tok[i] - '0');
  }
  if (i < 2) {
    return false;
  }
  if (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') {
    return false;
  }
  year = value;
  return true;
}

int days_in_month(int year, int month) {
  static constexpr int kDays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) {
    return 29;
  }
  if (month < 1 || month > 12) {
    return 0;
  }
  return kDays[month];
}

// Howard Hinnant, days since 1970-01-01.
std::int64_t days_from_civil(int year, unsigned month, unsigned day) {
  year -= month <= 2;
  const int era = (year >= 0 ? year : year - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(year - era * 400);
  const unsigned doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return static_cast<std::int64_t>(era) * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

// RFC 6265 section 5.1.1.
std::optional<time_point> parse_cookie_date(std::string_view text) {
  bool found_time = false;
  bool found_day = false;
  bool found_month = false;
  bool found_year = false;
  int hour = 0;
  int minute = 0;
  int second = 0;
  int day = 0;
  int month = 0;
  int year = 0;

  std::size_t i = 0;
  while (i < text.size()) {
    if (is_delimiter(static_cast<unsigned char>(text[i]))) {
      ++i;
      continue;
    }
    std::size_t j = i;
    while (j < text.size() && !is_delimiter(static_cast<unsigned char>(text[j]))) {
      ++j;
    }
    const std::string_view tok = text.substr(i, j - i);
    i = j;

    int h = 0;
    int m = 0;
    int s = 0;
    if (!found_time && parse_hms(tok, h, m, s)) {
      found_time = true;
      hour = h;
      minute = m;
      second = s;
      continue;
    }
    int d = 0;
    if (!found_day && parse_day(tok, d)) {
      found_day = true;
      day = d;
      continue;
    }
    int mo = 0;
    if (!found_month && parse_month(tok, mo)) {
      found_month = true;
      month = mo;
      continue;
    }
    int y = 0;
    if (!found_year && parse_year(tok, y)) {
      found_year = true;
      year = y;
      continue;
    }
  }

  if (found_year) {
    if (year >= 70 && year <= 99) {
      year += 1900;
    } else if (year >= 0 && year <= 69) {
      year += 2000;
    }
  }
  if (!found_time || !found_day || !found_month || !found_year || day < 1 || day > 31 || year < 1601 ||
      hour > 23 || minute > 59 || second > 59 || day > days_in_month(year, month)) {
    return std::nullopt;
  }
  const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
  const std::int64_t secs = days * 86400 + static_cast<std::int64_t>(hour) * 3600 +
                            static_cast<std::int64_t>(minute) * 60 + second;
  return time_point{std::chrono::seconds{secs}};
}

std::optional<std::int64_t> parse_max_age(std::string_view value) {
  if (value.empty()) {
    return std::nullopt;
  }
  std::size_t i = 0;
  int sign = 1;
  if (value[0] == '-') {
    sign = -1;
    i = 1;
  } else if (value[0] < '0' || value[0] > '9') {
    return std::nullopt;
  }
  if (i >= value.size()) {
    return std::nullopt;
  }
  std::int64_t number = 0;
  for (; i < value.size(); ++i) {
    if (value[i] < '0' || value[i] > '9') {
      return std::nullopt;
    }
    const int digit = value[i] - '0';
    if (number > (std::numeric_limits<std::int64_t>::max() - digit) / 10) {
      return std::nullopt;
    }
    number = number * 10 + digit;
  }
  if (sign < 0) {
    return -number;
  }
  return number;
}

time_point expiry_from_delta(time_point now, std::int64_t delta) {
  if (delta <= 0) {
    return time_point::min();
  }
  const auto room = time_point::max() - now;
  if (room < std::chrono::seconds{delta}) {
    return time_point::max();
  }
  return now + std::chrono::seconds{delta};
}

struct ParsedUrl {
  bool secure = false;
  std::string_view host;
  std::string_view path;
  std::string host_storage;
};

bool parse_url(std::string_view url, char* host_buf, std::size_t host_cap, ParsedUrl& out) {
  url = trim_wsp(url);
  const auto scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos || scheme_end == 0) {
    return false;
  }
  const std::string_view scheme = url.substr(0, scheme_end);
  if (ascii_ieq(scheme, "https")) {
    out.secure = true;
  } else if (ascii_ieq(scheme, "http")) {
    out.secure = false;
  } else {
    return false;
  }
  url.remove_prefix(scheme_end + 3);

  std::size_t auth_end = 0;
  while (auth_end < url.size() && url[auth_end] != '/' && url[auth_end] != '?' && url[auth_end] != '#') {
    ++auth_end;
  }
  std::string_view authority = url.substr(0, auth_end);
  url.remove_prefix(auth_end);
  if (authority.empty()) {
    return false;
  }
  const auto at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority = authority.substr(at + 1);
    if (authority.empty()) {
      return false;
    }
  }

  std::string_view raw_host;
  if (authority.front() == '[') {
    const auto bracket = authority.find(']');
    if (bracket == std::string_view::npos || bracket < 2) {
      return false;
    }
    if (bracket + 1 < authority.size() && authority[bracket + 1] != ':') {
      return false;
    }
    raw_host = authority.substr(1, bracket - 1);
  } else {
    const auto colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      if (colon == 0) {
        return false;
      }
      bool port = colon + 1 < authority.size();
      for (std::size_t i = colon + 1; port && i < authority.size(); ++i) {
        if (authority[i] < '0' || authority[i] > '9') {
          port = false;
        }
      }
      if (!port) {
        return false;
      }
      authority = authority.substr(0, colon);
    }
    raw_host = authority;
  }
  if (!raw_host.empty() && raw_host.back() == '.') {
    raw_host.remove_suffix(1);
  }
  if (raw_host.empty()) {
    return false;
  }

  bool has_upper = false;
  for (char ch : raw_host) {
    if (ch >= 'A' && ch <= 'Z') {
      has_upper = true;
      break;
    }
  }
  if (!has_upper) {
    out.host = raw_host;
  } else if (raw_host.size() <= host_cap) {
    for (std::size_t i = 0; i < raw_host.size(); ++i) {
      host_buf[i] = ascii_lower_char(raw_host[i]);
    }
    out.host = std::string_view(host_buf, raw_host.size());
  } else {
    out.host_storage = ascii_lower(raw_host);
    out.host = out.host_storage;
  }

  out.path = "/";
  if (!url.empty() && url.front() == '/') {
    const auto cut = url.find_first_of("?#");
    const std::string_view p = cut == std::string_view::npos ? url : url.substr(0, cut);
    if (!p.empty()) {
      out.path = p;
    }
  }
  return true;
}

struct ParsedCookie {
  std::string name;
  std::string value;
  bool saw_max_age = false;
  time_point max_age_expiry{};
  bool saw_expires = false;
  time_point expires_expiry{};
  bool saw_domain = false;
  std::string domain;
  bool saw_path = false;
  std::string path;
  bool secure = false;
};

std::optional<ParsedCookie> parse_set_cookie(std::string_view line, time_point now) {
  if (!line.empty() && line.back() == '\r') {
    line.remove_suffix(1);
  }
  std::string_view nvp;
  std::string_view rest;
  const auto semi = line.find(';');
  if (semi == std::string_view::npos) {
    nvp = line;
  } else {
    nvp = line.substr(0, semi);
    rest = line.substr(semi);
  }
  const auto eq = nvp.find('=');
  if (eq == std::string_view::npos) {
    return std::nullopt;
  }
  ParsedCookie parsed;
  parsed.name.assign(trim_wsp(nvp.substr(0, eq)));
  parsed.value.assign(trim_wsp(nvp.substr(eq + 1)));
  if (parsed.name.empty()) {
    return std::nullopt;
  }

  while (!rest.empty()) {
    rest.remove_prefix(1);
    const auto next = rest.find(';');
    const std::string_view av = next == std::string_view::npos ? rest : rest.substr(0, next);
    rest = next == std::string_view::npos ? std::string_view{} : rest.substr(next);
    std::string_view attribute_name;
    std::string_view attribute_value;
    const auto attribute_eq = av.find('=');
    if (attribute_eq == std::string_view::npos) {
      attribute_name = trim_wsp(av);
    } else {
      attribute_name = trim_wsp(av.substr(0, attribute_eq));
      attribute_value = trim_wsp(av.substr(attribute_eq + 1));
    }
    if (attribute_name.empty()) {
      continue;
    }

    if (ascii_ieq(attribute_name, "max-age")) {
      const auto delta = parse_max_age(attribute_value);
      if (!delta) {
        continue;
      }
      parsed.saw_max_age = true;
      parsed.max_age_expiry = expiry_from_delta(now, *delta);
    } else if (ascii_ieq(attribute_name, "expires")) {
      const auto when = parse_cookie_date(attribute_value);
      if (!when) {
        continue;
      }
      parsed.saw_expires = true;
      parsed.expires_expiry = *when;
    } else if (ascii_ieq(attribute_name, "domain")) {
      if (attribute_value.empty()) {
        continue;
      }
      if (attribute_value.front() == '.') {
        attribute_value.remove_prefix(1);
      }
      // Domain=. leaves an empty domain-attribute, which is host-only.
      if (attribute_value.empty()) {
        parsed.saw_domain = false;
        parsed.domain.clear();
        continue;
      }
      parsed.saw_domain = true;
      parsed.domain = ascii_lower(attribute_value);
    } else if (ascii_ieq(attribute_name, "path")) {
      parsed.saw_path = true;
      if (attribute_value.empty() || attribute_value.front() != '/') {
        parsed.path = "/";
      } else {
        parsed.path.assign(attribute_value);
      }
    } else if (ascii_ieq(attribute_name, "secure")) {
      parsed.secure = true;
    }
  }
  if (!parsed.saw_path) {
    parsed.path = default_path("");
  }
  return parsed;
}

bool parse_i64(std::string_view text, std::int64_t& out) {
  if (text.empty()) {
    return false;
  }
  std::size_t i = 0;
  int sign = 1;
  if (text[0] == '-') {
    sign = -1;
    i = 1;
  }
  if (i >= text.size()) {
    return false;
  }
  std::uint64_t number = 0;
  for (; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    const std::uint64_t digit = static_cast<std::uint64_t>(text[i] - '0');
    if (number > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      return false;
    }
    number = number * 10 + digit;
  }
  if (sign < 0) {
    const std::uint64_t limit = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1;
    if (number > limit) {
      return false;
    }
    if (number == limit) {
      out = std::numeric_limits<std::int64_t>::min();
      return true;
    }
    out = -static_cast<std::int64_t>(number);
    return true;
  }
  if (number > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    return false;
  }
  out = static_cast<std::int64_t>(number);
  return true;
}

std::int64_t to_ns_clamped(time_point tp) {
  const auto dur = tp.time_since_epoch();
  constexpr auto kMaxSecs =
      std::chrono::seconds{std::numeric_limits<std::int64_t>::max() / 1000000000LL - 1};
  constexpr auto kMinSecs =
      std::chrono::seconds{std::numeric_limits<std::int64_t>::min() / 1000000000LL + 1};
  if (dur >= kMaxSecs) return std::numeric_limits<std::int64_t>::max();
  if (dur <= kMinSecs) return std::numeric_limits<std::int64_t>::min();
  return std::chrono::duration_cast<std::chrono::nanoseconds>(dur).count();
}

std::int64_t to_ns(time_point tp) {
  return to_ns_clamped(tp);
}

time_point from_ns(std::int64_t ns) {
  return time_point{std::chrono::duration_cast<clock_type::duration>(std::chrono::nanoseconds{ns})};
}

void append_len(std::string& out, std::string_view bytes) {
  out += std::to_string(bytes.size());
  out += '\n';
  out.append(bytes.data(), bytes.size());
  out += '\n';
}

}  // namespace

std::optional<CookieMutation> parse_set_cookie_header(std::string_view user_id, std::string_view from_host,
                                                      std::string_view set_cookie_line, time_point now) {
  const auto parsed = parse_set_cookie(set_cookie_line, now);
  if (!parsed) {
    return std::nullopt;
  }
  const std::string host = canonical_host(from_host);
  if (host.empty()) {
    return std::nullopt;
  }

  CookieMutation out;
  out.cookie.user_id.assign(user_id);
  out.cookie.name = parsed->name;
  out.cookie.value = parsed->value;
  out.cookie.path = parsed->path;
  out.cookie.secure = parsed->secure;
  out.cookie.created_ns = to_ns_clamped(now);

  if (parsed->saw_domain) {
    if (!domain_matches(host, parsed->domain)) {
      return std::nullopt;
    }
    out.cookie.host_only = false;
    out.cookie.domain = parsed->domain;
  } else {
    out.cookie.host_only = true;
    out.cookie.domain = host;
  }

  if (parsed->saw_max_age) {
    out.cookie.persistent = true;
    out.cookie.expiry_ns = to_ns_clamped(parsed->max_age_expiry);
    out.remove = parsed->max_age_expiry <= now;
  } else if (parsed->saw_expires) {
    out.cookie.persistent = true;
    out.cookie.expiry_ns = to_ns_clamped(parsed->expires_expiry);
    out.remove = parsed->expires_expiry <= now;
  } else {
    out.cookie.persistent = false;
    out.cookie.expiry_ns = 0;
    out.remove = false;
  }
  return out;
}

std::string build_cookie_header(std::string_view target_url, const std::vector<CookieRecord>& cookies,
                                time_point now) {
  if (cookies.empty()) {
    return {};
  }
  char host_buf[256];
  ParsedUrl url;
  if (!parse_url(target_url, host_buf, sizeof(host_buf), url)) {
    return {};
  }
  const bool secure_url = url.secure;
  const std::int64_t now_ns = to_ns_clamped(now);

  struct Item {
    std::string_view name;
    std::string_view value;
    std::size_t path_len = 0;
    std::int64_t created_ns = 0;
    std::int64_t seq = 0;
  };
  std::vector<Item> items;
  items.reserve(cookies.size());
  std::size_t out_len = 0;
  for (const CookieRecord& cookie : cookies) {
    if (cookie.persistent && cookie.expiry_ns <= now_ns) {
      continue;
    }
    if (cookie.host_only) {
      if (cookie.domain != url.host) {
        continue;
      }
    } else if (!domain_matches(url.host, cookie.domain)) {
      continue;
    }
    if (!path_matches(url.path, cookie.path)) {
      continue;
    }
    if (cookie.secure && !secure_url) {
      continue;
    }
    if (!items.empty()) out_len += 2;
    out_len += cookie.name.size() + 1 + cookie.value.size();
    items.push_back(Item{cookie.name, cookie.value, cookie.path.size(), cookie.created_ns, cookie.seq});
  }
  if (items.empty()) {
    return {};
  }
  if (items.size() > 1) {
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
      if (a.path_len != b.path_len) {
        return a.path_len > b.path_len;
      }
      if (a.created_ns != b.created_ns) {
        return a.created_ns < b.created_ns;
      }
      return a.seq < b.seq;
    });
  }

  std::string out;
  out.reserve(out_len);
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i != 0) {
      out.append("; ", 2);
    }
    out.append(items[i].name);
    out.push_back('=');
    out.append(items[i].value);
  }
  return out;
}

void Jar::evict_expired(time_point now) {
  // Lifetime has elapsed at the expiry instant (expiry <= now).
  if (now < min_expiry_) {
    return;
  }
  std::erase_if(cookies_, [&](const Cookie& cookie) { return cookie.persistent && cookie.expiry <= now; });
  time_point next_min = time_point::max();
  for (const Cookie& cookie : cookies_) {
    if (cookie.persistent && cookie.expiry < next_min) {
      next_min = cookie.expiry;
    }
  }
  min_expiry_ = next_min;
}

void Jar::store(std::string_view user_id, std::string_view from_host, std::string_view set_cookie_line,
                time_point now) {
  evict_expired(now);
  const auto parsed = parse_set_cookie(set_cookie_line, now);
  if (!parsed) {
    return;
  }
  const std::string host = canonical_host(from_host);
  if (host.empty()) {
    return;
  }

  Cookie fresh;
  fresh.user_id.assign(user_id);
  fresh.name = parsed->name;
  fresh.value = parsed->value;
  fresh.path = parsed->path;
  fresh.secure = parsed->secure;
  fresh.created = now;

  if (parsed->saw_domain) {
    if (!domain_matches(host, parsed->domain)) {
      return;
    }
    fresh.host_only = false;
    fresh.domain = parsed->domain;
  } else {
    fresh.host_only = true;
    fresh.domain = host;
  }

  if (parsed->saw_max_age) {
    fresh.persistent = true;
    fresh.expiry = parsed->max_age_expiry;
  } else if (parsed->saw_expires) {
    fresh.persistent = true;
    fresh.expiry = parsed->expires_expiry;
  } else {
    fresh.persistent = false;
    fresh.expiry = time_point::max();
  }

  bool replaced = false;
  for (auto it = cookies_.begin(); it != cookies_.end(); ++it) {
    if (it->user_id == fresh.user_id && it->name == fresh.name && it->domain == fresh.domain &&
        it->path == fresh.path) {
      fresh.created = it->created;
      fresh.seq = it->seq;
      cookies_.erase(it);
      replaced = true;
      break;
    }
  }
  if (!replaced) {
    fresh.seq = next_seq_++;
  }
  // Max-Age <= 0 and an Expires in the past delete instead of storing.
  if (fresh.persistent && fresh.expiry <= now) {
    return;
  }
  if (fresh.persistent && fresh.expiry < min_expiry_) {
    min_expiry_ = fresh.expiry;
  }
  cookies_.push_back(std::move(fresh));
}

std::string Jar::cookie_header(std::string_view user_id, std::string_view target_url, time_point now) {
  evict_expired(now);
  if (cookies_.empty()) {
    return {};
  }
  char host_buf[256];
  ParsedUrl url;
  if (!parse_url(target_url, host_buf, sizeof(host_buf), url)) {
    return {};
  }
  const bool secure_url = url.secure;

  struct Item {
    std::string_view name;
    std::string_view value;
    std::size_t path_len = 0;
    time_point created{};
    std::uint64_t seq = 0;
  };
  std::vector<Item> items;
  std::size_t out_len = 0;
  for (const Cookie& cookie : cookies_) {
    if (cookie.user_id != user_id) {
      continue;
    }
    if (cookie.host_only) {
      if (cookie.domain != url.host) {
        continue;
      }
    } else if (!domain_matches(url.host, cookie.domain)) {
      continue;
    }
    if (!path_matches(url.path, cookie.path)) {
      continue;
    }
    if (cookie.secure && !secure_url) {
      continue;
    }
    if (!items.empty()) out_len += 2;
    out_len += cookie.name.size() + 1 + cookie.value.size();
    items.push_back(Item{cookie.name, cookie.value, cookie.path.size(), cookie.created, cookie.seq});
  }
  if (items.empty()) {
    return {};
  }
  if (items.size() > 1) {
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
      if (a.path_len != b.path_len) {
        return a.path_len > b.path_len;
      }
      if (a.created != b.created) {
        return a.created < b.created;
      }
      return a.seq < b.seq;
    });
  }

  std::string out;
  out.reserve(out_len);
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i != 0) {
      out.append("; ", 2);
    }
    out.append(items[i].name);
    out.push_back('=');
    out.append(items[i].value);
  }
  return out;
}

std::string Jar::export_state() const {
  // WHJAR1, then next_seq, count, then length-prefixed fields per cookie.
  // Numeric lines are decimal. Strings are a byte length, the bytes, and a newline.
  std::string out = "WHJAR1\n";
  out += std::to_string(next_seq_);
  out += '\n';
  out += std::to_string(cookies_.size());
  out += '\n';
  for (const Cookie& cookie : cookies_) {
    append_len(out, cookie.user_id);
    append_len(out, cookie.name);
    append_len(out, cookie.value);
    append_len(out, cookie.domain);
    append_len(out, cookie.path);
    out += cookie.host_only ? "1\n" : "0\n";
    out += cookie.secure ? "1\n" : "0\n";
    out += cookie.persistent ? "1\n" : "0\n";
    out += std::to_string(to_ns(cookie.expiry));
    out += '\n';
    out += std::to_string(to_ns(cookie.created));
    out += '\n';
    out += std::to_string(cookie.seq);
    out += '\n';
  }
  return out;
}

Jar Jar::import_state(std::string_view blob) {
  auto fail = []() -> void { throw std::invalid_argument("jar: bad state"); };
  auto read_line = [&](std::string_view& line) {
    const auto pos = blob.find('\n');
    if (pos == std::string_view::npos) {
      fail();
    }
    line = blob.substr(0, pos);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    blob.remove_prefix(pos + 1);
  };
  auto read_i64 = [&]() {
    std::string_view line;
    read_line(line);
    std::int64_t value = 0;
    if (!parse_i64(line, value)) {
      fail();
    }
    return value;
  };
  auto read_u64 = [&]() {
    const std::int64_t value = read_i64();
    if (value < 0) {
      fail();
    }
    return static_cast<std::uint64_t>(value);
  };
  auto read_bytes = [&]() {
    const std::uint64_t len = read_u64();
    if (len > blob.size()) {
      fail();
    }
    std::string bytes(blob.substr(0, static_cast<std::size_t>(len)));
    blob.remove_prefix(static_cast<std::size_t>(len));
    if (blob.empty() || blob.front() != '\n') {
      fail();
    }
    blob.remove_prefix(1);
    return bytes;
  };

  std::string_view magic;
  read_line(magic);
  if (magic != "WHJAR1") {
    fail();
  }
  Jar jar;
  jar.next_seq_ = read_u64();
  const std::uint64_t count = read_u64();
  if (count > 1000000) {
    fail();
  }
  jar.cookies_.reserve(static_cast<std::size_t>(count));
  for (std::uint64_t n = 0; n < count; ++n) {
    Cookie cookie;
    cookie.user_id = read_bytes();
    cookie.name = read_bytes();
    cookie.value = read_bytes();
    cookie.domain = read_bytes();
    cookie.path = read_bytes();
    auto flag = [&]() {
      const std::uint64_t value = read_u64();
      if (value > 1) {
        fail();
      }
      return value == 1;
    };
    cookie.host_only = flag();
    cookie.secure = flag();
    cookie.persistent = flag();
    cookie.expiry = from_ns(read_i64());
    cookie.created = from_ns(read_i64());
    cookie.seq = read_u64();
    if (cookie.seq >= jar.next_seq_) {
      jar.next_seq_ = cookie.seq + 1;
    }
    if (cookie.persistent && cookie.expiry < jar.min_expiry_) {
      jar.min_expiry_ = cookie.expiry;
    }
    jar.cookies_.push_back(std::move(cookie));
  }
  if (!blob.empty()) {
    fail();
  }
  return jar;
}

}  // namespace wormhole::jar
