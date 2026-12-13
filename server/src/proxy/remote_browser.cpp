#include "remote_browser.hpp"

#include <cctype>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace wormhole::proxy {
namespace {

std::string_view trim_ws(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string ascii_lower(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool ascii_iequal(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool has_ctl(std::string_view s) {
  for (char ch : s) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c < 0x20u || c == 0x7fu) return true;
  }
  return false;
}

int hex_nibble(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool percent_decode_strict(std::string_view in, std::string& out) {
  out.clear();
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(in[i]);
    if (c == '%') {
      if (i + 2 >= in.size()) return false;
      const int hi = hex_nibble(in[i + 1]);
      const int lo = hex_nibble(in[i + 2]);
      if (hi < 0 || lo < 0) return false;
      const unsigned char decoded = static_cast<unsigned char>((hi << 4) | lo);
      if (decoded < 0x20u || decoded == 0x7fu) return false;
      out.push_back(static_cast<char>(decoded));
      i += 2;
      continue;
    }
    if (c < 0x20u || c == 0x7fu) return false;
    out.push_back(static_cast<char>(c));
  }
  return true;
}

bool parse_remote_route(std::string_view request_target, std::string_view suffix, std::string& token_out) {
  token_out.clear();
  if (request_target.rfind("/r/", 0) != 0) return false;
  const auto q = request_target.find('?');
  const std::string_view path =
      q == std::string_view::npos ? request_target : request_target.substr(0, q);
  const std::string_view rest = path.substr(3);
  const auto slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0) return false;
  if (rest.substr(slash + 1) != suffix) return false;
  return percent_decode_strict(rest.substr(0, slash), token_out) && !token_out.empty();
}

std::string normalize_host_pattern(std::string_view raw) {
  std::string_view s = trim_ws(raw);
  if (s.empty()) return {};
  const auto scheme_sep = s.find("://");
  if (scheme_sep != std::string_view::npos) {
    s = s.substr(scheme_sep + 3);
    const auto delim = s.find_first_of("/?#");
    if (delim != std::string_view::npos) s = s.substr(0, delim);
    const auto at = s.rfind('@');
    if (at != std::string_view::npos) s = s.substr(at + 1);
  }
  if (s.empty()) return {};
  if (s.front() == '[') {
    const auto close = s.find(']');
    if (close == std::string_view::npos || close < 2) return {};
    s = s.substr(1, close - 1);
  } else {
    const auto colon = s.rfind(':');
    if (colon != std::string_view::npos && s.find(':') == colon) {
      s = s.substr(0, colon);
    }
  }
  while (!s.empty() && s.back() == '.') s.remove_suffix(1);
  return ascii_lower(s);
}

bool is_two_letter_alpha(std::string_view s) {
  return s.size() == 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] >= 'a' && s[1] <= 'z';
}

bool is_known_google_sld(std::string_view s) {
  return s == "co" || s == "com" || s == "org" || s == "net" || s == "ac" ||
         s == "ne" || s == "or" || s == "gov" || s == "edu";
}

bool is_google_domain_label_suffix(std::string_view rest) {
  const auto dot = rest.find('.');
  if (dot == std::string_view::npos) {
    return rest == "com" || rest == "org" || rest == "net" || is_two_letter_alpha(rest);
  }
  if (rest.find('.', dot + 1) != std::string_view::npos) return false;
  return is_known_google_sld(rest.substr(0, dot)) && is_two_letter_alpha(rest.substr(dot + 1));
}

bool domain_matches_or_subdomain(std::string_view d, std::string_view base) {
  return d == base || (d.size() > base.size() + 1 &&
                       d[d.size() - base.size() - 1] == '.' &&
                       ends_with(d, base));
}

enum class CookieExportFilter { KeepAll, DropGoogleAll, KeepGoogleSessionForGoogleTarget };

bool is_google_login_endpoint_domain(std::string_view domain) {
  std::string_view d = trim_ws(domain);
  while (!d.empty() && d.front() == '.') d.remove_prefix(1);
  while (!d.empty() && d.back() == '.') d.remove_suffix(1);
  if (d.empty()) return false;
  const std::string lower = ascii_lower(d);
  if (domain_matches_or_subdomain(lower, "accounts.google.com") ||
      domain_matches_or_subdomain(lower, "accounts.youtube.com")) {
    return true;
  }
  if (lower.rfind("accounts.google.", 0) == 0) {
    return is_google_domain_label_suffix(std::string_view(lower).substr(16));
  }
  return false;
}

bool is_google_or_youtube_target_host(std::string_view host) {
  const std::string norm = normalize_host_pattern(host);
  if (norm.empty()) return false;
  return is_google_auth_or_app_cookie_domain(norm) || domain_matches_or_subdomain(norm, "youtube.com");
}

std::vector<RemoteCookie> sanitize_cookie_batch(const std::vector<RemoteCookie>& cookies,
                                                std::int64_t now_epoch_s,
                                                std::size_t max_cookies,
                                                CookieExportFilter filter) {
  std::vector<RemoteCookie> out;
  out.reserve(cookies.size() < max_cookies ? cookies.size() : max_cookies);
  std::unordered_map<std::string, std::size_t> index_by_key;

  for (const auto& c : cookies) {
    RemoteCookie clean;
    if (!sanitize_remote_cookie(c, clean, now_epoch_s)) continue;
    if (filter == CookieExportFilter::DropGoogleAll &&
        is_google_auth_or_app_cookie_domain(clean.domain)) {
      continue;
    }
    if (filter == CookieExportFilter::KeepGoogleSessionForGoogleTarget &&
        is_google_login_endpoint_domain(clean.domain)) {
      continue;
    }

    std::string key;
    key.reserve(clean.domain.size() + clean.path.size() + clean.name.size() + 2);
    key.append(clean.domain);
    key.push_back('\t');
    key.append(clean.path);
    key.push_back('\t');
    key.append(clean.name);

    const auto it = index_by_key.find(key);
    if (it != index_by_key.end()) {
      out[it->second] = std::move(clean);
    } else if (out.size() < max_cookies) {
      index_by_key.emplace(std::move(key), out.size());
      out.push_back(std::move(clean));
    }
  }
  return out;
}

}  // namespace

bool parse_remote_ws_target(std::string_view request_target, std::string& token_out) {
  return parse_remote_route(request_target, "ws", token_out);
}

bool parse_remote_capabilities_target(std::string_view request_target, std::string& token_out) {
  return parse_remote_route(request_target, "capabilities", token_out);
}

std::string encode_remote_frame(RemoteFrameFormat format, std::uint32_t frame_id,
                                std::uint16_t width, std::uint16_t height,
                                std::string_view payload) {
  std::string out;
  out.resize(k_remote_frame_header_bytes + payload.size());
  out[0] = 'W';
  out[1] = 'H';
  out[2] = static_cast<char>(k_remote_frame_version);
  out[3] = static_cast<char>(static_cast<std::uint8_t>(format));
  out[4] = static_cast<char>((frame_id >> 24) & 0xffu);
  out[5] = static_cast<char>((frame_id >> 16) & 0xffu);
  out[6] = static_cast<char>((frame_id >> 8) & 0xffu);
  out[7] = static_cast<char>(frame_id & 0xffu);
  out[8] = static_cast<char>((width >> 8) & 0xffu);
  out[9] = static_cast<char>(width & 0xffu);
  out[10] = static_cast<char>((height >> 8) & 0xffu);
  out[11] = static_cast<char>(height & 0xffu);
  if (!payload.empty()) {
    out.replace(k_remote_frame_header_bytes, payload.size(), payload);
  }
  return out;
}

std::string encode_remote_frame(const RemoteFrameHeader& header, std::string_view payload) {
  return encode_remote_frame(header.format, header.frame_id, header.width, header.height, payload);
}

bool decode_remote_frame(std::string_view packet, RemoteFrameHeader& header_out,
                         std::string_view& payload_out) {
  header_out = RemoteFrameHeader{};
  payload_out = {};
  if (packet.size() < k_remote_frame_header_bytes) return false;
  if (packet[0] != 'W' || packet[1] != 'H' ||
      static_cast<std::uint8_t>(packet[2]) != k_remote_frame_version) {
    return false;
  }
  const std::uint8_t fmt_raw = static_cast<std::uint8_t>(packet[3]);
  if (fmt_raw < static_cast<std::uint8_t>(RemoteFrameFormat::Jpeg) ||
      fmt_raw > static_cast<std::uint8_t>(RemoteFrameFormat::Webp)) {
    return false;
  }
  header_out.format = static_cast<RemoteFrameFormat>(fmt_raw);
  header_out.frame_id =
      (static_cast<std::uint32_t>(static_cast<std::uint8_t>(packet[4])) << 24) |
      (static_cast<std::uint32_t>(static_cast<std::uint8_t>(packet[5])) << 16) |
      (static_cast<std::uint32_t>(static_cast<std::uint8_t>(packet[6])) << 8) |
      static_cast<std::uint32_t>(static_cast<std::uint8_t>(packet[7]));
  header_out.width = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(static_cast<std::uint8_t>(packet[8])) << 8) |
      static_cast<std::uint16_t>(static_cast<std::uint8_t>(packet[9])));
  header_out.height = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(static_cast<std::uint8_t>(packet[10])) << 8) |
      static_cast<std::uint16_t>(static_cast<std::uint8_t>(packet[11])));
  payload_out = packet.substr(k_remote_frame_header_bytes);
  return true;
}

bool sanitize_remote_cookie(const RemoteCookie& in, RemoteCookie& out, std::int64_t now_epoch_s) {
  out = RemoteCookie{};

  const std::string_view name = trim_ws(in.name);
  if (name.empty() || name.size() > 4096) return false;
  for (char ch : name) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20u || c == 0x7fu || ch == '=' || ch == ';' || ch == ',' || ch == '\\') {
      return false;
    }
  }

  if (in.value.size() > 16384 || has_ctl(in.value)) return false;

  std::string_view domain_sv = trim_ws(in.domain);
  while (!domain_sv.empty() && domain_sv.back() == '.') domain_sv.remove_suffix(1);
  if (domain_sv.empty() || domain_sv.size() > 255) return false;

  bool leading_dot = false;
  if (domain_sv.front() == '.') {
    leading_dot = true;
    domain_sv.remove_prefix(1);
  }
  if (domain_sv.empty() || domain_sv.front() == '.') return false;
  for (std::size_t i = 0; i < domain_sv.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(domain_sv[i]);
    if (c <= 0x20u || c == 0x7fu || c == '/' || c == '\\' || c == '?' ||
        c == '#' || c == ':' || c == '@' || c == '[' || c == ']' || c == '*') {
      return false;
    }
    if (c == '.' && i + 1 < domain_sv.size() && domain_sv[i + 1] == '.') return false;
  }

  std::string_view path_sv = trim_ws(in.path);
  if (path_sv.empty()) {
    path_sv = "/";
  } else {
    if (path_sv.size() > 2048 || has_ctl(path_sv) || path_sv.front() != '/') return false;
  }

  if (name.rfind("__Secure-", 0) == 0 && !in.secure) return false;
  if (name.rfind("__Host-", 0) == 0 && (!in.secure || leading_dot || path_sv != "/")) {
    return false;
  }

  std::int64_t expires = in.expires_epoch_s > 0 ? in.expires_epoch_s : 0;
  if (now_epoch_s > 0 && expires > 0 && expires <= now_epoch_s) return false;

  std::string same_site;
  const std::string_view ss = trim_ws(in.same_site);
  if (ascii_iequal(ss, "strict")) same_site = "Strict";
  else if (ascii_iequal(ss, "lax")) same_site = "Lax";
  else if (ascii_iequal(ss, "none")) same_site = "None";

  out.name.assign(name);
  out.value = in.value;
  out.domain = leading_dot ? ("." + ascii_lower(domain_sv)) : ascii_lower(domain_sv);
  out.path.assign(path_sv);
  out.secure = in.secure;
  out.http_only = in.http_only;
  out.same_site = std::move(same_site);
  out.expires_epoch_s = expires;
  return true;
}

std::vector<RemoteCookie> sanitize_cookies_for_hydration(const std::vector<RemoteCookie>& cookies,
                                                         std::int64_t now_epoch_s,
                                                         std::size_t max_cookies) {
  return sanitize_cookie_batch(cookies, now_epoch_s, max_cookies, CookieExportFilter::KeepAll);
}

std::vector<RemoteCookie> sanitize_cookies_for_export(const std::vector<RemoteCookie>& cookies,
                                                      std::int64_t now_epoch_s,
                                                      std::size_t max_cookies) {
  return sanitize_cookie_batch(cookies, now_epoch_s, max_cookies, CookieExportFilter::DropGoogleAll);
}

std::vector<RemoteCookie> sanitize_cookies_for_export_for_target(
    const std::vector<RemoteCookie>& cookies, std::string_view handoff_target_url,
    std::int64_t now_epoch_s, std::size_t max_cookies) {
  const std::string host = normalize_host_pattern(handoff_target_url);
  const CookieExportFilter filter =
      is_google_or_youtube_target_host(host)
          ? CookieExportFilter::KeepGoogleSessionForGoogleTarget
          : CookieExportFilter::DropGoogleAll;
  return sanitize_cookie_batch(cookies, now_epoch_s, max_cookies, filter);
}

bool is_remote_stay_host(std::string_view host, const std::vector<std::string>& stay_origins) {
  const std::string norm_host = normalize_host_pattern(host);
  if (norm_host.empty()) return false;

  for (const std::string& raw_pattern : stay_origins) {
    const std::string pattern = normalize_host_pattern(raw_pattern);
    if (pattern.empty()) continue;
    if (pattern.rfind("*.", 0) == 0 && pattern.size() > 2) {
      const std::string_view suffix = std::string_view(pattern).substr(2);
      if (domain_matches_or_subdomain(norm_host, suffix)) return true;
    } else if (norm_host == pattern) {
      return true;
    }
  }
  return false;
}

bool is_google_auth_or_app_cookie_domain(std::string_view domain) {
  std::string_view d = trim_ws(domain);
  while (!d.empty() && d.front() == '.') d.remove_prefix(1);
  while (!d.empty() && d.back() == '.') d.remove_suffix(1);
  if (d.empty()) return false;

  const std::string lower = ascii_lower(d);
  if (domain_matches_or_subdomain(lower, "google.com") ||
      domain_matches_or_subdomain(lower, "googleapis.com") ||
      domain_matches_or_subdomain(lower, "googleusercontent.com") ||
      domain_matches_or_subdomain(lower, "gstatic.com") ||
      lower == "accounts.youtube.com") {
    return true;
  }

  if (lower.rfind("google.", 0) == 0) {
    return is_google_domain_label_suffix(std::string_view(lower).substr(7));
  }
  const auto pos = lower.find(".google.");
  if (pos != std::string::npos && pos > 0) {
    return is_google_domain_label_suffix(std::string_view(lower).substr(pos + 8));
  }
  return false;
}

bool should_handoff_to_v2(std::string_view url, const std::vector<std::string>& stay_origins) {
  const std::string_view s = trim_ws(url);
  const auto sep = s.find("://");
  if (sep == std::string_view::npos || sep == 0) return false;

  const std::string_view scheme = s.substr(0, sep);
  if (!ascii_iequal(scheme, "http") && !ascii_iequal(scheme, "https")) {
    return false;
  }

  std::string_view rest = s.substr(sep + 3);
  const auto delim = rest.find_first_of("/?#");
  std::string_view authority = delim == std::string_view::npos ? rest : rest.substr(0, delim);
  const auto at = authority.rfind('@');
  if (at != std::string_view::npos) authority = authority.substr(at + 1);
  if (authority.empty()) return false;

  std::string_view host_sv;
  if (authority.front() == '[') {
    const auto close = authority.find(']');
    if (close == std::string_view::npos || close < 2) return false;
    host_sv = authority.substr(1, close - 1);
  } else {
    const auto colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(':') == colon) {
      host_sv = authority.substr(0, colon);
    } else {
      host_sv = authority;
    }
  }

  if (host_sv.empty()) return false;
  return !is_remote_stay_host(host_sv, stay_origins);
}

}  // namespace wormhole::proxy
