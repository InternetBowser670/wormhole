#include "proxy/custom_domain.hpp"

#include "proxy/forwarded.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>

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

std::string ascii_lower(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool is_reserved_first_segment(std::string_view seg) {
  const std::string lower = ascii_lower(seg);
  return lower == "p" || lower == "frame" || lower == "dashboard" || lower == "admin" || lower == "auth" ||
         lower == "v1" || lower == "status" || lower == "demo" || lower == "react" || lower == "embed" ||
         lower == "internal" || lower == ".well-known" || lower == "backend.js" || lower == "url.js" ||
         lower == "api" || lower == "openapi.json";
}

bool is_ip_literal(std::string_view host) {
  if (host.empty()) return false;
  if (host.front() == '[') return true;
  std::string canon;
  return canonicalize_ip(host, canon);
}

}  // namespace

std::string bare_hostname(std::string_view host_port) {
  host_port = trim_ws(host_port);
  if (host_port.empty()) return {};
  if (host_port.front() == '[') {
    const auto end = host_port.find(']');
    if (end != std::string_view::npos) {
      return ascii_lower(host_port.substr(0, end + 1));
    }
    return ascii_lower(host_port);
  }
  const auto colon = host_port.rfind(':');
  if (colon != std::string_view::npos && host_port.find(':') == colon) {
    return ascii_lower(host_port.substr(0, colon));
  }
  return ascii_lower(host_port);
}

std::string origin_host(std::string_view origin) {
  origin = trim_ws(origin);
  if (origin.empty()) return {};
  const auto sep = origin.find("://");
  std::string_view scheme = "http";
  std::string_view rest = origin;
  if (sep != std::string_view::npos) {
    scheme = origin.substr(0, sep);
    rest = origin.substr(sep + 3);
  }
  const auto slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);
  std::string normalized;
  if (!normalize_host_port(rest, normalized)) return ascii_lower(rest);
  return canonical_host(normalized, scheme);
}

std::string canonical_host(std::string_view host_port, std::string_view scheme) {
  std::string normalized;
  if (!normalize_host_port(host_port, normalized)) {
    normalized = ascii_lower(trim_ws(host_port));
  }
  const std::string lower_scheme = ascii_lower(scheme);
  if ((lower_scheme == "http" || lower_scheme.empty()) && normalized.size() > 3 &&
      normalized.compare(normalized.size() - 3, 3, ":80") == 0) {
    normalized.resize(normalized.size() - 3);
  } else if ((lower_scheme == "https" || lower_scheme.empty()) && normalized.size() > 4 &&
             normalized.compare(normalized.size() - 4, 4, ":443") == 0) {
    normalized.resize(normalized.size() - 4);
  }
  return normalized;
}

bool validate_custom_domain_host(std::string_view raw, std::string_view scheme,
                                 std::string& normalized_out, std::string& error_out) {
  raw = trim_ws(raw);
  while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1);
  if (raw.empty()) {
    error_out = "Hostname is required.";
    return false;
  }
  std::string normalized;
  if (!normalize_host_port(raw, normalized)) {
    error_out = "Hostname must be a valid DNS name (for example, browse.example.com).";
    return false;
  }
  const std::string bare = bare_hostname(normalized);
  if (is_ip_literal(bare)) {
    error_out = "Custom domain must be a DNS hostname, not an IP address.";
    return false;
  }
  if (bare.find('.') == std::string::npos) {
    error_out = "Custom domain must include a top-level domain (for example, example.com).";
    return false;
  }
  if (bare == "localhost" || (bare.size() > 10 && bare.compare(bare.size() - 10, 10, ".localhost") == 0)) {
    error_out = "localhost cannot be used as a custom domain.";
    return false;
  }
  normalized_out = canonical_host(normalized, scheme);
  return true;
}

bool validate_custom_domain_prefix(std::string_view raw, bool required,
                                   std::string& normalized_out, std::string& error_out) {
  raw = trim_ws(raw);
  if (raw.empty() || raw == "/") {
    if (required) {
      error_out = "A neutral path prefix (such as /portal) is required for path-rewrite mode.";
      return false;
    }
    normalized_out.clear();
    return true;
  }
  std::string work(raw);
  if (work.front() != '/') work.insert(work.begin(), '/');
  while (work.size() > 1 && work.back() == '/') work.pop_back();
  if (work.size() > 64) {
    error_out = "Path prefix must be 64 characters or fewer.";
    return false;
  }
  std::size_t pos = 1;
  int segments = 0;
  while (pos <= work.size()) {
    const auto slash = work.find('/', pos);
    const std::string_view seg =
        slash == std::string::npos ? std::string_view(work).substr(pos)
                                   : std::string_view(work).substr(pos, slash - pos);
    if (seg.empty()) {
      error_out = "Path prefix cannot contain empty segments (//).";
      return false;
    }
    if (seg == "." || seg == "..") {
      error_out = "Path prefix cannot contain dot segments.";
      return false;
    }
    for (char ch : seg) {
      const unsigned char c = static_cast<unsigned char>(ch);
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_' || c == '.';
      if (!ok) {
        error_out = "Path prefix may contain only letters, digits, '-', '_', '.', and '/'.";
        return false;
      }
    }
    if (segments == 0 && is_reserved_first_segment(seg)) {
      error_out = "Path prefix cannot start with a reserved Wormhole route segment.";
      return false;
    }
    ++segments;
    if (segments > 4) {
      error_out = "Path prefix may contain at most 4 path segments.";
      return false;
    }
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  normalized_out = std::move(work);
  return true;
}

bool parse_custom_domain_input(std::string_view mode, std::string_view raw_host,
                               std::string_view raw_prefix, std::string_view raw_scheme,
                               bool encode_targets, CustomDomainSpec& out, std::string& error_out) {
  const std::string clean_mode = ascii_lower(trim_ws(mode));
  if (clean_mode != "path_rewrite" && clean_mode != "subdomain") {
    error_out = "Custom domain mode must be path_rewrite or subdomain.";
    return false;
  }

  std::string scheme = ascii_lower(trim_ws(raw_scheme));
  std::string_view host_part = trim_ws(raw_host);
  std::string_view prefix_part = trim_ws(raw_prefix);

  // Allow pasting a full URL like "https://embedder.com/portal" into the host field.
  const auto scheme_sep = host_part.find("://");
  if (scheme_sep != std::string_view::npos) {
    const std::string parsed_scheme = ascii_lower(host_part.substr(0, scheme_sep));
    if (parsed_scheme != "https" && parsed_scheme != "http") {
      error_out = "Custom domain scheme must be https or http.";
      return false;
    }
    if (scheme.empty()) scheme = parsed_scheme;
    host_part = host_part.substr(scheme_sep + 3);
  }
  if (scheme.empty()) scheme = "https";
  if (scheme != "https" && scheme != "http") {
    error_out = "Custom domain scheme must be https or http.";
    return false;
  }

  if (host_part.find('?') != std::string_view::npos || host_part.find('#') != std::string_view::npos) {
    error_out = "Custom domain base must not contain a query string or fragment.";
    return false;
  }
  const auto slash = host_part.find('/');
  if (slash != std::string_view::npos) {
    const std::string_view extracted_prefix = host_part.substr(slash);
    host_part = host_part.substr(0, slash);
    if (prefix_part.empty()) {
      prefix_part = extracted_prefix;
    }
  }

  std::string norm_host;
  if (!validate_custom_domain_host(host_part, scheme, norm_host, error_out)) return false;

  std::string norm_prefix;
  const bool prefix_required = (clean_mode == "path_rewrite");
  if (!validate_custom_domain_prefix(prefix_part, prefix_required, norm_prefix, error_out)) return false;

  out.mode = clean_mode;
  out.scheme = scheme;
  out.host = std::move(norm_host);
  out.prefix = std::move(norm_prefix);
  out.encode_targets = encode_targets;
  return true;
}

std::string domain_txt_record_name(std::string_view host_port) {
  const std::string bare = bare_hostname(host_port);
  if (bare.empty()) return {};
  return "_wormhole-verify." + bare;
}

std::string domain_txt_record_value(std::string_view verify_token) {
  if (verify_token.empty()) return {};
  return "wormhole-verify=" + std::string(verify_token);
}

std::string domain_challenge_url(std::string_view scheme, std::string_view host_port) {
  if (host_port.empty()) return {};
  const std::string s = scheme.empty() ? std::string("https") : ascii_lower(scheme);
  return s + "://" + std::string(host_port) + "/.well-known/wormhole-verify.txt";
}

bool matches_domain_verify_token(std::string_view candidate, std::string_view verify_token) {
  if (verify_token.empty()) return false;
  candidate = trim_ws(candidate);
  if (candidate.size() >= 2 &&
      ((candidate.front() == '"' && candidate.back() == '"') ||
       (candidate.front() == '\'' && candidate.back() == '\''))) {
    candidate = trim_ws(candidate.substr(1, candidate.size() - 2));
  }
  if (candidate == verify_token) return true;
  const std::string expected = domain_txt_record_value(verify_token);
  return candidate == expected;
}

bool is_loopback_host(std::string_view host_port) {
  const std::string bare = bare_hostname(host_port);
  return bare == "127.0.0.1" || bare == "localhost" || bare == "[::1]" || bare == "::1";
}

}  // namespace wormhole::proxy
