#pragma once

#include <string>
#include <string_view>

namespace wormhole::proxy {

struct CustomDomainSpec {
  std::string mode;          // "path_rewrite" or "subdomain"
  std::string scheme = "https";
  std::string host;          // lowercase host[:port], default port stripped
  std::string prefix;        // "" or "/neutral-prefix" (no trailing slash)
  bool encode_targets = false;
};

// Strips optional :port (or [ipv6]:port) from a normalized host[:port].
std::string bare_hostname(std::string_view host_port);

// Extracts normalized host[:port] from an origin ("http(s)://host[:port]") with default port stripped.
std::string origin_host(std::string_view origin);

// Normalizes a host[:port] for comparison (lowercase, strips :80 for http / :443 for https, or both if scheme empty).
std::string canonical_host(std::string_view host_port, std::string_view scheme = "");

// Validates a custom-domain DNS hostname (with optional :port for dev/tests).
// Rejects IP literals, single-label hosts (e.g. localhost), schemes, paths, and malformed labels.
bool validate_custom_domain_host(std::string_view raw, std::string_view scheme,
                                 std::string& normalized_out, std::string& error_out);

// Validates and normalizes an optional neutral path prefix ("" or "/seg1/seg2", no trailing slash).
// Rejects traversal, invalid chars, > 64 bytes, > 4 segments, and reserved Wormhole top-level routes.
bool validate_custom_domain_prefix(std::string_view raw, bool required,
                                   std::string& normalized_out, std::string& error_out);

// Parses dashboard input into a validated CustomDomainSpec.
// `raw_host` may be either a bare host ("embedder.com") or a full base URL ("https://embedder.com/portal").
bool parse_custom_domain_input(std::string_view mode, std::string_view raw_host,
                               std::string_view raw_prefix, std::string_view raw_scheme,
                               bool encode_targets, CustomDomainSpec& out, std::string& error_out);

// DNS TXT record name ("_wormhole-verify.<bare_host>") and expected value ("wormhole-verify=<token>").
std::string domain_txt_record_name(std::string_view host_port);
std::string domain_txt_record_value(std::string_view verify_token);

// HTTP well-known challenge URL ("<scheme>://<host_port>/.well-known/wormhole-verify.txt").
std::string domain_challenge_url(std::string_view scheme, std::string_view host_port);

// True when a DNS TXT string or HTTP challenge line matches verify_token (with or without "wormhole-verify=" prefix).
bool matches_domain_verify_token(std::string_view candidate, std::string_view verify_token);

// True when host is a loopback host (127.0.0.1, localhost, [::1], with optional :port).
bool is_loopback_host(std::string_view host_port);

}  // namespace wormhole::proxy
