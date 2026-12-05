#include "domain_verify.hpp"

#include "upstream.hpp"

#include "proxy/custom_domain.hpp"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windns.h>
#else
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netinet/in.h>
#include <resolv.h>
#endif

namespace wormhole::http {
namespace {

std::string ascii_lower(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::string_view trim_ws(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

std::vector<std::string> lookup_txt_from_file(const std::string& path, std::string_view name) {
  std::vector<std::string> out;
  std::ifstream in(path);
  if (!in) return out;
  const std::string target = ascii_lower(name);
  std::string line;
  while (std::getline(in, line)) {
    const std::string_view trimmed = trim_ws(line);
    if (trimmed.empty() || trimmed.front() == '#') continue;
    const auto sp = trimmed.find_first_of(" \t");
    if (sp == std::string_view::npos) continue;
    std::string rec_name = ascii_lower(trimmed.substr(0, sp));
    while (!rec_name.empty() && rec_name.back() == '.') rec_name.pop_back();
    if (rec_name != target) continue;
    const std::string_view val = trim_ws(trimmed.substr(sp + 1));
    if (!val.empty()) out.emplace_back(val);
  }
  return out;
}

#ifndef _WIN32
// Skips a DNS wire-format domain name starting at `off`, returning the next offset or npos on error.
std::size_t skip_dns_name(const unsigned char* buf, std::size_t len, std::size_t off) {
  int hops = 0;
  while (off < len) {
    const unsigned char label = buf[off];
    if (label == 0) return off + 1;
    if ((label & 0xC0u) == 0xC0u) {
      if (off + 2 > len) return std::string::npos;
      return off + 2;
    }
    if ((label & 0xC0u) != 0) return std::string::npos;
    off += 1 + static_cast<std::size_t>(label);
    if (++hops > 128 || off > len) return std::string::npos;
  }
  return std::string::npos;
}

std::vector<std::string> parse_dns_txt_packet(const unsigned char* buf, std::size_t len) {
  std::vector<std::string> records;
  if (len < 12) return records;
  const std::uint16_t qdcount = static_cast<std::uint16_t>((buf[4] << 8) | buf[5]);
  const std::uint16_t ancount = static_cast<std::uint16_t>((buf[6] << 8) | buf[7]);
  std::size_t off = 12;
  for (std::uint16_t i = 0; i < qdcount; ++i) {
    off = skip_dns_name(buf, len, off);
    if (off == std::string::npos || off + 4 > len) return records;
    off += 4;  // qtype + qclass
  }
  for (std::uint16_t i = 0; i < ancount; ++i) {
    off = skip_dns_name(buf, len, off);
    if (off == std::string::npos || off + 10 > len) return records;
    const std::uint16_t rtype = static_cast<std::uint16_t>((buf[off] << 8) | buf[off + 1]);
    const std::uint16_t rclass = static_cast<std::uint16_t>((buf[off + 2] << 8) | buf[off + 3]);
    const std::uint16_t rdlen = static_cast<std::uint16_t>((buf[off + 8] << 8) | buf[off + 9]);
    off += 10;
    if (off + rdlen > len) return records;
    if (rtype == 16 && rclass == 1) {  // TXT, IN
      std::string txt;
      std::size_t p = off;
      const std::size_t end = off + rdlen;
      while (p < end) {
        const std::size_t slen = buf[p++];
        if (p + slen > end) break;
        txt.append(reinterpret_cast<const char*>(buf + p), slen);
        p += slen;
      }
      if (!txt.empty()) records.push_back(std::move(txt));
    }
    off += rdlen;
  }
  return records;
}

std::vector<std::string> lookup_txt_system(std::string_view name) {
  std::vector<std::string> out;
  struct __res_state state{};
  if (res_ninit(&state) != 0) return out;
  unsigned char answer[4096];
  const std::string qname(name);
  const int n = res_nquery(&state, qname.c_str(), C_IN, T_TXT, answer, sizeof answer);
  res_nclose(&state);
  if (n > 0) {
    out = parse_dns_txt_packet(answer, static_cast<std::size_t>(n));
  }
  return out;
}
#else
std::vector<std::string> lookup_txt_system(std::string_view name) {
  std::vector<std::string> out;
  const std::string qname(name);
  PDNS_RECORDA records = nullptr;
  const DNS_STATUS st = DnsQuery_A(qname.c_str(), DNS_TYPE_TEXT, DNS_QUERY_BYPASS_CACHE, nullptr, &records, nullptr);
  if (st != ERROR_SUCCESS || records == nullptr) return out;
  for (PDNS_RECORDA rec = records; rec != nullptr; rec = rec->pNext) {
    if (rec->wType != DNS_TYPE_TEXT) continue;
    std::string combined;
    for (DWORD i = 0; i < rec->Data.TXT.dwStringCount; ++i) {
      if (rec->Data.TXT.pStringArray[i] != nullptr) {
        combined += rec->Data.TXT.pStringArray[i];
      }
    }
    if (!combined.empty()) out.push_back(std::move(combined));
  }
  DnsRecordListFree(records, DnsFreeRecordList);
  return out;
}
#endif

bool check_dns_txt(std::string_view host_port, std::string_view verify_token, const DomainVerifyConfig& config) {
  const std::string bare = proxy::bare_hostname(host_port);
  if (bare.empty()) return false;
  const std::string record_name = proxy::domain_txt_record_name(host_port);
  auto lookup = [&](std::string_view name) -> std::vector<std::string> {
    if (!config.verify_dns_file.empty()) {
      return lookup_txt_from_file(config.verify_dns_file, name);
    }
    return lookup_txt_system(name);
  };
  for (const std::string& candidate : {record_name, bare}) {
    for (const std::string& value : lookup(candidate)) {
      if (proxy::matches_domain_verify_token(value, verify_token)) return true;
    }
  }
  return false;
}

bool check_http_challenge(std::string_view scheme, std::string_view host_port, std::string_view verify_token,
                          const DomainVerifyConfig& config, const guard::Resolver& resolver,
                          std::string& err_detail) {
  const std::string clean_scheme = scheme.empty() ? std::string("https") : ascii_lower(scheme);
  proxy::UpstreamCall call;
  call.method = "GET";
  call.host_header = std::string(host_port);
  call.path_and_query = "/.well-known/wormhole-verify.txt";
  call.max_body = 4096;
  call.headers.emplace_back("Accept", "text/plain");
  if (!config.verify_http_origin.empty()) {
    call.connect_url = config.verify_http_origin;
  } else {
    const std::string full_url = clean_scheme + "://" + std::string(host_port) + call.path_and_query;
    const guard::CheckResult checked = guard::check_url_with_addresses(full_url, resolver);
    if (checked.verdict != guard::Verdict::allow) {
      err_detail = "HTTP challenge host did not pass address validation.";
      return false;
    }
    const std::string bare = proxy::bare_hostname(host_port);
    std::string port_part = clean_scheme == "https" ? "443" : "80";
    const auto colon = host_port.rfind(':');
    if (colon != std::string_view::npos && host_port.find(':') == colon) {
      port_part = std::string(host_port.substr(colon + 1));
    }
    call.connect_url = clean_scheme + "://" + bare + ":" + port_part;
    call.resolved_addresses = checked.addresses;
  }

  const proxy::UpstreamReply reply = fetch_upstream(call);
  if (!reply.error.empty() || reply.too_big || reply.status != 200) {
    err_detail = "HTTP challenge returned status " + std::to_string(reply.status) + ".";
    return false;
  }
  if (proxy::matches_domain_verify_token(reply.body, verify_token)) return true;
  std::istringstream iss(reply.body);
  std::string line;
  while (std::getline(iss, line)) {
    if (proxy::matches_domain_verify_token(line, verify_token)) return true;
  }
  err_detail = "HTTP challenge response did not contain the expected verification token.";
  return false;
}

}  // namespace

DomainVerifyResult verify_custom_domain_ownership(std::string_view scheme, std::string_view host_port,
                                                  std::string_view verify_token, std::string_view method,
                                                  const DomainVerifyConfig& config,
                                                  const guard::Resolver& resolver) {
  DomainVerifyResult res;
  const std::string clean_method = method.empty() ? std::string("auto") : ascii_lower(trim_ws(method));
  const bool try_dns = clean_method == "auto" || clean_method == "dns";
  const bool try_http = clean_method == "auto" || clean_method == "http";
  if (!try_dns && !try_http) {
    res.detail = "Verification method must be auto, dns, or http.";
    return res;
  }
  if (try_dns && check_dns_txt(host_port, verify_token, config)) {
    res.ok = true;
    res.method_used = "dns";
    res.detail = "Verified via DNS TXT record.";
    return res;
  }
  std::string http_err;
  if (try_http && check_http_challenge(scheme, host_port, verify_token, config, resolver, http_err)) {
    res.ok = true;
    res.method_used = "http";
    res.detail = "Verified via HTTP well-known challenge.";
    return res;
  }
  if (try_dns && try_http) {
    res.detail = "Verification failed: expected DNS TXT " + proxy::domain_txt_record_name(host_port) + " = \"" +
                 proxy::domain_txt_record_value(verify_token) + "\" or HTTP challenge at " +
                 proxy::domain_challenge_url(scheme, host_port) + ".";
  } else if (try_dns) {
    res.detail = "DNS TXT verification failed: no matching TXT record found at " +
                 proxy::domain_txt_record_name(host_port) + ".";
  } else {
    res.detail = http_err.empty() ? "HTTP challenge verification failed." : http_err;
  }
  return res;
}

}  // namespace wormhole::http
