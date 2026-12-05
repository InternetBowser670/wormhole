#include "proxy/forwarded.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << file << ":" << line << " FAIL: " << expr << '\n';
    ++g_failures;
  }
}

#define CHECK(cond) check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

using wormhole::proxy::ForwardedResult;
using wormhole::proxy::Headers;
using wormhole::proxy::TrustedProxyList;
using wormhole::proxy::canonicalize_ip;
using wormhole::proxy::normalize_host_port;
using wormhole::proxy::normalize_origin;
using wormhole::proxy::resolve_forwarded;

bool has_header(const Headers& headers, std::string_view name) {
  for (const auto& h : headers) {
    if (h.first.size() != name.size()) continue;
    bool eq = true;
    for (std::size_t i = 0; i < name.size(); ++i) {
      char a = h.first[i];
      char b = name[i];
      if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
      if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
      if (a != b) {
        eq = false;
        break;
      }
    }
    if (eq) return true;
  }
  return false;
}

void test_cidr_matching() {
  TrustedProxyList list;
  CHECK(list.empty());
  CHECK(!list.matches("127.0.0.1"));

  CHECK(list.add("127.0.0.1, 10.0.0.0/8, ::1, fd00::/8"));
  CHECK(!list.empty());

  CHECK(list.matches("127.0.0.1"));
  CHECK(!list.matches("127.0.0.2"));
  CHECK(list.matches("10.0.0.1"));
  CHECK(list.matches("10.255.255.254"));
  CHECK(!list.matches("11.0.0.1"));
  CHECK(list.matches("::1"));
  CHECK(list.matches("0:0:0:0:0:0:0:1"));
  CHECK(!list.matches("::2"));
  CHECK(list.matches("fd12:3456::1"));
  CHECK(!list.matches("fe80::1"));

  // Dual-stack IPv4-mapped IPv6 peer matches IPv4 rules.
  CHECK(list.matches("::ffff:127.0.0.1"));
  CHECK(list.matches("::ffff:10.42.0.5"));
  CHECK(!list.matches("::ffff:192.168.1.1"));

  // Invalid specs fail atomically and do not mutate the list.
  CHECK(!list.add(""));
  CHECK(!list.add("192.168.0.1/33"));
  CHECK(!list.add("192.168.0.1/-1"));
  CHECK(!list.add("::1/129"));
  CHECK(!list.add("proxy.local"));
  CHECK(!list.add("192.168.1.1,bad-entry"));
  CHECK(!list.add("192.168.1.1,"));
  CHECK(!list.matches("192.168.1.1"));

  // /0 catch-all works for both families independently.
  TrustedProxyList all_v4;
  CHECK(all_v4.add("0.0.0.0/0"));
  CHECK(all_v4.matches("203.0.113.7"));
  CHECK(!all_v4.matches("2001:db8::1"));
}

void test_canonicalize_and_host_validation() {
  std::string out;
  CHECK(canonicalize_ip("127.0.0.1", out) && out == "127.0.0.1");
  CHECK(canonicalize_ip("::ffff:127.0.0.1", out) && out == "127.0.0.1");
  CHECK(canonicalize_ip("2001:0db8:0000:0000::1", out) && out == "2001:db8::1");
  CHECK(!canonicalize_ip("not-an-ip", out));

  CHECK(normalize_host_port("API.Example.COM", out) && out == "api.example.com");
  CHECK(normalize_host_port("api.example.com:8443", out) && out == "api.example.com:8443");
  CHECK(normalize_host_port("127.0.0.1:8080", out) && out == "127.0.0.1:8080");
  CHECK(normalize_host_port("[2001:db8::1]:8443", out) && out == "[2001:db8::1]:8443");
  CHECK(normalize_host_port("x", out) && out == "x");

  CHECK(!normalize_host_port("", out));
  CHECK(!normalize_host_port("evil.com/path", out));
  CHECK(!normalize_host_port("user@evil.com", out));
  CHECK(!normalize_host_port("evil.com:0", out));
  CHECK(!normalize_host_port("evil.com:70000", out));
  CHECK(!normalize_host_port("bad host", out));
  CHECK(!normalize_host_port("evil.com\r\nX-Injected: 1", out));

  CHECK(normalize_origin("https", "api.example.com:443") == "https://api.example.com");
  CHECK(normalize_origin("http", "api.example.com:80") == "http://api.example.com");
  CHECK(normalize_origin("https", "api.example.com:8443") == "https://api.example.com:8443");
}

void test_untrusted_peer_strips_forwarded() {
  TrustedProxyList trusted;
  CHECK(trusted.add("10.0.0.0/8"));

  Headers headers = {
      {"Host", "127.0.0.1:8080"},
      {"Accept", "text/html"},
      {"X-Forwarded-For", "198.51.100.77"},
      {"X-Forwarded-Proto", "https"},
      {"X-Forwarded-Host", "api.evil.example"},
      {"Forwarded", "for=198.51.100.77;proto=https;host=api.evil.example"},
  };
  ForwardedResult res = resolve_forwarded("127.0.0.1", headers, trusted, "http://127.0.0.1:8080");
  CHECK(!res.trusted_peer);
  CHECK(!res.bad_forwarded_header);
  CHECK(res.peer_ip == "127.0.0.1");
  CHECK(res.client_ip == "127.0.0.1");
  CHECK(res.proto == "http");
  CHECK(res.host == "127.0.0.1:8080");
  CHECK(res.effective_origin == "http://127.0.0.1:8080");
  CHECK(!has_header(headers, "x-forwarded-for"));
  CHECK(!has_header(headers, "x-forwarded-proto"));
  CHECK(!has_header(headers, "x-forwarded-host"));
  CHECK(!has_header(headers, "forwarded"));
  CHECK(has_header(headers, "accept"));
  CHECK(has_header(headers, "host"));
}

void test_trusted_peer_resolution() {
  TrustedProxyList trusted;
  CHECK(trusted.add("127.0.0.1,10.0.0.0/8,::1"));

  // Spoofed leftmost XFF entry is ignored; right-to-left stops at rightmost untrusted IP.
  {
    Headers headers = {
        {"X-Forwarded-For", "1.2.3.4, 203.0.113.5, 10.0.0.12"},
        {"X-Forwarded-Proto", "https"},
        {"X-Forwarded-Host", "Wormhole-API.Example.com:443"},
    };
    ForwardedResult res = resolve_forwarded("::ffff:127.0.0.1", headers, trusted, "http://127.0.0.1:8080");
    CHECK(res.trusted_peer);
    CHECK(!res.bad_forwarded_header);
    CHECK(res.peer_ip == "127.0.0.1");
    CHECK(res.client_ip == "203.0.113.5");
    CHECK(res.proto == "https");
    CHECK(res.host == "wormhole-api.example.com");
    CHECK(res.effective_origin == "https://wormhole-api.example.com");
  }

  // Multiple X-Forwarded-For headers combined in order, with IPv6 client + port.
  {
    Headers headers = {
        {"X-Forwarded-For", "9.9.9.9"},
        {"X-Forwarded-For", "[2001:db8::42]:54321, 10.1.2.3"},
        {"X-Forwarded-Proto", "http, https"},
        {"X-Forwarded-Host", "spoof.example, api.real.example:8443"},
    };
    ForwardedResult res = resolve_forwarded("10.0.0.5", headers, trusted, "http://127.0.0.1:8080");
    CHECK(res.trusted_peer);
    CHECK(!res.bad_forwarded_header);
    CHECK(res.client_ip == "2001:db8::42");
    CHECK(res.proto == "https");
    CHECK(res.host == "api.real.example:8443");
    CHECK(res.effective_origin == "https://api.real.example:8443");
  }

  // All entries trusted -> picks leftmost trusted client IP.
  {
    Headers headers = {{"X-Forwarded-For", "10.0.0.2, 10.0.0.3"}};
    ForwardedResult res = resolve_forwarded("10.0.0.4", headers, trusted, "http://127.0.0.1:8080");
    CHECK(res.trusted_peer);
    CHECK(res.client_ip == "10.0.0.2");
  }

  // Malformed X-Forwarded-Proto / X-Forwarded-Host from trusted peer flags bad_forwarded_header.
  {
    Headers headers = {{"X-Forwarded-Proto", "javascript"}};
    ForwardedResult res = resolve_forwarded("127.0.0.1", headers, trusted, "http://127.0.0.1:8080");
    CHECK(res.trusted_peer);
    CHECK(res.bad_forwarded_header);
  }
  {
    Headers headers = {{"X-Forwarded-Host", "evil.example/inject"}};
    ForwardedResult res = resolve_forwarded("127.0.0.1", headers, trusted, "http://127.0.0.1:8080");
    CHECK(res.trusted_peer);
    CHECK(res.bad_forwarded_header);
  }
}

}  // namespace

int main() {
  test_cidr_matching();
  test_canonicalize_and_host_validation();
  test_untrusted_peer_strips_forwarded();
  test_trusted_peer_resolution();
  if (g_failures != 0) {
    std::cerr << "forwarded_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "forwarded_test: PASS\n";
  return 0;
}
