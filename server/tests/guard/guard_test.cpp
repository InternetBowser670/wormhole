#include "guard.hpp"

#include <iostream>
#include <string>
#include <utility>
#include <vector>

// Calls check_url only. The resolver is a fake; these tests do not use the network.

namespace {

using wormhole::guard::Address;
using wormhole::guard::CheckResult;
using wormhole::guard::HostPortCheckResult;
using wormhole::guard::Resolver;
using wormhole::guard::Verdict;
using wormhole::guard::check_host_port_with_addresses;
using wormhole::guard::check_url;
using wormhole::guard::check_url_with_addresses;

int g_failed = 0;
int g_passed = 0;

void expect(bool cond, const std::string& name) {
  if (cond) {
    ++g_passed;
    return;
  }
  std::cerr << "FAIL " << name << "\n";
  ++g_failed;
}

Address v4(std::string numeric) { return Address{4, std::move(numeric)}; }

Address v6(std::string numeric) { return Address{6, std::move(numeric)}; }

struct Calls {
  int n = 0;
  std::string seen;

  Resolver resolver(std::vector<Address> addrs) {
    return [this, addrs = std::move(addrs)](std::string_view host) {
      ++n;
      seen.assign(host.begin(), host.end());
      return addrs;
    };
  }
};

void literal(const char* url, Verdict want) {
  Calls calls;
  const Verdict got = check_url(url, calls.resolver({v4("10.255.255.255")}));
  expect(got == want, std::string(url) + " verdict");
  expect(calls.n == 0, std::string(url) + " does not resolve");
}

void named(const char* url, std::vector<Address> addrs, Verdict want, const char* host,
           const char* name) {
  Calls calls;
  const Verdict got = check_url(url, calls.resolver(std::move(addrs)));
  expect(got == want, std::string(name) + " verdict");
  expect(calls.n == 1, std::string(name) + " resolves once");
  if (calls.seen != host) {
    std::cerr << "FAIL " << name << " host got '" << calls.seen << "' want '" << host << "'\n";
    ++g_failed;
  } else {
    ++g_passed;
  }
}

}  // namespace

int main() {
  const char* refuse_literals[] = {
      "http://127.0.0.1/",
      "http://127.0.0.1:8080/admin",
      "http://127.0.0.0/",
      "http://127.255.255.255/",
      "http://10.0.0.0/",
      "http://10.0.0.1/",
      "http://10.255.255.255/",
      "http://10.1.2.3/a?b=1#c",
      "http://172.16.0.0/",
      "http://172.16.5.5/",
      "http://172.31.255.255/",
      "http://192.168.0.0/",
      "http://192.168.0.1/",
      "http://192.168.1.1:8080/admin",
      "http://192.168.255.255/",
      "http://192.168.1/",
      "http://169.254.0.0/",
      "http://169.254.169.254/",
      "http://169.254.255.255/",
      "http://0.0.0.0/",
      "http://0.0.0.0:80/",
      "http://0.1.2.3/",
      "http://0.255.255.255/",
      "http://0/",
      "http://0177.0.0.1/",
      "http://0x7f.0.0.1/",
      "http://0x7f.0x0.0x0.0x1/",
      "http://0x7f000001/",
      "http://2130706433/",
      "http://127.1/",
      "http://10.1/",
      "http://127.000.000.001/",
      "http://011.1.1.1/",
      "http://%31%32%37%2e%30%2e%30%2e%31/",
      "http://127.0.0.1%2e/",
      "http://127.0.0.1%00.example.com/",
      "http://8.8.8.8@127.0.0.1/",
      "http://8.8.8.8@10.0.0.1/",
      "http://user@name@127.0.0.1/",
      "http://user:pass@10.1.2.3/secret",
      "http://[::1]/",
      "http://[::1]:443/",
      "http://[::]/",
      "http://[::]:80/",
      "http://[0:0:0:0:0:0:0:0]/",
      "http://[0:0:0:0:0:0:0:1]/",
      "http://[0000:0000:0000:0000:0000:0000:0000:0001]/",
      "http://[::0.0.0.1]/",
      "http://[fc00::]/",
      "http://[fc00::1]/",
      "http://[fd00::1]/",
      "http://[fdff::]/",
      "http://[fd12:3456:789a:1::1]/",
      "http://[fe80::]/",
      "http://[fe80::1]/",
      "http://[fe80::1%25eth0]/",
      "http://[febf::]/",
      "http://[febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/",
      "http://[::ffff:127.0.0.1]/",
      "http://[::ffff:0.0.0.1]/",
      "http://[::ffff:10.0.0.1]/",
      "http://[::ffff:172.16.0.1]/",
      "http://[::ffff:192.168.0.1]/",
      "http://[::ffff:192.168.1.50]/",
      "http://[::FFFF:192.168.1.1]/",
      "http://[::ffff:169.254.169.254]/",
      "http://[::ffff:0.0.0.0]/",
      "http://[::ffff:7f00:1]/",
      "http://[0:0:0:0:0:ffff:10.0.0.1]/",
      "http://[::7f00:1]/",
      "http://[::127.0.0.1]/",
      "http://[2002:7f00:1::]/",
      "http://[2002:a00:1::]/",
      "http://[2002:c0a8:1::]/",
      "http://[64:ff9b::7f00:1]/",
      "http://[64:ff9b::10.0.0.1]/",
      "http://user:secret@[::1]/",
  };
  for (const char* url : refuse_literals) literal(url, Verdict::refuse);

  const char* allow_literals[] = {
      "http://8.8.8.8/",
      "http://8.8.8.8",
      "https://1.1.1.1/",
      "https://1.1.1.1/dns-query",
      "HTTP://8.8.8.8",
      "HtTpS://1.1.1.1/x",
      "http://8.8.8.8/path?q=1#f",
      "http://1.0.0.0/",
      "http://9.255.255.255/",
      "http://11.0.0.0/",
      "http://126.255.255.255/",
      "http://128.0.0.0/",
      "http://172.15.255.255/",
      "http://172.32.0.0/",
      "http://172.32.0.1/",
      "http://192.167.255.255/",
      "http://192.169.0.0/",
      "http://169.253.255.255/",
      "http://169.255.0.0/",
      "http://8.8.4.4/",
      "http://9.9.9.9/",
      "http://1.2.3.4/",
      "http://08.8.8.8/",
      "http://8.8.8/",
      "http://8.8/",
      "http://0x08080808/",
      "http://134744072/",
      "http://%38%2e%38%2e%38%2e%38/",
      "http://8.8.8.8%2e/",
      "http://user:pass@8.8.8.8/",
      "http://user:pass@8.8.8.8:53/dns",
      "http://user@name@8.8.8.8/",
      "https://1.1.1.1:443/x",
      "http://[2001:4860:4860::8888]/",
      "https://[2001:4860:4860::8888]",
      "http://[2001:4860:4860::8888]:443/path?q=1#frag",
      "http://[2001:4860:4860:0:0:0:0:8888]/",
      "http://[2001:4860:4860:0000:0000:0000:0000:8888]/",
      "http://[2001:db8:85a3::8a2e:370:7334]/",
      "http://[2001:db8:85a3:0:0:8a2e:370:7334]/",
      "http://[::ffff:8.8.8.8]/",
      "http://[::ffff:1.1.1.1]/",
      "http://[::ffff:172.15.255.255]/",
      "http://[::ffff:808:808]/",
      "http://[::ffff:0808:0808]/",
      "http://[::8.8.8.8]/",
      "http://[::808:808]/",
      "http://[2002:808:808::]/",
      "http://[2002:0808:0808::]/",
      "http://[64:ff9b::8.8.8.8]/",
      "http://[64:ff9b::808:808]/",
      "http://[fbff::1]/",
      "http://[fe00::1]/",
      "http://[fe7f::]/",
      "http://user:pass@[2001:4860:4860::8888]:443/a?b=1#c",
  };
  for (const char* url : allow_literals) literal(url, Verdict::allow);

  const char* bad_urls[] = {
      "file:///etc/passwd",
      "FILE:///etc/passwd",
      "ftp://8.8.8.8/",
      "ftp://127.0.0.1/",
      "ftp://[::1]/",
      "ws://example.com/",
      "ws://8.8.8.8/",
      "WS://example.com",
      "wss://example.com/socket",
      "example.com",
      "example.com/path",
      "//example.com/a",
      "http://",
      "https://",
      "",
      "javascript:alert(1)",
      "http://[::1",
      "http://[gggg::]/",
      "http://8.8.8.8:65536/",
      "http://8.8.8.8:99999/",
      "http://8.8.8.8:80a/",
      "http://example.com%zz/",
      " http://8.8.8.8/",
      "http://8.8.8.8/a\\b",
      "http://[::1]:/",
      "http:///etc/passwd",
  };
  for (const char* url : bad_urls) literal(url, Verdict::refuse);

  named("https://example.com/path",
        {v4("8.8.8.8"), v4("1.1.1.1"), v6("2001:4860:4860::8888")}, Verdict::allow,
        "example.com", "public name");
  named("https://login.example/callback?code=1", {v4("10.1.2.3")}, Verdict::refuse,
        "login.example", "redirect target resolves private");
  named("https://dual.example/a", {v4("8.8.8.8"), v4("10.0.0.1")}, Verdict::refuse, "dual.example",
        "mixed public then private");
  named("https://dual2.example/a", {v4("192.168.1.1"), v4("1.1.1.1")}, Verdict::refuse,
        "dual2.example", "mixed private then public");
  named("https://dual6.example/a", {v4("8.8.8.8"), v6("fd00::1")}, Verdict::refuse, "dual6.example",
        "mixed public v4 and private v6");
  named("https://empty.example/", {}, Verdict::refuse, "empty.example", "empty resolution");
  named("http://localhost/x", {v4("127.0.0.1")}, Verdict::refuse, "localhost",
        "localhost resolves loopback");
  named("http://localhost/y", {v6("::1")}, Verdict::refuse, "localhost", "localhost resolves ::1");
  named("https://meta.example/latest", {v4("169.254.169.254")}, Verdict::refuse, "meta.example",
        "name resolves link-local");
  named("https://mapped.example/", {v6("::ffff:10.0.0.1")}, Verdict::refuse, "mapped.example",
        "name resolves mapped private");
  named("https://mapped.example/ok", {v6("::ffff:8.8.8.8")}, Verdict::allow, "mapped.example",
        "name resolves mapped public");
  named("https://link.example/", {v6("fe80::1%12")}, Verdict::refuse, "link.example",
        "name resolves scoped link-local");
  named("https://Example.COM./path?q=1", {v4("1.1.1.1")}, Verdict::allow, "example.com",
        "case and trailing dot");
  named("http://ex%61mple.com/y", {v4("8.8.8.8")}, Verdict::allow, "example.com",
        "percent-decoded name");
  named("http://user:pass@cdn.example:8443/x?y=1#z", {v4("8.8.4.4"), v6("2001:4860:4860::8888")},
        Verdict::allow, "cdn.example", "userinfo and port stripped");
  named("https://bad.example/", {v4("8.8.8.8"), Address{4, "999.999.999.999"}}, Verdict::refuse,
        "bad.example", "unparsable address");
  named("https://fam.example/", {Address{4, "::1"}}, Verdict::refuse, "fam.example",
        "family mismatch");
  named("https://fam6.example/", {Address{6, "8.8.8.8"}}, Verdict::refuse, "fam6.example",
        "v6 family with v4 text");
  named("https://emptyaddr.example/", {Address{4, ""}}, Verdict::refuse, "emptyaddr.example",
        "empty numeric");
  named("https://weird.example/", {Address{99, "8.8.8.8"}}, Verdict::refuse, "weird.example",
        "unknown family");
  named("https://zero.example/", {v4("0.0.0.0")}, Verdict::refuse, "zero.example",
        "name resolves unspecified");
  named("https://ula.example/", {v6("fc00::1")}, Verdict::refuse, "ula.example",
        "name resolves ula");

  {
    Resolver empty;
    expect(check_url("http://8.8.8.8/", empty) == Verdict::allow, "literal ignores empty resolver");
    expect(check_url("http://example.com/", empty) == Verdict::refuse, "name without resolver refuses");
  }

  {
    Calls calls;
    const CheckResult lit4 = check_url_with_addresses("http://0x08080808/", calls.resolver({}));
    expect(lit4.verdict == Verdict::allow && lit4.addresses.size() == 1 && lit4.addresses[0].family == 4 &&
               lit4.addresses[0].numeric == "8.8.8.8",
           "canonical ipv4 literal pinned");
    const CheckResult lit6 = check_url_with_addresses("https://[2001:4860:4860:0:0:0:0:8888]/", calls.resolver({}));
    expect(lit6.verdict == Verdict::allow && lit6.addresses.size() == 1 && lit6.addresses[0].family == 6 &&
               lit6.addresses[0].numeric == "2001:4860:4860:0:0:0:0:8888",
           "canonical ipv6 literal pinned");
    const CheckResult res =
        check_url_with_addresses("https://example.com/", calls.resolver({v4("8.8.8.8"), v4("1.1.1.1")}));
    expect(res.verdict == Verdict::allow && res.addresses.size() == 2 && res.addresses[0].numeric == "8.8.8.8" &&
               res.addresses[1].numeric == "1.1.1.1",
           "resolved addresses returned for pinning");
    const CheckResult bad =
        check_url_with_addresses("https://rebinding.example/", calls.resolver({v4("8.8.8.8"), v4("127.0.0.1")}));
    expect(bad.verdict == Verdict::refuse && bad.addresses.empty(), "mixed resolution returns no addresses");
  }

  {
    const char* bad_hp[] = {
        "127.0.0.1:443",
        "10.0.0.1:443",
        "172.16.0.5:80",
        "192.168.1.1:443",
        "169.254.169.254:80",
        "0.0.0.0:443",
        "0177.0.0.1:443",
        "0x7f000001:443",
        "[::1]:443",
        "[::]:443",
        "[fc00::1]:443",
        "[fe80::1]:443",
        "[::ffff:127.0.0.1]:443",
        "example.com",
        "example.com:0",
        "example.com:65536",
        "https://example.com:443",
        "user@example.com:443",
        "example.com:443/path",
    };
    for (const char* spec : bad_hp) {
      Calls calls;
      const HostPortCheckResult r = check_host_port_with_addresses(spec, calls.resolver({v4("1.1.1.1")}));
      expect(r.verdict == Verdict::refuse && r.addresses.empty(), std::string("host_port refuse ") + spec);
      expect(calls.n == 0, std::string("host_port no resolve ") + spec);
    }

    Calls calls;
    const HostPortCheckResult lit4 = check_host_port_with_addresses("1.1.1.1:443", calls.resolver({}));
    expect(lit4.verdict == Verdict::allow && lit4.host == "1.1.1.1" && lit4.port == 443 &&
               lit4.addresses.size() == 1 && lit4.addresses[0].numeric == "1.1.1.1" && calls.n == 0,
           "host_port public ipv4 literal");

    const HostPortCheckResult lit6 =
        check_host_port_with_addresses("[2606:4700:4700::1111]:443", calls.resolver({}));
    expect(lit6.verdict == Verdict::allow && lit6.port == 443 && lit6.addresses.size() == 1 &&
               lit6.addresses[0].family == 6 && calls.n == 0,
           "host_port public ipv6 literal");

    Calls dns_ok;
    const HostPortCheckResult ok = check_host_port_with_addresses(
        "Example.COM:8443", dns_ok.resolver({v4("93.184.216.34"), v6("2606:2800:220:1:248:1893:25c8:1946")}));
    expect(ok.verdict == Verdict::allow && ok.host == "example.com" && ok.port == 8443 &&
               ok.addresses.size() == 2 && dns_ok.n == 1 && dns_ok.seen == "example.com",
           "host_port public dns pinned");

    Calls dns_priv;
    const HostPortCheckResult priv = check_host_port_with_addresses(
        "internal.example:443", dns_priv.resolver({v4("93.184.216.34"), v4("10.0.0.5")}));
    expect(priv.verdict == Verdict::refuse && priv.addresses.empty() && dns_priv.n == 1,
           "host_port refuses mixed private dns");
  }

  if (g_failed != 0) {
    std::cerr << g_failed << " checks failed\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
