#include "jar.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

int g_failed = 0;

std::string show(std::string_view text) {
  std::string out;
  for (unsigned char c : text) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c < 32 || c > 126) {
      constexpr char kHex[] = "0123456789abcdef";
      out += "\\x";
      out += kHex[c >> 4];
      out += kHex[c & 0x0f];
    } else {
      out += static_cast<char>(c);
    }
  }
  return out;
}

void expect(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << "FAIL " << file << ":" << line << " " << expr << "\n";
    ++g_failed;
  }
}

void expect_eq(const std::string& got, const std::string& want, const char* file, int line) {
  if (got != want) {
    std::cerr << "FAIL " << file << ":" << line << "\n  got:    [" << show(got) << "]\n  expect: ["
              << show(want) << "]\n";
    ++g_failed;
  }
}

#define EXPECT(cond) expect(static_cast<bool>(cond), #cond, __FILE__, __LINE__)
#define EXPECT_EQ(got, want) expect_eq((got), (want), __FILE__, __LINE__)

using clock_type = std::chrono::system_clock;

clock_type::time_point at_unix(std::int64_t seconds) {
  return clock_type::time_point{std::chrono::seconds{seconds}};
}

const auto kT0 = at_unix(1700000000);

void test_two_users_and_two_jars() {
  wormhole::jar::Jar jar;
  jar.store("user-a", "example.com", "session=aaa", kT0);
  jar.store("user-b", "example.com", "session=bbb", kT0);
  jar.store("user-a", "example.com", "lang=en", kT0);
  EXPECT_EQ(jar.cookie_header("user-a", "https://example.com/", kT0), "session=aaa; lang=en");
  EXPECT_EQ(jar.cookie_header("user-b", "https://example.com/any", kT0), "session=bbb");
  EXPECT_EQ(jar.cookie_header("user-c", "https://example.com/", kT0), "");
  EXPECT_EQ(jar.cookie_header("User-a", "https://example.com/", kT0), "");

  // The same user on later calls of this jar still sees the cookies.
  EXPECT_EQ(jar.cookie_header("user-a", "https://example.com/later", kT0), "session=aaa; lang=en");

  wormhole::jar::Jar other;
  EXPECT_EQ(other.cookie_header("user-a", "https://example.com/", kT0), "");
  other.store("user-a", "example.com", "session=zzz", kT0);
  EXPECT_EQ(other.cookie_header("user-a", "https://example.com/", kT0), "session=zzz");
  EXPECT_EQ(jar.cookie_header("user-a", "https://example.com/", kT0), "session=aaa; lang=en");
}

void test_domain_and_host_only() {
  wormhole::jar::Jar host_only;
  host_only.store("u", "www.example.com", "h=1", kT0);
  EXPECT_EQ(host_only.cookie_header("u", "https://www.example.com/any", kT0), "h=1");
  EXPECT_EQ(host_only.cookie_header("u", "https://WWW.Example.COM/any", kT0), "h=1");
  EXPECT_EQ(host_only.cookie_header("u", "https://example.com/", kT0), "");
  EXPECT_EQ(host_only.cookie_header("u", "https://a.www.example.com/", kT0), "");
  EXPECT_EQ(host_only.cookie_header("u", "https://other.example.com/", kT0), "");
  EXPECT_EQ(host_only.cookie_header("u", "https://www.example.com.evil.test/", kT0), "");

  wormhole::jar::Jar domain;
  domain.store("u", "www.example.com", "host=1", kT0);
  domain.store("u", "www.example.com", "dom=1; Domain=example.com", kT0);
  EXPECT_EQ(domain.cookie_header("u", "https://www.example.com/", kT0), "host=1; dom=1");
  EXPECT_EQ(domain.cookie_header("u", "https://example.com/", kT0), "dom=1");
  EXPECT_EQ(domain.cookie_header("u", "https://api.example.com/v", kT0), "dom=1");
  EXPECT_EQ(domain.cookie_header("u", "https://notexample.com/", kT0), "");
  EXPECT_EQ(domain.cookie_header("u", "https://example.org/", kT0), "");
  EXPECT_EQ(domain.cookie_header("u", "https://example.com.evil.test/", kT0), "");
  EXPECT_EQ(domain.cookie_header("u", "https://api.www.example.com/", kT0), "dom=1");

  domain.store("u", "a.example.com", "sib=1; Domain=b.example.com", kT0);
  domain.store("u", "evil.com", "x=1; Domain=example.com", kT0);
  EXPECT_EQ(domain.cookie_header("u", "https://b.example.com/", kT0), "dom=1");
  EXPECT_EQ(domain.cookie_header("u", "https://evil.com/", kT0), "");
  EXPECT_EQ(domain.cookie_header("u", "https://example.com/", kT0), "dom=1");

  domain.store("u", "www.example.com", "dot=1; Domain=.Example.COM", kT0);
  EXPECT_EQ(domain.cookie_header("u", "https://api.example.com/", kT0), "dom=1; dot=1");

  wormhole::jar::Jar scoped;
  scoped.store("u", "www.example.com", "w=1; Domain=www.example.com", kT0);
  EXPECT_EQ(scoped.cookie_header("u", "https://www.example.com/", kT0), "w=1");
  EXPECT_EQ(scoped.cookie_header("u", "https://a.www.example.com/", kT0), "w=1");
  EXPECT_EQ(scoped.cookie_header("u", "https://example.com/", kT0), "");
  EXPECT_EQ(scoped.cookie_header("u", "https://api.example.com/", kT0), "");
  scoped.store("u", "other.example.com", "no=1; Domain=www.example.com", kT0);
  EXPECT_EQ(scoped.cookie_header("u", "https://www.example.com/", kT0), "w=1");

  // Same name, domain, and path: a Domain cookie replaces the host-only cookie.
  wormhole::jar::Jar replace;
  replace.store("u", "example.com", "a=host", kT0);
  replace.store("u", "example.com", "a=dom; Domain=example.com", kT0);
  EXPECT_EQ(replace.cookie_header("u", "https://www.example.com/", kT0), "a=dom");
  EXPECT_EQ(replace.cookie_header("u", "https://example.com/", kT0), "a=dom");

  wormhole::jar::Jar replace_back;
  replace_back.store("u", "example.com", "a=dom; Domain=example.com", kT0);
  replace_back.store("u", "example.com", "a=host", kT0);
  EXPECT_EQ(replace_back.cookie_header("u", "https://www.example.com/", kT0), "");
  EXPECT_EQ(replace_back.cookie_header("u", "https://example.com/", kT0), "a=host");

  wormhole::jar::Jar last_attr;
  last_attr.store("u", "www.example.com",
                  "a=1; Domain=notexample.com; Domain=example.com; Path=/nope; Path=/yes", kT0);
  EXPECT_EQ(last_attr.cookie_header("u", "https://example.com/yes", kT0), "a=1");
  EXPECT_EQ(last_attr.cookie_header("u", "https://example.com/nope", kT0), "");
  EXPECT_EQ(last_attr.cookie_header("u", "https://notexample.com/yes", kT0), "");
}

void test_path() {
  wormhole::jar::Jar jar;
  jar.store("u", "example.com", "root=1", kT0);
  jar.store("u", "example.com", "docs=1; Path=/docs", kT0);
  jar.store("u", "example.com", "deep=1; Path=/docs/api", kT0);
  jar.store("u", "example.com", "slash=1; Path=/docs/", kT0);

  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docs/api/v1", kT0),
            "deep=1; slash=1; docs=1; root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docs/api", kT0), "deep=1; slash=1; docs=1; root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docs", kT0), "docs=1; root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docs/", kT0), "slash=1; docs=1; root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docsomething", kT0), "root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/", kT0), "root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com", kT0), "root=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/docs/api?x=1#y", kT0),
            "deep=1; slash=1; docs=1; root=1");

  // No Path attribute: empty request-uri path defaults to "/".
  wormhole::jar::Jar fallback;
  fallback.store("u", "example.com", "a=1", kT0);
  EXPECT_EQ(fallback.cookie_header("u", "https://example.com/", kT0), "a=1");
  EXPECT_EQ(fallback.cookie_header("u", "https://example.com/dir/file", kT0), "a=1");

  // A Path that does not start with '/' is ignored and the default is used.
  fallback.store("u", "example.com", "b=1; Path=docs", kT0);
  EXPECT_EQ(fallback.cookie_header("u", "https://example.com/other", kT0), "a=1; b=1");

  wormhole::jar::Jar reset;
  reset.store("u", "example.com", "a=1; Path=/secret; Path=relative", kT0);
  EXPECT_EQ(reset.cookie_header("u", "https://example.com/secret", kT0), "a=1");
  EXPECT_EQ(reset.cookie_header("u", "https://example.com/other", kT0), "a=1");

  wormhole::jar::Jar sensitive;
  sensitive.store("u", "example.com", "a=1; Path=/Foo", kT0);
  EXPECT_EQ(sensitive.cookie_header("u", "https://example.com/Foo/bar", kT0), "a=1");
  EXPECT_EQ(sensitive.cookie_header("u", "https://example.com/foo/bar", kT0), "");
}

void test_secure() {
  wormhole::jar::Jar jar;
  jar.store("u", "example.com", "plain=1", kT0);
  jar.store("u", "example.com", "secret=1; Secure", kT0);
  EXPECT_EQ(jar.cookie_header("u", "http://example.com/a", kT0), "plain=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/a", kT0), "plain=1; secret=1");
  EXPECT_EQ(jar.cookie_header("u", "HTTP://example.com/a", kT0), "plain=1");
  EXPECT_EQ(jar.cookie_header("u", "HTTPS://Example.COM/a", kT0), "plain=1; secret=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com:8443/a", kT0), "plain=1; secret=1");
  EXPECT_EQ(jar.cookie_header("u", "https://user:secret@example.com/a", kT0), "plain=1; secret=1");
  EXPECT_EQ(jar.cookie_header("u", "ftp://example.com/a", kT0), "");

  jar.store("u", "example.com", "also=1; secure; HttpOnly; SameSite=Lax", kT0);
  EXPECT_EQ(jar.cookie_header("u", "http://example.com/a", kT0), "plain=1");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/a", kT0), "plain=1; secret=1; also=1");
}

void test_expiry_on_read() {
  wormhole::jar::Jar max_age;
  max_age.store("u", "example.com", "e=1; Max-Age=100", kT0);
  max_age.store("u", "example.com", "keep=1; Max-Age=1000", kT0);
  EXPECT_EQ(max_age.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{99}), "e=1; keep=1");
  EXPECT_EQ(max_age.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{100}), "keep=1");
  // Deleted, not hidden: an earlier clock does not bring it back.
  EXPECT_EQ(max_age.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{50}), "keep=1");

  wormhole::jar::Jar other_host;
  other_host.store("a", "a.example", "drop=1; Max-Age=5", kT0);
  other_host.store("b", "b.example", "keep=1; Max-Age=100", kT0);
  EXPECT_EQ(other_host.cookie_header("b", "https://b.example/", kT0 + std::chrono::seconds{5}), "keep=1");
  EXPECT_EQ(other_host.cookie_header("a", "https://a.example/", kT0), "");

  wormhole::jar::Jar expires;
  expires.store("u", "example.com", "e=1; Expires=Tue, 14 Nov 2023 22:13:30 GMT", kT0);
  EXPECT_EQ(expires.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{9}), "e=1");
  EXPECT_EQ(expires.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{10}), "");
  EXPECT_EQ(expires.cookie_header("u", "https://example.com/", kT0), "");

  wormhole::jar::Jar past;
  past.store("u", "example.com", "e=1; Max-Age=1000", kT0);
  past.store("u", "example.com", "e=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT", kT0);
  EXPECT_EQ(past.cookie_header("u", "https://example.com/", kT0), "");

  past.store("u", "example.com", "e=1", kT0);
  past.store("u", "example.com", "e=1; Expires=Sun, 06 Nov 1994 08:49:37 GMT", kT0);
  EXPECT_EQ(past.cookie_header("u", "https://example.com/", kT0), "");

  past.store("u", "example.com", "e=1", kT0);
  past.store("u", "example.com", "e=1; Expires=Sun Nov  6 08:49:37 1994", kT0);
  EXPECT_EQ(past.cookie_header("u", "https://example.com/", kT0), "");

  past.store("u", "example.com", "e=1", kT0);
  past.store("u", "example.com", "e=1; Expires=Sunday, 06-Nov-94 08:49:37 GMT", kT0);
  EXPECT_EQ(past.cookie_header("u", "https://example.com/", kT0), "");

  wormhole::jar::Jar future;
  future.store("u", "example.com", "e=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT", kT0);
  EXPECT_EQ(future.cookie_header("u", "https://example.com/", kT0), "e=1");
  EXPECT_EQ(future.cookie_header("u", "https://example.com/", at_unix(4070908800)), "");
  EXPECT_EQ(future.cookie_header("u", "https://example.com/", kT0), "");

  // No Expires and no Max-Age: kept across later reads. The jar is not a browse token.
  wormhole::jar::Jar session;
  session.store("u", "example.com", "s=1", kT0);
  EXPECT_EQ(session.cookie_header("u", "https://example.com/", at_unix(4070908800)), "s=1");
}

void test_max_age_deletion() {
  wormhole::jar::Jar jar;
  jar.store("u", "example.com", "e=1; Path=/", kT0);
  jar.store("u", "example.com", "e=1; Path=/other", kT0);
  jar.store("u", "example.com", "e=gone; Max-Age=0", kT0);
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/", kT0), "");
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/other", kT0), "e=1");

  jar.store("u", "example.com", "e=1; Path=/other; Max-Age=-1", kT0);
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/other", kT0), "");

  // Max-Age wins over Expires, whichever comes first.
  wormhole::jar::Jar precedence;
  precedence.store("u", "example.com",
                   "e=1; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT", kT0);
  EXPECT_EQ(precedence.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{9}), "e=1");
  precedence.store("u", "example.com",
                   "e=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT; Max-Age=0", kT0);
  EXPECT_EQ(precedence.cookie_header("u", "https://example.com/", kT0), "");

  wormhole::jar::Jar boundary;
  boundary.store("u", "example.com", "e=1; Max-Age=10", kT0);
  EXPECT_EQ(boundary.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{9}), "e=1");
  EXPECT_EQ(boundary.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{10}), "");
}

void test_order_and_parse() {
  wormhole::jar::Jar jar;
  jar.store("u", "example.com", "a=1", kT0);
  jar.store("u", "example.com", "b=1", kT0 + std::chrono::seconds{10});
  jar.store("u", "example.com", "a=2", kT0 + std::chrono::seconds{20});
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{20}), "a=2; b=1");

  jar.store("u", "example.com", "tok=abc=def", kT0 + std::chrono::seconds{20});
  jar.store("u", "example.com", "q=\"v\"", kT0 + std::chrono::seconds{20});
  EXPECT_EQ(jar.cookie_header("u", "https://example.com/", kT0 + std::chrono::seconds{20}),
            "a=2; b=1; tok=abc=def; q=\"v\"");

  wormhole::jar::Jar spaced;
  spaced.store("u", "WWW.Example.COM", "  id = 42 ; Domain = Example.COM ; Path = /p ; Secure ", kT0);
  EXPECT_EQ(spaced.cookie_header("u", "https://example.com/p", kT0), "id=42");
  EXPECT_EQ(spaced.cookie_header("u", "https://www.example.com/p/q", kT0), "id=42");
  EXPECT_EQ(spaced.cookie_header("u", "http://example.com/p", kT0), "");
  EXPECT_EQ(spaced.cookie_header("u", "https://example.com/other", kT0), "");
  EXPECT_EQ(spaced.cookie_header("u", "https://example.com/pfoo", kT0), "");

  wormhole::jar::Jar junk;
  junk.store("u", "example.com", "", kT0);
  junk.store("u", "example.com", "novalue", kT0);
  junk.store("u", "example.com", "=x", kT0);
  junk.store("u", "example.com", "ok=yes", kT0);
  EXPECT_EQ(junk.cookie_header("u", "https://example.com/", kT0), "ok=yes");
  EXPECT_EQ(junk.cookie_header("u", "not a url", kT0), "");

  wormhole::jar::Jar addresses;
  addresses.store("u", "203.0.113.10", "a=1", kT0);
  addresses.store("u", "203.0.113.10", "b=1; Domain=113.10", kT0);
  addresses.store("u", "example.com:8443", "p=1", kT0);
  EXPECT_EQ(addresses.cookie_header("u", "http://203.0.113.10/x", kT0), "a=1");
  EXPECT_EQ(addresses.cookie_header("u", "http://203.0.113.11/x", kT0), "");
  EXPECT_EQ(addresses.cookie_header("u", "https://example.com/a", kT0), "p=1");

  addresses.store("u", "[2001:db8::1]", "v=1", kT0);
  EXPECT_EQ(addresses.cookie_header("u", "https://[2001:db8::1]/z", kT0), "v=1");
  EXPECT_EQ(addresses.cookie_header("u", "https://[2001:DB8::1]/z", kT0), "v=1");
  EXPECT_EQ(addresses.cookie_header("u", "https://[2001:db8::2]/z", kT0), "");
}

void test_export_import() {
  wormhole::jar::Jar jar;
  jar.store("alice", "www.example.com", "host=h", kT0);
  jar.store("alice", "www.example.com", "wide=w; Domain=example.com; Path=/app; Secure; Max-Age=50", kT0);
  jar.store("bob", "example.com", "id=bob; Path=/a", kT0);
  jar.store("alice", "example.com", "sess=1", kT0);
  jar.store("alice", "example.com", "nl=line1\nline2", kT0);

  const std::string blob = jar.export_state();
  EXPECT_EQ(jar.export_state(), blob);
  wormhole::jar::Jar copy = wormhole::jar::Jar::import_state(blob);
  EXPECT_EQ(copy.export_state(), blob);

  EXPECT_EQ(jar.cookie_header("alice", "https://www.example.com/app/x", kT0), "wide=w; host=h");
  EXPECT_EQ(copy.cookie_header("alice", "https://www.example.com/app/x", kT0), "wide=w; host=h");
  EXPECT_EQ(copy.cookie_header("alice", "http://www.example.com/app/x", kT0), "host=h");
  EXPECT_EQ(copy.cookie_header("alice", "https://api.example.com/app", kT0), "wide=w");
  EXPECT_EQ(copy.cookie_header("alice", "https://example.com/", kT0), "sess=1; nl=line1\nline2");
  EXPECT_EQ(copy.cookie_header("alice", "https://example.com/app", kT0), "wide=w; sess=1; nl=line1\nline2");
  EXPECT_EQ(copy.cookie_header("bob", "https://example.com/a", kT0), "id=bob");
  EXPECT_EQ(copy.cookie_header("bob", "https://example.com/a/b", kT0), "id=bob");
  EXPECT_EQ(copy.cookie_header("bob", "https://example.com/ab", kT0), "");
  EXPECT_EQ(copy.cookie_header("bob", "https://www.example.com/a", kT0), "");
  EXPECT_EQ(copy.cookie_header("alice", "https://example.com/a", kT0), "sess=1; nl=line1\nline2");

  copy.store("alice", "example.com", "sess=changed", kT0);
  EXPECT_EQ(jar.cookie_header("alice", "https://example.com/", kT0), "sess=1; nl=line1\nline2");
  EXPECT_EQ(copy.cookie_header("alice", "https://example.com/", kT0), "sess=changed; nl=line1\nline2");

  wormhole::jar::Jar later = wormhole::jar::Jar::import_state(blob);
  EXPECT_EQ(later.cookie_header("alice", "https://api.example.com/app", kT0 + std::chrono::seconds{49}),
            "wide=w");
  EXPECT_EQ(later.cookie_header("alice", "https://api.example.com/app", kT0 + std::chrono::seconds{50}), "");
  EXPECT_EQ(later.cookie_header("alice", "https://api.example.com/app", kT0 + std::chrono::seconds{10}), "");
  EXPECT_EQ(jar.cookie_header("alice", "https://api.example.com/app", kT0 + std::chrono::seconds{49}), "wide=w");

  wormhole::jar::Jar empty;
  wormhole::jar::Jar round = wormhole::jar::Jar::import_state(empty.export_state());
  EXPECT_EQ(round.cookie_header("u", "https://example.com/", kT0), "");
  round.store("u", "example.com", "n=1", kT0);
  EXPECT_EQ(empty.cookie_header("u", "https://example.com/", kT0), "");

  bool threw = false;
  try {
    auto ignored = wormhole::jar::Jar::import_state("nope");
    (void)ignored;
  } catch (const std::invalid_argument&) {
    threw = true;
  }
  EXPECT(threw);
}

}  // namespace

int main() {
  test_two_users_and_two_jars();
  test_domain_and_host_only();
  test_path();
  test_secure();
  test_expiry_on_read();
  test_max_age_deletion();
  test_order_and_parse();
  test_export_import();
  if (g_failed != 0) {
    std::cerr << g_failed << " failure(s)\n";
    return 1;
  }
  std::cout << "ok\n";
  return 0;
}
