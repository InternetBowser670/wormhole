#include "session/session.hpp"

#include <chrono>
#include <iostream>
#include <string>
#include <string_view>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << file << ":" << line << " failed: " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(cond) check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

bool is_lower_hex(std::string_view text) {
  return text.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

void test_random_and_generators() {
  CHECK(wormhole::session::random_hex(0).empty());

  const std::string h16 = wormhole::session::random_hex(16);
  const std::string h16_other = wormhole::session::random_hex(16);
  CHECK(h16.size() == 32);
  CHECK(is_lower_hex(h16));
  CHECK(h16 != h16_other);

  const std::string secret1 = wormhole::session::generate_embedder_secret();
  const std::string secret2 = wormhole::session::generate_embedder_secret();
  CHECK(secret1.rfind("whk_", 0) == 0);
  CHECK(secret1.size() == 4 + 48);
  CHECK(is_lower_hex(std::string_view(secret1).substr(4)));
  CHECK(secret1 != secret2);

  CHECK(wormhole::session::secret_prefix(secret1) == secret1.substr(0, 12));
  const std::string sample_input = std::string("whk_") + std::string(8, 'a') + std::string(4, 'b');
  CHECK(wormhole::session::secret_prefix(sample_input) == "whk_aaaaaaaa");
  CHECK(wormhole::session::secret_prefix("short") == "short");
  CHECK(wormhole::session::secret_prefix("").empty());

  const std::string user1 = wormhole::session::generate_user_id();
  const std::string user2 = wormhole::session::generate_user_id();
  CHECK(user1.rfind("usr_", 0) == 0);
  CHECK(user1.size() == 4 + 32);
  CHECK(is_lower_hex(std::string_view(user1).substr(4)));
  CHECK(user1 != user2);

  const std::string tok1 = wormhole::session::generate_browse_token();
  const std::string tok2 = wormhole::session::generate_browse_token();
  CHECK(tok1.size() == 64);
  CHECK(is_lower_hex(tok1));
  CHECK(tok1 != tok2);
}

void test_sha256_hex() {
  CHECK(wormhole::session::sha256_hex("") ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK(wormhole::session::sha256_hex("abc") ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(wormhole::session::sha256_hex("raw-session-token-9f3c") ==
        "af431cf4912baaf5a3ae8c1d66c54354733250f5e61d2520bdbec06aa3ada758");
}

void test_iso8601_and_iframe_url() {
  const auto epoch = std::chrono::system_clock::time_point{std::chrono::seconds{0}};
  CHECK(wormhole::session::format_iso8601_utc(epoch) == "1970-01-01T00:00:00Z");

  // 2026-12-02T21:30:45Z -> 1796247045
  const auto sample = std::chrono::system_clock::time_point{std::chrono::seconds{1796247045}};
  CHECK(wormhole::session::format_iso8601_utc(sample) == "2026-12-02T21:30:45Z");

  CHECK(wormhole::session::build_iframe_url("https://wormhole-api.example.com", "abc123") ==
        "https://wormhole-api.example.com/frame/?token=abc123");
  CHECK(wormhole::session::build_iframe_url("https://wormhole-api.example.com/", "abc123") ==
        "https://wormhole-api.example.com/frame/?token=abc123");
  CHECK(wormhole::session::build_iframe_url("http://127.0.0.1:8080///", "tok") ==
        "http://127.0.0.1:8080/frame/?token=tok");
}

}  // namespace

int main() {
  test_random_and_generators();
  test_sha256_hex();
  test_iso8601_and_iframe_url();
  if (g_failures != 0) {
    std::cerr << "session_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "session_test: PASS\n";
  return 0;
}
