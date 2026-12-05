#include "proxy/custom_domain.hpp"
#include "rewriter/rewriter.hpp"
#include "rewriter/url.hpp"

#include <iostream>
#include <string>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
  if (!cond) {
    ++g_failures;
    std::cerr << "FAIL line " << line << ": " << expr << '\n';
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

void test_custom_domain_validation() {
  using namespace wormhole::proxy;

  CustomDomainSpec spec;
  std::string err;

  // Subdomain valid without prefix
  CHECK(parse_custom_domain_input("subdomain", "Browse.Embedder.TEST:443", "", "", false, spec, err));
  CHECK(spec.mode == "subdomain");
  CHECK(spec.scheme == "https");
  CHECK(spec.host == "browse.embedder.test");
  CHECK(spec.prefix.empty());
  CHECK(!spec.encode_targets);

  // Path rewrite valid from full URL input
  CHECK(parse_custom_domain_input("path_rewrite", "https://Embedder.Example/portal/sub/", "", "", true, spec, err));
  CHECK(spec.mode == "path_rewrite");
  CHECK(spec.scheme == "https");
  CHECK(spec.host == "embedder.example");
  CHECK(spec.prefix == "/portal/sub");
  CHECK(spec.encode_targets);

  // Path rewrite requires non-empty prefix
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "", "https", true, spec, err));
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "/", "https", true, spec, err));

  // Reserved prefixes rejected
  for (const char* bad_prefix : {"/p", "/frame", "/dashboard", "/admin", "/auth", "/v1", "/internal", "/.well-known"}) {
    CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", bad_prefix, "https", true, spec, err));
  }
  // Traversal and invalid chars rejected
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "/a/../b", "https", true, spec, err));
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "/a//b", "https", true, spec, err));
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "/bad space", "https", true, spec, err));
  CHECK(!parse_custom_domain_input("path_rewrite", "embedder.example", "/1/2/3/4/5", "https", true, spec, err));

  // IP literals and localhost rejected
  CHECK(!parse_custom_domain_input("subdomain", "127.0.0.1", "", "https", false, spec, err));
  CHECK(!parse_custom_domain_input("subdomain", "10.0.0.5", "", "https", false, spec, err));
  CHECK(!parse_custom_domain_input("subdomain", "[::1]", "", "https", false, spec, err));
  CHECK(!parse_custom_domain_input("subdomain", "localhost", "", "https", false, spec, err));
  CHECK(!parse_custom_domain_input("subdomain", "sub.localhost", "", "https", false, spec, err));
  CHECK(!parse_custom_domain_input("subdomain", "singlelabel", "", "https", false, spec, err));

  // Verification helpers
  CHECK(domain_txt_record_name("browse.embedder.example:8443") == "_wormhole-verify.browse.embedder.example");
  CHECK(domain_txt_record_value("whv_abc123") == "wormhole-verify=whv_abc123");
  CHECK(domain_challenge_url("https", "embedder.example") == "https://embedder.example/.well-known/wormhole-verify.txt");
  CHECK(matches_domain_verify_token("  wormhole-verify=whv_abc123 \r\n", "whv_abc123"));
  CHECK(matches_domain_verify_token("\"wormhole-verify=whv_abc123\"", "whv_abc123"));
  CHECK(matches_domain_verify_token("whv_abc123", "whv_abc123"));
  CHECK(!matches_domain_verify_token("wormhole-verify=whv_wrong", "whv_abc123"));
}

void test_encoded_target_codec_and_rewrite() {
  using namespace wormhole::rewriter;

  const std::string target = "https://target.example/dir/doc.html?k=v&n=2";
  const std::string encoded = encode_target_url(target);
  CHECK(encoded.find("target.example") == std::string::npos);
  const auto decoded = decode_target_url(encoded);
  CHECK(decoded.has_value() && *decoded == target);

  const std::string formatted =
      format_proxy_url("https://embedder.example/portal", "/p", "tok123", target + "#sec", true);
  CHECK(formatted == "https://embedder.example/portal/p/tok123/e/" + encoded + "#sec");

  const auto parsed = decode_proxy_target("e/" + encoded);
  CHECK(parsed.has_value() && *parsed == target);

  const auto with_form_query = decode_proxy_target("e/" + encode_target_url("https://target.example/s") + "?q=1");
  CHECK(with_form_query.has_value() && *with_form_query == "https://target.example/s?q=1");

  CHECK(!decode_proxy_target("e/not*valid*b64").has_value());

  Input in;
  in.body = "<a href=\"/next#frag\">next</a>";
  in.content_type = "text/html";
  in.browse_token = "tok123";
  in.public_origin = "https://embedder.example/portal";
  in.document_url = "https://target.example/start";
  in.encode_target = true;
  const Result out = rewrite(in);
  CHECK(!out.passthrough);
  CHECK(out.body.find("target.example") == std::string::npos);
  CHECK(out.body.find("https://embedder.example/portal/p/tok123/e/") != std::string::npos);
  CHECK(out.body.find("#frag\"") != std::string::npos);
}

}  // namespace

int main() {
  test_custom_domain_validation();
  test_encoded_target_codec_and_rewrite();
  if (g_failures != 0) {
    std::cerr << "custom_domain_test: " << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "custom_domain_test: PASS\n";
  return 0;
}
