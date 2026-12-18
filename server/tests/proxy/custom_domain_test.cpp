#include "proxy/custom_domain.hpp"
#include "rewriter/rewriter.hpp"
#include "rewriter/url.hpp"
#include "store/db.hpp"

#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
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

void test_multi_domain_storage_and_migration() {
  using namespace wormhole::store;

  const auto tmp_dir = std::filesystem::temp_directory_path() / "wormhole_multi_domain_test";
  std::filesystem::create_directories(tmp_dir);
  const auto db_file = tmp_dir / "legacy_upgrade.sqlite";
  std::error_code ec;
  std::filesystem::remove(db_file, ec);
  std::filesystem::remove(db_file.string() + "-wal", ec);
  std::filesystem::remove(db_file.string() + "-shm", ec);

  // 1. Seed a legacy database that only has embedders.custom_domain_* (no embedder_custom_domains table yet).
  {
    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(db_file.string().c_str(), &raw) == SQLITE_OK);
    const char* legacy_ddl =
        "CREATE TABLE embedders ("
        "  id TEXT PRIMARY KEY NOT NULL,"
        "  balance INTEGER NOT NULL,"
        "  email TEXT NOT NULL DEFAULT '',"
        "  name TEXT NOT NULL DEFAULT '',"
        "  unlimited INTEGER NOT NULL DEFAULT 0,"
        "  admin INTEGER NOT NULL DEFAULT 0,"
        "  secret_hash TEXT NOT NULL DEFAULT '',"
        "  secret_prefix TEXT NOT NULL DEFAULT '',"
        "  custom_domain_mode TEXT NOT NULL DEFAULT '',"
        "  custom_domain_scheme TEXT NOT NULL DEFAULT 'https',"
        "  custom_domain_host TEXT NOT NULL DEFAULT '',"
        "  custom_domain_prefix TEXT NOT NULL DEFAULT '',"
        "  custom_domain_verified INTEGER NOT NULL DEFAULT 0,"
        "  custom_domain_verify_token TEXT NOT NULL DEFAULT '',"
        "  custom_domain_encode_targets INTEGER NOT NULL DEFAULT 0"
        ");"
        "INSERT INTO embedders (id, balance, custom_domain_mode, custom_domain_scheme, custom_domain_host, "
        "  custom_domain_prefix, custom_domain_verified, custom_domain_verify_token, custom_domain_encode_targets) "
        "VALUES ('emb_legacy', 500000, 'subdomain', 'https', 'Browse.Legacy.Test', '', 1, 'whv_legacy1', 0);";
    CHECK(sqlite3_exec(raw, legacy_ddl, nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(raw);
  }

  // 2. Opening with Db migrates legacy row into embedder_custom_domains with is_default = 1.
  {
    Db db(db_file.string());
    const auto domains = db.list_embedder_custom_domains("emb_legacy");
    CHECK(domains.size() == 1);
    CHECK(domains[0].host == "browse.legacy.test");
    CHECK(domains[0].mode == "subdomain");
    CHECK(domains[0].verified);
    CHECK(domains[0].is_default);
    CHECK(db.is_verified_subdomain_host("browse.legacy.test"));

    // 3. Add two more subdomains under the same embedder, verify, switch default, and test isolation.
    CustomDomain a;
    a.mode = "subdomain";
    a.scheme = "https";
    a.host = "browse.a.test";
    a.verified = false;
    a.verify_token = "whv_a";
    CHECK(db.upsert_embedder_custom_domain("emb_legacy", a, 25) == CustomDomainWriteResult::ok);

    CustomDomain b;
    b.mode = "subdomain";
    b.scheme = "https";
    b.host = "browse.b.test";
    b.verified = false;
    b.verify_token = "whv_b";
    CHECK(db.upsert_embedder_custom_domain("emb_legacy", b, 25) == CustomDomainWriteResult::ok);

    // Unverified domain cannot be set as default.
    CHECK(db.set_default_custom_domain("emb_legacy", "browse.b.test") == CustomDomainWriteResult::unverified);
    CHECK(!db.is_verified_subdomain_host("browse.a.test"));
    CHECK(!db.is_verified_subdomain_host("browse.b.test"));

    CHECK(db.mark_custom_domain_verified("emb_legacy", "browse.a.test", "whv_a") == CustomDomainWriteResult::ok);
    CHECK(db.mark_custom_domain_verified("emb_legacy", "browse.b.test", "whv_b") == CustomDomainWriteResult::ok);
    CHECK(db.is_verified_subdomain_host("browse.a.test"));
    CHECK(db.is_verified_subdomain_host("browse.b.test"));

    // Default remains browse.legacy.test until explicitly switched.
    const auto def1 = db.get_default_embedder_custom_domain("emb_legacy");
    CHECK(def1.has_value() && def1->host == "browse.legacy.test" && def1->is_default);

    // lookup_embedder_by_custom_domain_host returns the exact matched domain row.
    const auto owner_b = db.lookup_embedder_by_custom_domain_host("browse.b.test");
    CHECK(owner_b.has_value() && owner_b->subject == "emb_legacy" && owner_b->custom_domain.host == "browse.b.test" &&
          owner_b->custom_domain.verified && !owner_b->custom_domain.is_default);

    // Global uniqueness conflict when another embedder tries to claim browse.b.test.
    db.seed_embedder("emb_other", 1000);
    CHECK(db.upsert_embedder_custom_domain("emb_other", b, 25) == CustomDomainWriteResult::conflict);

    // Switch default to browse.b.test.
    CHECK(db.set_default_custom_domain("emb_legacy", "browse.b.test") == CustomDomainWriteResult::ok);
    const auto def2 = db.get_default_embedder_custom_domain("emb_legacy");
    CHECK(def2.has_value() && def2->host == "browse.b.test" && def2->is_default);

    // Per-embedder domain cap check (cap=3 -> 4th domain fails with limit_exceeded).
    CustomDomain fourth;
    fourth.mode = "subdomain";
    fourth.scheme = "https";
    fourth.host = "browse.c.test";
    fourth.verify_token = "whv_c";
    CHECK(db.upsert_embedder_custom_domain("emb_legacy", fourth, 3) == CustomDomainWriteResult::limit_exceeded);

    // Session custom_domain_host binding and lookup_session_with_budgets resolution.
    db.seed_user("usr_multi", "emb_legacy", 100000);
    const auto now = std::chrono::system_clock::now();
    const auto exp = now + std::chrono::hours(1);
    db.insert_session("tok_a", "emb_legacy", "usr_multi", exp, true, now, "browse.a.test");
    db.insert_session("tok_b", "emb_legacy", "usr_multi", exp, true, now, "browse.b.test");
    db.insert_session("tok_prim", "emb_legacy", "usr_multi", exp, true, now, "");

    const auto sa = db.lookup_session_with_budgets("tok_a", now);
    const auto sb = db.lookup_session_with_budgets("tok_b", now);
    const auto sp = db.lookup_session_with_budgets("tok_prim", now);
    CHECK(sa.has_value() && sa->session.custom_domain_host == "browse.a.test" &&
          sa->custom_domain.host == "browse.a.test" && sa->custom_domain.active());
    CHECK(sb.has_value() && sb->session.custom_domain_host == "browse.b.test" &&
          sb->custom_domain.host == "browse.b.test" && sb->custom_domain.active());
    CHECK(sp.has_value() && sp->session.custom_domain_host.empty() && !sp->custom_domain.active());

    // Removing the default domain promotes another verified domain to default.
    CHECK(db.remove_embedder_custom_domain("emb_legacy", "browse.b.test"));
    CHECK(!db.is_verified_subdomain_host("browse.b.test"));
    const auto def3 = db.get_default_embedder_custom_domain("emb_legacy");
    CHECK(def3.has_value() && def3->is_default && def3->verified && def3->host != "browse.b.test");
  }

  std::filesystem::remove(db_file, ec);
  std::filesystem::remove(db_file.string() + "-wal", ec);
  std::filesystem::remove(db_file.string() + "-shm", ec);
}

}  // namespace

int main() {
  test_custom_domain_validation();
  test_encoded_target_codec_and_rewrite();
  test_multi_domain_storage_and_migration();
  if (g_failures != 0) {
    std::cerr << "custom_domain_test: " << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "custom_domain_test: PASS\n";
  return 0;
}
