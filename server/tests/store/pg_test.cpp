// Two Db connections to one PostgreSQL database behave as one shared ledger.
// Run through tests/store/pg_test.py, which starts a throwaway cluster and sets WORMHOLE_TEST_PG_URL.
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

#include "store/db.hpp"

namespace {
int failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::cerr << "FAIL " << what << '\n';
    ++failures;
  }
}
}  // namespace

int main() {
  const char* url = std::getenv("WORMHOLE_TEST_PG_URL");
  if (url == nullptr) {
    std::cout << "pg_test skipped (WORMHOLE_TEST_PG_URL unset)\n";
    return 0;
  }
  using namespace std::chrono;
  const auto now = system_clock::now();
  const auto later = now + hours(1);
  wormhole::store::Db a(url);
  wormhole::store::Db b(url);  // second host: schema creation must be idempotent and race-safe

  a.seed_embedder("emb", 1000);
  a.seed_user("usr", "emb", 1000);
  a.insert_session("tok", "emb", "usr", later, true, now);

  // State written through one connection is visible through the other.
  auto seen = b.lookup_session_with_budgets("tok", now);
  check(seen && seen->session.unrestricted && seen->budgets.user_remaining == 1000, "session visible on host B");
  check(!b.lookup_session("tok", later + seconds(1)), "expired session refused");
  check(!b.lookup_session("nope", now), "unknown token refused");

  // Concurrent debits from both hosts add up exactly and floor at zero.
  std::vector<std::thread> threads;
  for (wormhole::store::Db* db : {&a, &b}) {
    threads.emplace_back([db] {
      for (int i = 0; i < 20; ++i) db->apply_bytes("usr", "emb", 10, 15);
    });
  }
  for (auto& t : threads) t.join();
  auto budgets = a.budgets("usr", "emb");
  check(budgets.user_remaining == 0 && budgets.embedder_remaining == 0, "debits floor at 0");
  auto user = b.get_user("usr");
  check(user && user->consumed == 40 * 25, "consumed is the exact sum of both hosts");

  // Accounts, admin list, secrets.
  auto id = a.upsert_google_embedder("sub1", "Me@Example.com", "Me");
  check(id.subject == "sub1" && id.email == "Me@Example.com", "upsert embedder");
  b.upsert_google_embedder("sub1", "me@example.com", "");
  check(a.get_embedder("sub1")->name == "Me" && a.count_embedders() == 2, "upsert keeps name, no duplicate row");
  a.remember_admin("ME@example.com");
  check(b.is_saved_admin("other", "me@example.com"), "admin list shared and email case-insensitive");
  check(b.set_unlimited("sub1", true) && a.get_embedder("sub1")->unlimited, "unlimited toggles across hosts");
  check(a.set_embedder_secret("sub1", "whk_secret", "whk_secret_p"), "set secret");
  auto by_secret = b.lookup_embedder_by_secret("whk_secret");
  check(by_secret && by_secret->subject == "sub1", "secret lookup on host B");
  check(a.create_user("u2", "sub1", 5) && !b.create_user("u2", "sub1", 5), "create_user is idempotent per id");

  // Single-use OAuth state across hosts.
  a.insert_oauth_state("state", later, now);
  check(b.consume_oauth_state("state", now), "oauth state consumed on host B");
  check(!a.consume_oauth_state("state", now), "oauth state is single use");

  // Free-demo quota window.
  auto q = a.record_free_demo_usage("emb", 100, 200, now, seconds(3600));
  check(q.bytes_used == 300 && q.requests_used == 1, "quota first record");
  q = b.record_free_demo_usage("emb", 1, 1, now, seconds(3600));
  check(q.bytes_used == 302 && q.requests_used == 2, "quota accumulates across hosts");

  // Shared cookie jar across PostgreSQL hosts: Domain, Path, Secure, Max-Age, expiry cleanup.
  const auto ct0 = system_clock::time_point{seconds{1700000000}};
  std::vector<wormhole::jar::CookieMutation> cm;
  cm.push_back(*wormhole::jar::parse_set_cookie_header("usr", "www.example.com", "host=h", ct0));
  cm.push_back(*wormhole::jar::parse_set_cookie_header("usr", "www.example.com", "dom=d; Domain=example.com; Path=/app", ct0));
  cm.push_back(*wormhole::jar::parse_set_cookie_header("usr", "www.example.com", "sec=s; Secure", ct0));
  cm.push_back(*wormhole::jar::parse_set_cookie_header("usr", "www.example.com", "tmp=1; Max-Age=10", ct0));
  a.apply_cookie_mutations("usr", cm, ct0);

  auto from_b = b.load_cookies("usr", ct0 + seconds(5));
  check(wormhole::jar::build_cookie_header("https://www.example.com/app/x", from_b, ct0 + seconds(5)) ==
            "dom=d; host=h; sec=s; tmp=1",
        "pg shared cookies visible on host B over https");
  check(wormhole::jar::build_cookie_header("http://www.example.com/app/x", from_b, ct0 + seconds(5)) ==
            "dom=d; host=h; tmp=1",
        "pg Secure cookie omitted on http");
  check(wormhole::jar::build_cookie_header("https://api.example.com/app/x", from_b, ct0 + seconds(5)) == "dom=d",
        "pg Domain cookie matches subdomain");

  // Expire tmp on read from host B, verify deleted on host A even with earlier clock.
  auto after_exp = b.load_cookies("usr", ct0 + seconds(15));
  check(wormhole::jar::build_cookie_header("http://www.example.com/", after_exp, ct0 + seconds(15)) == "host=h",
        "pg expired cookie dropped on read");
  auto back_a = a.load_cookies("usr", ct0 + seconds(2));
  check(wormhole::jar::build_cookie_header("http://www.example.com/", back_a, ct0 + seconds(2)) == "host=h",
        "pg expired cookie deleted in shared store");

  // Delete host cookie via Max-Age=0 on host B, verify gone on host A.
  std::vector<wormhole::jar::CookieMutation> del;
  del.push_back(*wormhole::jar::parse_set_cookie_header("usr", "www.example.com", "host=; Max-Age=0", ct0 + seconds(16)));
  b.apply_cookie_mutations("usr", del, ct0 + seconds(16));
  auto after_del = a.load_cookies("usr", ct0 + seconds(16));
  check(wormhole::jar::build_cookie_header("http://www.example.com/", after_del, ct0 + seconds(16)) == "",
        "pg Max-Age=0 deletion visible on host A");

  // Operator trial state across PostgreSQL hosts.
  a.upsert_google_embedder("trial_pg", "trial@example.com", "TrialPG");
  a.create_user("u_trial_pg", "trial_pg", 1000);
  check(a.start_embedder_trial("trial_pg", 30, 600, now) == wormhole::store::Db::TrialStartResult::ok,
        "pg trial start on host A");
  check(b.start_embedder_trial("trial_pg", 30, 600, now) == wormhole::store::Db::TrialStartResult::already_used,
        "pg trial start rejected once-per-account on host B");
  b.apply_bytes("u_trial_pg", "trial_pg", 10, 25);
  auto tb = a.budgets("u_trial_pg", "trial_pg");
  check(tb.trial_remaining_bytes == 0 && tb.trial_ended, "pg trial debit exhausted across hosts");

  if (failures == 0) std::cout << "pg_test ok\n";
  return failures == 0 ? 0 : 1;
}
