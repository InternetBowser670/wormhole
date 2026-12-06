#include "meter/meter.hpp"
#include "store/db.hpp"

#include <iostream>
#include <stdexcept>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << file << ":" << line << " failed: " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(cond) check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

void expect_budgets(const wormhole::store::Db::Budgets& b, std::int64_t user, std::int64_t embedder,
                    const char* file, int line) {
  if (b.user_remaining != user || b.embedder_remaining != embedder) {
    std::cerr << file << ":" << line << " budgets user=" << b.user_remaining
              << " embedder=" << b.embedder_remaining << " expected " << user << " " << embedder << "\n";
    ++g_failures;
  }
}

#define EXPECT_BUDGETS(b, user, embedder) expect_budgets((b), (user), (embedder), __FILE__, __LINE__)

void test_may_start_zero() {
  using wormhole::meter::may_start;
  using wormhole::store::Db;
  CHECK(!may_start(Db::Budgets{0, 5}));
  CHECK(!may_start(Db::Budgets{5, 0}));
  CHECK(!may_start(Db::Budgets{0, 0}));
  CHECK(!may_start(Db::Budgets{-1, 5}));
  CHECK(!may_start(Db::Budgets{5, -1}));
  CHECK(may_start(Db::Budgets{1, 1}));
  CHECK(may_start(Db::Budgets{5, 0, true}));
  CHECK(!may_start(Db::Budgets{0, 0, true}));
  CHECK(!may_start(Db::Budgets{0, 5, true}));
  CHECK(!may_start(Db::Budgets{-1, 5, true}));

  Db user_empty(":memory:");
  user_empty.seed_embedder("emb", 20);
  user_empty.seed_user("usr", "emb", 0);
  CHECK(!may_start(user_empty.budgets("usr", "emb")));

  Db embedder_empty(":memory:");
  embedder_empty.seed_embedder("emb", 0);
  embedder_empty.seed_user("usr", "emb", 20);
  CHECK(!may_start(embedder_empty.budgets("usr", "emb")));
}

void test_inflight_finishes_then_refused() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("emb", 9);
  db.seed_user("usr", "emb", 8);
  CHECK(wormhole::meter::may_start(db.budgets("usr", "emb")));

  wormhole::meter::Inflight slots;
  CHECK(slots.try_acquire());
  db.apply_bytes("usr", "emb", 6, 5);
  slots.release();

  const auto after = db.budgets("usr", "emb");
  EXPECT_BUDGETS(after, 0, 0);
  CHECK(!wormhole::meter::may_start(after));
}

void test_two_charges_sum() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("emb", 300);
  db.seed_user("usr", "emb", 200);
  CHECK(wormhole::meter::may_start(db.budgets("usr", "emb")));
  db.apply_bytes("usr", "emb", 11, 13);
  db.apply_bytes("usr", "emb", 4, 6);
  const auto after = db.budgets("usr", "emb");
  EXPECT_BUDGETS(after, 166, 266);
  CHECK(wormhole::meter::may_start(after));
}

void test_inflight_cap() {
  wormhole::meter::Inflight slots;
  for (int i = 0; i < 16; ++i) {
    CHECK(slots.try_acquire());
  }
  CHECK(!slots.try_acquire());
  slots.release();
  CHECK(slots.try_acquire());
  CHECK(!slots.try_acquire());

  wormhole::meter::Inflight small(2);
  CHECK(small.try_acquire());
  CHECK(small.try_acquire());
  CHECK(!small.try_acquire());
  small.release();
  small.release();
  small.release();
  CHECK(small.try_acquire());
  CHECK(small.try_acquire());
  CHECK(!small.try_acquire());

  wormhole::meter::Inflight none(0);
  CHECK(!none.try_acquire());
  none.release();
  CHECK(!none.try_acquire());

  bool threw = false;
  try {
    wormhole::meter::Inflight bad(-1);
  } catch (const std::invalid_argument&) {
    threw = true;
  }
  CHECK(threw);
}

void test_per_session_inflight() {
  wormhole::meter::PerSessionInflight slots(1);
  CHECK(slots.try_acquire("session-a"));
  CHECK(!slots.try_acquire("session-a"));
  // Separate session has its own independent cap.
  CHECK(slots.try_acquire("session-b"));
  CHECK(!slots.try_acquire("session-b"));

  slots.release("session-a");
  CHECK(slots.try_acquire("session-a"));
  CHECK(!slots.try_acquire("session-b"));

  slots.release("session-a");
  slots.release("session-a");  // extra release is harmless
  slots.release("missing-session");
  slots.release("session-b");
  CHECK(slots.try_acquire("session-b"));

  wormhole::meter::PerSessionInflight none(0);
  CHECK(!none.try_acquire("s"));

  wormhole::meter::PerSessionInflight override_slots(16);
  CHECK(override_slots.try_acquire("demo", 1));
  CHECK(!override_slots.try_acquire("demo", 1));
  CHECK(override_slots.try_acquire("v1", 2));
  CHECK(override_slots.try_acquire("v1", 2));
  CHECK(!override_slots.try_acquire("v1", 2));
  override_slots.release("demo");
  override_slots.release("v1");
  override_slots.release("v1");

  bool threw = false;
  try {
    wormhole::meter::PerSessionInflight bad(-1);
  } catch (const std::invalid_argument&) {
    threw = true;
  }
  CHECK(threw);
}

void test_trial_evaluation() {
  using namespace std::chrono;
  using wormhole::meter::TrialPhase;
  using wormhole::meter::evaluate_trial;
  using wormhole::meter::may_start_session;
  using wormhole::store::Db;

  const auto t0 = system_clock::time_point{seconds{1700000000}};
  const std::int64_t t0_ns = duration_cast<nanoseconds>(t0.time_since_epoch()).count();

  Db::Budgets none{100, 0, false, 0, 0, false};
  CHECK(evaluate_trial(none, 600, t0) == TrialPhase::none);
  CHECK(!may_start_session(none, 600, t0));

  Db::Budgets active{100, 0, false, t0_ns, 500, false};
  CHECK(evaluate_trial(active, 600, t0 + seconds(599)) == TrialPhase::active);
  CHECK(may_start_session(active, 600, t0 + seconds(599)));
  CHECK(evaluate_trial(active, 600, t0 + seconds(600)) == TrialPhase::expired);
  CHECK(!may_start_session(active, 600, t0 + seconds(600)));

  Db::Budgets user_zero{0, 0, false, t0_ns, 500, false};
  CHECK(!may_start_session(user_zero, 600, t0 + seconds(10)));

  Db::Budgets exhausted{100, 0, false, t0_ns, 0, true};
  CHECK(evaluate_trial(exhausted, 600, t0 + seconds(10)) == TrialPhase::exhausted);
  CHECK(!may_start_session(exhausted, 600, t0 + seconds(10)));
}

}  // namespace

int main() {
  test_may_start_zero();
  test_inflight_finishes_then_refused();
  test_two_charges_sum();
  test_inflight_cap();
  test_per_session_inflight();
  test_trial_evaluation();
  if (g_failures != 0) {
    std::cerr << "meter_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "meter_test: PASS\n";
  return 0;
}
