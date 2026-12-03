#include "store/db.hpp"

#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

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

void test_charge_floors_at_zero() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("emb", 100);
  db.seed_user("usr", "emb", 15);
  db.apply_bytes("usr", "emb", 10, 9);
  EXPECT_BUDGETS(db.budgets("usr", "emb"), 0, 81);
  db.apply_bytes("usr", "emb", 3, 4);
  EXPECT_BUDGETS(db.budgets("usr", "emb"), 0, 74);

  wormhole::store::Db both(":memory:");
  both.seed_embedder("emb", 9);
  both.seed_user("usr", "emb", 8);
  both.apply_bytes("usr", "emb", 6, 5);
  EXPECT_BUDGETS(both.budgets("usr", "emb"), 0, 0);
}

void test_two_charges_sum() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("emb", 300);
  db.seed_user("usr", "emb", 200);
  db.apply_bytes("usr", "emb", 11, 13);
  db.apply_bytes("usr", "emb", 4, 6);
  EXPECT_BUDGETS(db.budgets("usr", "emb"), 166, 266);
  db.apply_bytes("usr", "emb", 0, 0);
  EXPECT_BUDGETS(db.budgets("usr", "emb"), 166, 266);

  db.seed_user("other", "emb", 40);
  db.apply_bytes("usr", "emb", 5, 5);
  EXPECT_BUDGETS(db.budgets("usr", "emb"), 156, 256);
  EXPECT_BUDGETS(db.budgets("other", "emb"), 40, 256);
}

void test_quoted_ids_and_rejections() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("e'1", 30);
  db.seed_user("u'1", "e'1", 20);
  db.apply_bytes("u'1", "e'1", 2, 3);
  EXPECT_BUDGETS(db.budgets("u'1", "e'1"), 15, 25);

  bool saw_invalid = false;
  try {
    db.apply_bytes("u'1", "e'1", -1, 4);
  } catch (const std::invalid_argument&) {
    saw_invalid = true;
  }
  CHECK(saw_invalid);
  EXPECT_BUDGETS(db.budgets("u'1", "e'1"), 15, 25);

  saw_invalid = false;
  try {
    db.apply_bytes("u'1", "e'1", 1, -4);
  } catch (const std::invalid_argument&) {
    saw_invalid = true;
  }
  CHECK(saw_invalid);

  bool saw_overflow = false;
  try {
    db.apply_bytes("u'1", "e'1", std::numeric_limits<std::int64_t>::max(), 1);
  } catch (const std::overflow_error&) {
    saw_overflow = true;
  }
  CHECK(saw_overflow);
  EXPECT_BUDGETS(db.budgets("u'1", "e'1"), 15, 25);

  bool saw_missing = false;
  try {
    db.apply_bytes("no-such-user", "e'1", 1, 1);
  } catch (const std::runtime_error&) {
    saw_missing = true;
  }
  CHECK(saw_missing);
  EXPECT_BUDGETS(db.budgets("u'1", "e'1"), 15, 25);
}

void test_session_lookup() {
  wormhole::store::Db db(":memory:");
  const auto now = std::chrono::system_clock::now();
  const auto expiry = now + std::chrono::hours(1);
  db.insert_session("live-token", "emb-live", "user-live", expiry);
  db.insert_session("other-token", "emb-other", "user-other", expiry);
  db.insert_session("old-token", "emb-old", "user-old", now - std::chrono::hours(1));
  db.insert_session("edge-token", "emb-edge", "user-edge", now);

  const auto live = db.lookup_session("live-token", now);
  if (!live) {
    CHECK(false);
  } else {
    CHECK(live->embedder_id == "emb-live");
    CHECK(live->user_id == "user-live");
    CHECK(live->expiry == expiry);
  }
  const auto later = db.lookup_session("live-token", now + std::chrono::minutes(30));
  CHECK(later.has_value());
  CHECK(!db.lookup_session("live-token", expiry).has_value());
  CHECK(!db.lookup_session("live-token", now + std::chrono::hours(2)).has_value());

  const auto other = db.lookup_session("other-token", now);
  if (!other) {
    CHECK(false);
  } else {
    CHECK(other->embedder_id == "emb-other");
    CHECK(other->user_id == "user-other");
  }

  CHECK(!db.lookup_session("old-token", now).has_value());
  CHECK(!db.lookup_session("edge-token", now).has_value());
  CHECK(!db.lookup_session("missing-token", now).has_value());
}

struct SqliteCloser {
  sqlite3* db = nullptr;
  ~SqliteCloser() {
    if (db != nullptr) {
      sqlite3_close(db);
    }
  }
};

struct FileCleanup {
  const char* path;
  ~FileCleanup() { std::remove(path); }
};

std::string column_text(sqlite3_stmt* stmt, int column) {
  const auto* text = sqlite3_column_text(stmt, column);
  if (text == nullptr) {
    return {};
  }
  const int n = sqlite3_column_bytes(stmt, column);
  return std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(n));
}

void test_hash_and_consumed_on_disk() {
  const char* path = "byte_ledger_test.sqlite";
  std::remove(path);
  [[maybe_unused]] FileCleanup cleanup{path};
  const char* token = "raw-session-token-9f3c";
  const std::string block(64, 'x');
  const auto now = std::chrono::system_clock::now();
  const auto expiry = now + std::chrono::hours(1);
  {
    wormhole::store::Db db(path);
    db.seed_embedder("emb", 1000);
    db.seed_user("usr", "emb", 10);
    db.apply_bytes("usr", "emb", 40, 30);
    db.apply_bytes("usr", "emb", 5, 5);
    EXPECT_BUDGETS(db.budgets("usr", "emb"), 0, 920);
    db.insert_session("", "emb-empty", "user-empty", expiry);
    db.insert_session("abc", "emb-abc", "user-abc", expiry);
    db.insert_session(token, "emb", "usr", expiry);
    db.insert_session(block, "emb-block", "user-block", expiry);
    const auto live = db.lookup_session(token, now);
    if (!live) {
      CHECK(false);
    } else {
      CHECK(live->embedder_id == "emb");
      CHECK(live->user_id == "usr");
      CHECK(live->expiry == expiry);
    }
  }

  SqliteCloser raw;
  CHECK(sqlite3_open(path, &raw.db) == SQLITE_OK);
  if (raw.db != nullptr) {
    sqlite3_stmt* user_stmt = nullptr;
    CHECK(sqlite3_prepare_v2(raw.db,
                             "SELECT embedder_id, remaining, consumed FROM users WHERE id = ?",
                             -1, &user_stmt, nullptr) == SQLITE_OK);
    sqlite3_bind_text(user_stmt, 1, "usr", -1, SQLITE_STATIC);
    CHECK(sqlite3_step(user_stmt) == SQLITE_ROW);
    CHECK(column_text(user_stmt, 0) == "emb");
    CHECK(sqlite3_column_int64(user_stmt, 1) == 0);
    CHECK(sqlite3_column_int64(user_stmt, 2) == 80);
    sqlite3_finalize(user_stmt);

    sqlite3_stmt* emb_stmt = nullptr;
    CHECK(sqlite3_prepare_v2(raw.db, "SELECT balance FROM embedders WHERE id = ?", -1, &emb_stmt, nullptr) ==
          SQLITE_OK);
    sqlite3_bind_text(emb_stmt, 1, "emb", -1, SQLITE_STATIC);
    CHECK(sqlite3_step(emb_stmt) == SQLITE_ROW);
    CHECK(sqlite3_column_int64(emb_stmt, 0) == 920);
    sqlite3_finalize(emb_stmt);

    sqlite3_stmt* session_stmt = nullptr;
    CHECK(sqlite3_prepare_v2(raw.db, "SELECT token_hash, embedder_id, user_id FROM sessions ORDER BY embedder_id",
                             -1, &session_stmt, nullptr) == SQLITE_OK);
    int rows = 0;
    while (sqlite3_step(session_stmt) == SQLITE_ROW) {
      ++rows;
      const std::string hash = column_text(session_stmt, 0);
      const std::string embedder = column_text(session_stmt, 1);
      CHECK(hash.size() == 64);
      CHECK(hash.find_first_not_of("0123456789abcdef") == std::string::npos);
      if (embedder == "emb-empty") {
        CHECK(hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
      } else if (embedder == "emb-abc") {
        CHECK(hash == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
      } else if (embedder == "emb") {
        CHECK(hash == "af431cf4912baaf5a3ae8c1d66c54354733250f5e61d2520bdbec06aa3ada758");
        CHECK(column_text(session_stmt, 2) == "usr");
      } else if (embedder == "emb-block") {
        CHECK(hash == "7ce100971f64e7001e8fe5a51973ecdfe1ced42befe7ee8d5fd6219506b5393c");
      } else {
        CHECK(false);
      }
    }
    CHECK(rows == 4);
    sqlite3_finalize(session_stmt);
    sqlite3_close(raw.db);
    raw.db = nullptr;
  }

  std::string blob;
  {
    std::ifstream in(path, std::ios::binary);
    blob.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  }
  CHECK(blob.find(token) == std::string::npos);
  CHECK(blob.find(std::string(32, 'x')) == std::string::npos);
}

void test_dashboard_session_delete() {
  wormhole::store::Db db(":memory:");
  db.seed_embedder("emb-1", 0);
  const auto now = std::chrono::system_clock::now();
  db.insert_dashboard_session("dash-tok-1", "emb-1", "csrf-1", now + std::chrono::hours(1));
  CHECK(db.lookup_dashboard_session("dash-tok-1", now).has_value());
  db.delete_dashboard_session("dash-tok-1");
  CHECK(!db.lookup_dashboard_session("dash-tok-1", now).has_value());
}

void test_free_demo_sessions() {
  const char* path = "free_demo_session_test.sqlite";
  std::remove(path);
  [[maybe_unused]] FileCleanup cleanup{path};
  const auto now = std::chrono::system_clock::now();
  const auto expiry = now + std::chrono::minutes(10);
  {
    wormhole::store::Db db(path);
    db.insert_free_demo_session("expired-tok", "emb-a", now - std::chrono::seconds(1), now);
    db.insert_free_demo_session("edge-tok", "emb-a", now, now);
    db.insert_free_demo_session("valid-tok-1", "emb-a", expiry, now);
    db.insert_free_demo_session("valid-tok-2", "emb-a", expiry, now);
    db.insert_free_demo_session("other-emb-tok", "emb-b", expiry, now);

    // Expired and boundary (expiry == now) are rejected; valid tokens return embedder_id + expiry.
    CHECK(!db.lookup_free_demo_session("expired-tok", now).has_value());
    CHECK(!db.lookup_free_demo_session("edge-tok", now).has_value());
    CHECK(!db.lookup_free_demo_session("missing-tok", now).has_value());

    const auto got1 = db.lookup_free_demo_session("valid-tok-1", now);
    CHECK(got1.has_value());
    if (got1) {
      CHECK(got1->embedder_id == "emb-a");
      CHECK(got1->expiry == expiry);
    }
    CHECK(db.lookup_free_demo_session("valid-tok-1", now + std::chrono::minutes(9)).has_value());
    CHECK(!db.lookup_free_demo_session("valid-tok-1", expiry).has_value());

    // Inserting a new session for emb-a prunes previously expired sessions for emb-a.
    db.insert_free_demo_session("future-tok", "emb-a", now + std::chrono::minutes(20), expiry);
    CHECK(!db.lookup_free_demo_session("valid-tok-1", now).has_value());  // pruned!
    CHECK(db.lookup_free_demo_session("future-tok", expiry).has_value());
    // emb-b's session is untouched.
    CHECK(db.lookup_free_demo_session("other-emb-tok", now).has_value());

    // Revoking all sessions for emb-a removes future-tok while keeping emb-b's session.
    db.revoke_free_demo_sessions("emb-a");
    CHECK(!db.lookup_free_demo_session("future-tok", expiry).has_value());
    CHECK(db.lookup_free_demo_session("other-emb-tok", now).has_value());
  }

  // Verify raw token is not stored in SQLite (only SHA-256 hex hash).
  std::string blob;
  {
    std::ifstream in(path, std::ios::binary);
    blob.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  }
  CHECK(blob.find("other-emb-tok") == std::string::npos);
}

void test_free_demo_quotas() {
  wormhole::store::Db db(":memory:");
  const auto t0 = std::chrono::system_clock::now();
  const auto window = std::chrono::hours(24);

  // Unknown embedder returns zeroed quota with window_start = now.
  const auto empty = db.get_free_demo_quota("emb-q", t0, window);
  CHECK(empty.bytes_used == 0);
  CHECK(empty.requests_used == 0);
  CHECK(empty.window_start == t0);

  // First usage sets window_start = t0.
  const auto q1 = db.record_free_demo_usage("emb-q", 120, 880, t0, window);
  CHECK(q1.bytes_used == 1000);
  CHECK(q1.requests_used == 1);
  CHECK(q1.window_start == t0);

  // Second usage inside window accumulates and preserves window_start = t0.
  const auto t1 = t0 + std::chrono::hours(3);
  const auto q2 = db.record_free_demo_usage("emb-q", 0, 512, t1, window);
  CHECK(q2.bytes_used == 1512);
  CHECK(q2.requests_used == 2);
  CHECK(q2.window_start == t0);

  const auto read_mid = db.get_free_demo_quota("emb-q", t1, window);
  CHECK(read_mid.bytes_used == 1512);
  CHECK(read_mid.requests_used == 2);
  CHECK(read_mid.window_start == t0);

  // At or past window_start + window_duration, get returns zeroed quota with window_start = now.
  const auto t_rollover = t0 + window;
  const auto read_expired = db.get_free_demo_quota("emb-q", t_rollover, window);
  CHECK(read_expired.bytes_used == 0);
  CHECK(read_expired.requests_used == 0);
  CHECK(read_expired.window_start == t_rollover);

  // Recording usage at or past rollover resets window_start = now and starts fresh.
  const auto q3 = db.record_free_demo_usage("emb-q", 50, 150, t_rollover, window);
  CHECK(q3.bytes_used == 200);
  CHECK(q3.requests_used == 1);
  CHECK(q3.window_start == t_rollover);

  // Separate embedder has independent quota.
  const auto other = db.get_free_demo_quota("emb-other", t_rollover, window);
  CHECK(other.bytes_used == 0);
  CHECK(other.requests_used == 0);

  // Negative sizes throw invalid_argument without mutating quota.
  bool saw_invalid = false;
  try {
    db.record_free_demo_usage("emb-q", -1, 10, t_rollover, window);
  } catch (const std::invalid_argument&) {
    saw_invalid = true;
  }
  CHECK(saw_invalid);
  const auto after_err = db.get_free_demo_quota("emb-q", t_rollover, window);
  CHECK(after_err.bytes_used == 200);
  CHECK(after_err.requests_used == 1);
}

}  // namespace

int main() {
  test_charge_floors_at_zero();
  test_two_charges_sum();
  test_quoted_ids_and_rejections();
  test_session_lookup();
  test_hash_and_consumed_on_disk();
  test_dashboard_session_delete();
  test_free_demo_sessions();
  test_free_demo_quotas();
  if (g_failures != 0) {
    std::cerr << "store_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "store_test: PASS\n";
  return 0;
}
