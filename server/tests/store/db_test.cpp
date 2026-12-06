#include "store/db.hpp"

#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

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

void test_v1_embedder_controls_and_users() {
  const char* path = "v1_store_test.sqlite";
  std::remove(path);
  [[maybe_unused]] FileCleanup cleanup{path};

  // Create a legacy-schema database without secret_hash/secret_prefix/unrestricted to verify migration.
  {
    SqliteCloser raw;
    CHECK(sqlite3_open(path, &raw.db) == SQLITE_OK);
    CHECK(sqlite3_exec(raw.db,
                       "CREATE TABLE embedders (id TEXT PRIMARY KEY NOT NULL, balance INTEGER NOT NULL);"
                       "CREATE TABLE users (id TEXT PRIMARY KEY NOT NULL, embedder_id TEXT NOT NULL, "
                       "remaining INTEGER NOT NULL, consumed INTEGER NOT NULL);"
                       "CREATE TABLE sessions (token_hash TEXT PRIMARY KEY NOT NULL, embedder_id TEXT NOT NULL, "
                       "user_id TEXT NOT NULL, expiry_ns INTEGER NOT NULL);"
                       "INSERT INTO embedders (id, balance) VALUES ('legacy-emb', 500);",
                       nullptr, nullptr, nullptr) == SQLITE_OK);
  }

  const std::string raw_secret = "whk_0123456789abcdef0123456789abcdef0123456789abcdef";
  const std::string prefix = "whk_01234567";
  const auto now = std::chrono::system_clock::now();
  const auto expiry = now + std::chrono::hours(1);

  {
    wormhole::store::Db db(path);
    const auto legacy = db.get_embedder("legacy-emb");
    CHECK(legacy.has_value());
    if (legacy) {
      CHECK(legacy->balance == 500);
      CHECK(!legacy->has_secret);
      CHECK(legacy->secret_prefix.empty());
    }

    // set_embedder_balance rejects missing and negative, does not insert.
    CHECK(!db.set_embedder_balance("missing-emb", 100));
    CHECK(!db.get_embedder("missing-emb").has_value());
    CHECK(!db.set_embedder_balance("legacy-emb", -1));
    CHECK(db.set_embedder_balance("legacy-emb", 2048));
    CHECK(db.get_embedder("legacy-emb")->balance == 2048);

    // set_embedder_secret hashes secret, rejects missing embedder / empty secret.
    CHECK(!db.set_embedder_secret("missing-emb", raw_secret, prefix));
    CHECK(!db.set_embedder_secret("legacy-emb", "", prefix));
    CHECK(db.set_embedder_secret("legacy-emb", raw_secret, prefix));

    const auto with_secret = db.get_embedder("legacy-emb");
    CHECK(with_secret.has_value() && with_secret->has_secret && with_secret->secret_prefix == prefix);

    // lookup_embedder_by_secret
    CHECK(!db.lookup_embedder_by_secret("").has_value());
    CHECK(!db.lookup_embedder_by_secret("whk_wrong").has_value());
    const auto found_emb = db.lookup_embedder_by_secret(raw_secret);
    CHECK(found_emb.has_value() && found_emb->subject == "legacy-emb" && found_emb->has_secret &&
          found_emb->secret_prefix == prefix);

    // upsert_google_embedder preserves secret_hash / secret_prefix and populates them.
    const auto upserted = db.upsert_google_embedder("legacy-emb", "legacy@example.com", "Legacy");
    CHECK(upserted.has_secret && upserted.secret_prefix == prefix);
    CHECK(db.lookup_embedder_by_secret(raw_secret).has_value());

    // create_user / get_user / list_users_for_embedder
    CHECK(!db.create_user("u1", "missing-emb", 100));
    CHECK(!db.create_user("u1", "legacy-emb", -5));
    CHECK(db.create_user("u1", "legacy-emb", 1000));
    CHECK(!db.create_user("u1", "legacy-emb", 2000));  // duplicate rejected
    CHECK(db.create_user("u2", "legacy-emb", 500));
    db.seed_embedder("other-emb", 100);
    CHECK(db.create_user("u3", "other-emb", 300));

    const auto got_u1 = db.get_user("u1");
    CHECK(got_u1.has_value() && got_u1->embedder_id == "legacy-emb" && got_u1->remaining == 1000 &&
          got_u1->consumed == 0);
    CHECK(!db.get_user("missing-user").has_value());

    const auto legacy_users = db.list_users_for_embedder("legacy-emb");
    CHECK(legacy_users.size() == 2 && legacy_users[0].id == "u1" && legacy_users[1].id == "u2");
    const auto other_users = db.list_users_for_embedder("other-emb");
    CHECK(other_users.size() == 1 && other_users[0].id == "u3");

    // insert_session unrestricted flag and token_hash population.
    db.insert_session("restricted-tok", "legacy-emb", "u1", expiry);
    db.insert_session("unrestricted-tok", "legacy-emb", "u1", expiry, true);

    const auto r_sess = db.lookup_session("restricted-tok", now);
    CHECK(r_sess.has_value() && !r_sess->unrestricted && r_sess->token_hash.size() == 64);
    const auto u_sess = db.lookup_session("unrestricted-tok", now);
    CHECK(u_sess.has_value() && u_sess->unrestricted && u_sess->token_hash.size() == 64);

    const auto u_with_budgets = db.lookup_session_with_budgets("unrestricted-tok", now);
    CHECK(u_with_budgets.has_value() && u_with_budgets->session.unrestricted &&
          u_with_budgets->session.token_hash == u_sess->token_hash);
  }

  // Verify raw secret is never stored plaintext on disk.
  std::string blob;
  {
    std::ifstream in(path, std::ios::binary);
    blob.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  }
  CHECK(blob.find(raw_secret) == std::string::npos);
}

void test_expired_row_pruning() {
  const char* path = "prune_test.sqlite";
  std::remove(path);
  [[maybe_unused]] FileCleanup cleanup{path};
  const auto t0 = std::chrono::system_clock::now();
  const auto past = t0 - std::chrono::seconds(10);
  const auto future = t0 + std::chrono::hours(1);

  {
    wormhole::store::Db db(path);
    db.insert_session("s-old", "emb", "usr", past, false, t0 - std::chrono::seconds(20));
    db.insert_session("s-live", "emb", "usr", future, true, t0);
    db.insert_oauth_state("st-old", past, t0 - std::chrono::seconds(20));
    db.insert_oauth_state("st-live", future, t0);
    db.insert_dashboard_session("d-old", "emb", "c1", past, t0 - std::chrono::seconds(20));
    db.insert_dashboard_session("d-live", "emb", "c2", future, t0);

    CHECK(!db.lookup_session("s-old", t0).has_value());
    CHECK(db.lookup_session("s-live", t0).has_value());
    CHECK(!db.consume_oauth_state("st-old", t0));
    CHECK(db.consume_oauth_state("st-live", t0));
    CHECK(!db.lookup_dashboard_session("d-old", t0).has_value());
    CHECK(db.lookup_dashboard_session("d-live", t0).has_value());
  }

  SqliteCloser raw;
  CHECK(sqlite3_open(path, &raw.db) == SQLITE_OK);
  auto count_rows = [&](const char* table) {
    sqlite3_stmt* stmt = nullptr;
    const std::string sql = std::string("SELECT COUNT(*) FROM ") + table;
    CHECK(sqlite3_prepare_v2(raw.db, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW);
    const int n = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return n;
  };
  CHECK(count_rows("sessions") == 1);
  CHECK(count_rows("oauth_states") == 0);
  CHECK(count_rows("dashboard_sessions") == 1);
}

void test_sqlite_wal_and_shared_cookies() {
  const char* path = "shared_cookies_wal_test.sqlite";
  std::remove(path);
  std::remove("shared_cookies_wal_test.sqlite-wal");
  std::remove("shared_cookies_wal_test.sqlite-shm");
  [[maybe_unused]] FileCleanup cleanup{path};

  const auto t0 = std::chrono::system_clock::time_point{std::chrono::seconds{1700000000}};
  {
    wormhole::store::Db host_a(path);
    wormhole::store::Db host_b(path);

    // Verify WAL mode and busy_timeout on the SQLite file.
    SqliteCloser raw;
    CHECK(sqlite3_open(path, &raw.db) == SQLITE_OK);
    sqlite3_stmt* jm = nullptr;
    CHECK(sqlite3_prepare_v2(raw.db, "PRAGMA journal_mode", -1, &jm, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(jm) == SQLITE_ROW);
    CHECK(column_text(jm, 0) == "wal");
    sqlite3_finalize(jm);

    // Host A stores host-only, Domain, Path, Secure, Expires, and Max-Age cookies.
    std::vector<wormhole::jar::CookieMutation> batch;
    auto push_cookie = [&](std::string_view user, std::string_view host, std::string_view line,
                           std::chrono::system_clock::time_point now) {
      if (auto parsed = wormhole::jar::parse_set_cookie_header(user, host, line, now)) {
        batch.push_back(std::move(*parsed));
      }
    };
    push_cookie("alice", "www.example.com", "host=h", t0);
    push_cookie("alice", "www.example.com", "dom=d; Domain=example.com; Path=/", t0);
    push_cookie("alice", "www.example.com", "deep=p; Domain=example.com; Path=/app", t0);
    push_cookie("alice", "www.example.com", "sec=s; Secure", t0);
    push_cookie("alice", "www.example.com", "short=1; Max-Age=10", t0);
    push_cookie("alice", "www.example.com", "exp=1; Expires=Tue, 14 Nov 2023 22:13:40 GMT", t0);
    host_a.apply_cookie_mutations("alice", batch, t0);

    // Host B reads them immediately from the shared SQLite WAL store.
    auto loaded_b = host_b.load_cookies("alice", t0 + std::chrono::seconds{5});
    CHECK(wormhole::jar::build_cookie_header("http://www.example.com/app/x", loaded_b, t0 + std::chrono::seconds{5}) ==
          "deep=p; host=h; dom=d; short=1; exp=1");
    CHECK(wormhole::jar::build_cookie_header("https://www.example.com/app/x", loaded_b, t0 + std::chrono::seconds{5}) ==
          "deep=p; host=h; dom=d; sec=s; short=1; exp=1");
    CHECK(wormhole::jar::build_cookie_header("https://api.example.com/app/x", loaded_b, t0 + std::chrono::seconds{5}) ==
          "deep=p; dom=d");
    CHECK(host_b.load_cookies("bob", t0).empty());

    // Reading at t0 + 15s deletes expired cookies (short expired at t0+10, keep exp until t0+20).
    auto after_short = host_b.load_cookies("alice", t0 + std::chrono::seconds{15});
    CHECK(wormhole::jar::build_cookie_header("http://www.example.com/", after_short, t0 + std::chrono::seconds{15}) ==
          "host=h; dom=d; exp=1");
    // Deleted on read: an earlier clock does NOT resurrect `short`.
    auto earlier = host_a.load_cookies("alice", t0 + std::chrono::seconds{2});
    CHECK(wormhole::jar::build_cookie_header("http://www.example.com/", earlier, t0 + std::chrono::seconds{2}) ==
          "host=h; dom=d; exp=1");

    // Host B deletes `dom` with Max-Age=0 and updates `host` value preserving creation order.
    std::vector<wormhole::jar::CookieMutation> updates;
    updates.push_back(*wormhole::jar::parse_set_cookie_header("alice", "www.example.com", "dom=; Domain=example.com; Max-Age=0", t0 + std::chrono::seconds{16}));
    updates.push_back(*wormhole::jar::parse_set_cookie_header("alice", "www.example.com", "host=h2", t0 + std::chrono::seconds{16}));
    host_b.apply_cookie_mutations("alice", updates, t0 + std::chrono::seconds{16});

    auto after_del = host_a.load_cookies("alice", t0 + std::chrono::seconds{16});
    CHECK(wormhole::jar::build_cookie_header("http://www.example.com/", after_del, t0 + std::chrono::seconds{16}) ==
          "host=h2; exp=1");

    // Concurrent WAL writes + reads across separate connections sharing one SQLite file.
    host_a.seed_embedder("wal-emb", 10000);
    host_a.seed_user("wal-usr", "wal-emb", 10000);
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([&, t] {
        wormhole::store::Db conn(path);
        for (int i = 0; i < 25; ++i) {
          conn.apply_bytes("wal-usr", "wal-emb", 10, 15);
          std::vector<wormhole::jar::CookieMutation> cm;
          cm.push_back(*wormhole::jar::parse_set_cookie_header(
              "wal-usr", "example.com", "k" + std::to_string(t) + "=" + std::to_string(i), t0));
          conn.apply_cookie_mutations("wal-usr", cm, t0);
          (void)conn.load_cookies("wal-usr", t0);
        }
      });
    }
    for (auto& w : workers) w.join();

    auto b = host_a.budgets("wal-usr", "wal-emb");
    CHECK(b.user_remaining == 10000 - 4 * 25 * 25);
    CHECK(b.embedder_remaining == 10000 - 4 * 25 * 25);
    auto u = host_b.get_user("wal-usr");
    CHECK(u && u->consumed == 4 * 25 * 25);
    auto final_cookies = host_b.load_cookies("wal-usr", t0);
    CHECK(final_cookies.size() == 4);
  }
  std::remove("shared_cookies_wal_test.sqlite-wal");
  std::remove("shared_cookies_wal_test.sqlite-shm");
}

void test_operator_trial_store() {
  const char* path = "operator_trial_test.sqlite";
  std::remove(path);
  [[maybe_unused]] FileCleanup cleanup{path};
  const auto t0 = std::chrono::system_clock::time_point{std::chrono::seconds{1700000000}};

  {
    wormhole::store::Db db(path);
    auto emb = db.upsert_google_embedder("trial-emb", "trial@example.com", "Trial");
    CHECK(emb.trial_started_ns == 0 && emb.trial_remaining_bytes == 0 && !emb.trial_ended);
    CHECK(db.create_user("trial-usr", "trial-emb", 1000));

    // Disabled when duration or bytes <= 0.
    CHECK(db.start_embedder_trial("trial-emb", 0, 600, t0) == wormhole::store::Db::TrialStartResult::disabled);
    CHECK(db.start_embedder_trial("trial-emb", 100, 0, t0) == wormhole::store::Db::TrialStartResult::disabled);
    CHECK(db.start_embedder_trial("missing-emb", 100, 600, t0) == wormhole::store::Db::TrialStartResult::missing);

    // Once-per-account activation.
    CHECK(db.start_embedder_trial("trial-emb", 50, 600, t0) == wormhole::store::Db::TrialStartResult::ok);
    CHECK(db.start_embedder_trial("trial-emb", 50, 600, t0 + std::chrono::seconds(1)) ==
          wormhole::store::Db::TrialStartResult::already_used);

    auto loaded = db.get_embedder("trial-emb");
    CHECK(loaded && loaded->trial_started_ns > 0 && loaded->trial_remaining_bytes == 50 && !loaded->trial_ended);

    // Debit from trial_remaining_bytes while balance == 0, flooring at 0 and ending trial.
    db.apply_bytes("trial-usr", "trial-emb", 10, 15);
    auto b1 = db.budgets("trial-usr", "trial-emb");
    CHECK(b1.user_remaining == 975 && b1.embedder_remaining == 0 && b1.trial_remaining_bytes == 25 && !b1.trial_ended);

    db.apply_bytes("trial-usr", "trial-emb", 20, 20);
    auto b2 = db.budgets("trial-usr", "trial-emb");
    CHECK(b2.user_remaining == 935 && b2.embedder_remaining == 0 && b2.trial_remaining_bytes == 0 && b2.trial_ended);
    CHECK(db.start_embedder_trial("trial-emb", 50, 600, t0 + std::chrono::seconds(2)) ==
          wormhole::store::Db::TrialStartResult::already_used);

    // Time expiry persists trial_ended = true.
    db.upsert_google_embedder("exp-emb", "exp@example.com", "Exp");
    CHECK(db.start_embedder_trial("exp-emb", 1000, 600, t0) == wormhole::store::Db::TrialStartResult::ok);
    CHECK(!db.expire_embedder_trial_if_needed("exp-emb", 600, t0 + std::chrono::seconds(599)));
    CHECK(db.expire_embedder_trial_if_needed("exp-emb", 600, t0 + std::chrono::seconds(600)));
    auto exp_emb = db.get_embedder("exp-emb");
    CHECK(exp_emb && exp_emb->trial_ended && exp_emb->trial_remaining_bytes == 1000);
    CHECK(db.start_embedder_trial("exp-emb", 1000, 600, t0 + std::chrono::seconds(700)) ==
          wormhole::store::Db::TrialStartResult::already_used);

    // Paid x402 rollback preserves trial; settlement marks trial_ended = true.
    db.upsert_google_embedder("pay-emb", "pay@example.com", "Pay");
    CHECK(db.start_embedder_trial("pay-emb", 1000, 600, t0) == wormhole::store::Db::TrialStartResult::ok);
    std::int64_t new_bal = 0;
    CHECK(db.reserve_x402_topup_credit("nk-fail", "pay-emb", "0x1", "eip155:84532", "100", 500, 1, new_bal) ==
          wormhole::store::Db::TopupReserveResult::ok);
    db.rollback_x402_topup_credit("nk-fail", "pay-emb", 500);
    auto after_rb = db.get_embedder("pay-emb");
    CHECK(after_rb && after_rb->balance == 0 && !after_rb->trial_ended && after_rb->trial_remaining_bytes == 1000);

    CHECK(db.reserve_x402_topup_credit("nk-ok", "pay-emb", "0x1", "eip155:84532", "100", 500, 2, new_bal) ==
          wormhole::store::Db::TopupReserveResult::ok);
    db.commit_x402_topup_settlement("nk-ok", "0xtx");
    auto after_ok = db.get_embedder("pay-emb");
    CHECK(after_ok && after_ok->balance == 500 && after_ok->trial_ended);
  }

  // Reopen verifies WAL persistence.
  {
    wormhole::store::Db reopened(path);
    auto emb = reopened.get_embedder("trial-emb");
    CHECK(emb && emb->trial_ended && emb->trial_remaining_bytes == 0);
    CHECK(reopened.start_embedder_trial("trial-emb", 50, 600, t0 + std::chrono::seconds(10)) ==
          wormhole::store::Db::TrialStartResult::already_used);
  }
  std::remove("operator_trial_test.sqlite-wal");
  std::remove("operator_trial_test.sqlite-shm");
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
  test_v1_embedder_controls_and_users();
  test_expired_row_pruning();
  test_sqlite_wal_and_shared_cookies();
  test_operator_trial_store();
  if (g_failures != 0) {
    std::cerr << "store_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "store_test: PASS\n";
  return 0;
}
