#include "store/db.hpp"

#include <libpq-fe.h>
#include <sqlite3.h>

#include <cstring>
#include <limits>
#include <stdexcept>
#include <thread>

namespace wormhole::store {

// One database connection: embedded SQLite (a file path) or hosted PostgreSQL (a postgres:// URL).
struct Conn {
  sqlite3* lite = nullptr;
  PGconn* pg = nullptr;
  std::string pg_error;
  std::int64_t pg_changes = 0;
};

namespace {

constexpr std::uint32_t rotr(std::uint32_t x, std::uint32_t n) {
  return (x >> n) | (x << (32 - n));
}

// SHA-256 of the raw bytes, lowercase hex. The browse token itself is not stored.
std::string sha256_hex(std::string_view data) {
  if (data.size() > std::numeric_limits<std::uint64_t>::max() / 8) {
    throw std::invalid_argument("token too long to hash");
  }

  static constexpr std::uint32_t k[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

  std::uint32_t h0 = 0x6a09e667;
  std::uint32_t h1 = 0xbb67ae85;
  std::uint32_t h2 = 0x3c6ef372;
  std::uint32_t h3 = 0xa54ff53a;
  std::uint32_t h4 = 0x510e527f;
  std::uint32_t h5 = 0x9b05688c;
  std::uint32_t h6 = 0x1f83d9ab;
  std::uint32_t h7 = 0x5be0cd19;

  const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8ull;
  auto process_blocks = [&](const unsigned char* bytes, std::size_t total_len) {
    for (std::size_t off = 0; off < total_len; off += 64) {
      std::uint32_t w[64];
      for (int i = 0; i < 16; ++i) {
        const unsigned char* p = bytes + off + (i * 4);
        w[i] = (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) |
               std::uint32_t(p[3]);
      }
      for (int i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
      }

      std::uint32_t a = h0;
      std::uint32_t b = h1;
      std::uint32_t c = h2;
      std::uint32_t d = h3;
      std::uint32_t e = h4;
      std::uint32_t f = h5;
      std::uint32_t g = h6;
      std::uint32_t h = h7;
      for (int i = 0; i < 64; ++i) {
        const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const std::uint32_t ch = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + s1 + ch + k[i] + w[i];
        const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
      }
      h0 += a;
      h1 += b;
      h2 += c;
      h3 += d;
      h4 += e;
      h5 += f;
      h6 += g;
      h7 += h;
    }
  };

  if (data.size() <= 119) {
    unsigned char stack_buf[128]{};
    if (!data.empty()) std::memcpy(stack_buf, data.data(), data.size());
    stack_buf[data.size()] = 0x80;
    const std::size_t padded_len = (data.size() < 56) ? 64 : 128;
    for (int shift = 56, idx = 0; shift >= 0; shift -= 8, ++idx) {
      stack_buf[padded_len - 8 + static_cast<std::size_t>(idx)] = static_cast<unsigned char>((bit_len >> shift) & 0xffu);
    }
    process_blocks(stack_buf, padded_len);
  } else {
    std::string msg(data);
    msg.push_back(static_cast<char>(0x80));
    while ((msg.size() % 64) != 56) {
      msg.push_back('\0');
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
      msg.push_back(static_cast<char>((bit_len >> shift) & 0xffu));
    }
    process_blocks(reinterpret_cast<const unsigned char*>(msg.data()), msg.size());
  }

  const std::uint32_t words[8] = {h0, h1, h2, h3, h4, h5, h6, h7};
  static constexpr char hex[] = "0123456789abcdef";
  std::string out(64, '\0');
  for (int i = 0; i < 8; ++i) {
    for (int byte_index = 0; byte_index < 4; ++byte_index) {
      const unsigned value = (words[i] >> (24 - 8 * byte_index)) & 0xffu;
      const int pos = (i * 4 + byte_index) * 2;
      out[static_cast<std::size_t>(pos)] = hex[value >> 4];
      out[static_cast<std::size_t>(pos + 1)] = hex[value & 0xfu];
    }
  }
  return out;
}

std::int64_t debit_floor(std::int64_t value, std::int64_t total) {
  // total is non-negative. max(0, value - total) without signed overflow.
  if (value <= 0 || value <= total) {
    return 0;
  }
  return value - total;
}

std::int64_t add_consumed(std::int64_t consumed, std::int64_t total) {
  if (total == 0) {
    return consumed;
  }
  if (consumed < 0) {
    throw std::runtime_error("consumed counter is negative");
  }
  if (consumed > std::numeric_limits<std::int64_t>::max() - total) {
    throw std::overflow_error("consumed counter overflow");
  }
  return consumed + total;
}

std::int64_t to_ns(std::chrono::system_clock::time_point tp) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
}

std::chrono::system_clock::time_point from_ns(std::int64_t ns) {
  return std::chrono::system_clock::time_point(
      std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::nanoseconds(ns)));
}

bool is_pg(const Conn* c) { return c->pg != nullptr; }

std::string errmsg(const Conn* c) {
  if (c->pg != nullptr) return c->pg_error;
  return sqlite3_errmsg(c->lite);
}

std::int64_t changes(const Conn* c) {
  if (c->pg != nullptr) return c->pg_changes;
  return sqlite3_changes(c->lite);
}

std::string replace_all(std::string text, std::string_view from, std::string_view to) {
  std::size_t at = 0;
  while ((at = text.find(from, at)) != std::string::npos) {
    text.replace(at, from.size(), to);
    at += to.size();
  }
  return text;
}

// Rewrites the SQLite dialect used by this file into PostgreSQL: ? -> $n, INSERT OR IGNORE,
// BEGIN IMMEDIATE, and the /*lock*/ marker (row lock for the read-modify-write byte debit).
std::string to_pg_sql(std::string_view sql) {
  std::string text(sql);
  bool ignore = false;
  if (text.rfind("INSERT OR IGNORE INTO", 0) == 0) {
    text = "INSERT INTO" + text.substr(std::string_view("INSERT OR IGNORE INTO").size());
    ignore = true;
  }
  if (text == "BEGIN IMMEDIATE") return "BEGIN";
  text = replace_all(std::move(text), "/*lock*/", "FOR UPDATE");
  std::string out;
  out.reserve(text.size() + 16);
  int n = 0;
  for (const char ch : text) {
    if (ch == '?') {
      out += '$';
      out += std::to_string(++n);
    } else {
      out += ch;
    }
  }
  if (ignore) out += " ON CONFLICT DO NOTHING";
  return out;
}

// Runs one or more statements with no parameters. false on error (message kept on the Conn).
bool pg_run(Conn* c, const std::string& sql) {
  PGresult* res = PQexec(c->pg, sql.c_str());
  const ExecStatusType st = PQresultStatus(res);
  const bool ok = st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK;
  if (!ok) c->pg_error = PQerrorMessage(c->pg);
  PQclear(res);
  return ok;
}

sqlite3_stmt* lite_prepare(Conn* c, sqlite3_stmt*& slot, const char* sql) {
  if (slot == nullptr) {
    if (sqlite3_prepare_v2(c->lite, sql, -1, &slot, nullptr) != SQLITE_OK) {
      throw std::runtime_error(std::string("prepare: ") + sqlite3_errmsg(c->lite));
    }
  }
  return slot;
}

class Transaction {
 public:
  explicit Transaction(Conn* c) : c_(c) {
    if (is_pg(c_)) {
      if (!pg_run(c_, "BEGIN")) throw std::runtime_error(c_->pg_error);
      return;
    }
    char* err = nullptr;
    if (sqlite3_exec(c_->lite, "BEGIN IMMEDIATE", nullptr, nullptr, &err) != SQLITE_OK) {
      const std::string msg = err != nullptr ? err : "BEGIN failed";
      sqlite3_free(err);
      throw std::runtime_error(msg);
    }
  }

  Transaction(const Transaction&) = delete;
  Transaction& operator=(const Transaction&) = delete;

  ~Transaction() {
    if (!open_) return;
    if (is_pg(c_)) {
      pg_run(c_, "ROLLBACK");
    } else {
      sqlite3_exec(c_->lite, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }

  void commit() {
    if (is_pg(c_)) {
      if (!pg_run(c_, "COMMIT")) throw std::runtime_error(c_->pg_error);
      open_ = false;
      return;
    }
    char* err = nullptr;
    if (sqlite3_exec(c_->lite, "COMMIT", nullptr, nullptr, &err) != SQLITE_OK) {
      const std::string msg = err != nullptr ? err : "COMMIT failed";
      sqlite3_free(err);
      throw std::runtime_error(msg);
    }
    open_ = false;
  }

 private:
  Conn* c_;
  bool open_ = true;
};

// One prepared statement plus its bound parameters, for either backend.
// SQLite: owned (finalized on destruction) or cached in a slot (reset on destruction).
// PostgreSQL: parameters are collected and sent on the first step().
class Stmt {
 public:
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;

  ~Stmt() {
    if (pg_result_ != nullptr) PQclear(pg_result_);
    if (lite_ != nullptr) {
      if (cached_) {
        sqlite3_reset(lite_);
        sqlite3_clear_bindings(lite_);
      } else {
        sqlite3_finalize(lite_);
      }
    }
  }

  void bind_text(int index, std::string_view value) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
      throw std::invalid_argument("text value too long");
    }
    if (is_pg(c_)) {
      set_param(index, std::string(value));
      return;
    }
    const char* data = value.data() == nullptr ? "" : value.data();
    if (sqlite3_bind_text(lite_, index, data, static_cast<int>(value.size()),
                          cached_ ? SQLITE_STATIC : SQLITE_TRANSIENT) != SQLITE_OK) {
      throw std::runtime_error(std::string("bind text: ") + errmsg(c_));
    }
  }

  void bind_int64(int index, std::int64_t value) {
    if (is_pg(c_)) {
      set_param(index, std::to_string(value));
      return;
    }
    if (sqlite3_bind_int64(lite_, index, value) != SQLITE_OK) {
      throw std::runtime_error(std::string("bind int: ") + errmsg(c_));
    }
  }

  // SQLITE_ROW, SQLITE_DONE, or SQLITE_ERROR (message via errmsg()).
  int step() {
    if (!is_pg(c_)) return sqlite3_step(lite_);
    if (!executed_) {
      executed_ = true;
      std::vector<const char*> values;
      values.reserve(params_.size());
      for (const auto& p : params_) values.push_back(p.c_str());
      pg_result_ = PQexecParams(c_->pg, sql_.c_str(), static_cast<int>(values.size()), nullptr,
                                values.empty() ? nullptr : values.data(), nullptr, nullptr, 0);
      const ExecStatusType st = PQresultStatus(pg_result_);
      if (st == PGRES_COMMAND_OK) {
        c_->pg_changes = std::strtoll(PQcmdTuples(pg_result_), nullptr, 10);
        return SQLITE_DONE;
      }
      if (st != PGRES_TUPLES_OK) {
        c_->pg_error = PQerrorMessage(c_->pg);
        return SQLITE_ERROR;
      }
      c_->pg_changes = std::strtoll(PQcmdTuples(pg_result_), nullptr, 10);
    }
    if (pg_result_ == nullptr || PQresultStatus(pg_result_) != PGRES_TUPLES_OK) return SQLITE_DONE;
    return ++row_ < PQntuples(pg_result_) ? SQLITE_ROW : SQLITE_DONE;
  }

  std::int64_t i64(int column) const {
    if (!is_pg(c_)) return sqlite3_column_int64(lite_, column);
    const char* v = PQgetvalue(pg_result_, row_, column);
    if (v[0] == 't' && v[1] == '\0') return 1;  // PostgreSQL boolean
    if (v[0] == 'f' && v[1] == '\0') return 0;
    return std::strtoll(v, nullptr, 10);
  }

  std::string text(int column) const {
    if (!is_pg(c_)) {
      const auto* t = sqlite3_column_text(lite_, column);
      if (t == nullptr) return {};
      return std::string(reinterpret_cast<const char*>(t), static_cast<std::size_t>(sqlite3_column_bytes(lite_, column)));
    }
    return std::string(PQgetvalue(pg_result_, row_, column), static_cast<std::size_t>(PQgetlength(pg_result_, row_, column)));
  }

  bool is_null(int column) const {
    if (!is_pg(c_)) return sqlite3_column_type(lite_, column) == SQLITE_NULL;
    return PQgetisnull(pg_result_, row_, column) != 0;
  }

 protected:
  Stmt(Conn* c, const char* sql, sqlite3_stmt** slot) : c_(c), cached_(slot != nullptr) {
    if (is_pg(c_)) {
      sql_ = to_pg_sql(sql);
      return;
    }
    if (slot != nullptr) {
      lite_ = lite_prepare(c_, *slot, sql);
    } else if (sqlite3_prepare_v2(c_->lite, sql, -1, &lite_, nullptr) != SQLITE_OK) {
      throw std::runtime_error(std::string("prepare: ") + sqlite3_errmsg(c_->lite));
    }
  }

 private:
  void set_param(int index, std::string value) {
    if (static_cast<std::size_t>(index) > params_.size()) params_.resize(static_cast<std::size_t>(index));
    params_[static_cast<std::size_t>(index) - 1] = std::move(value);
  }

  Conn* c_;
  bool cached_;
  sqlite3_stmt* lite_ = nullptr;
  std::string sql_;
  std::vector<std::string> params_;
  PGresult* pg_result_ = nullptr;
  bool executed_ = false;
  int row_ = -1;
};

class Statement : public Stmt {
 public:
  Statement(Conn* c, const char* sql) : Stmt(c, sql, nullptr) {}
};

class CachedStmt : public Stmt {
 public:
  CachedStmt(Conn* c, sqlite3_stmt*& slot, const char* sql) : Stmt(c, sql, &slot) {}
};

class CachedTransaction {
 public:
  CachedTransaction(Conn* c, sqlite3_stmt*& begin_slot, sqlite3_stmt*& commit_slot, sqlite3_stmt*& rollback_slot)
      : c_(c) {
    if (is_pg(c_)) {
      if (!pg_run(c_, "BEGIN")) throw std::runtime_error(std::string("BEGIN failed: ") + c_->pg_error);
      return;
    }
    commit_stmt_ = lite_prepare(c_, commit_slot, "COMMIT");
    rollback_stmt_ = lite_prepare(c_, rollback_slot, "ROLLBACK");
    sqlite3_stmt* begin_stmt = lite_prepare(c_, begin_slot, "BEGIN IMMEDIATE");
    const int rc = sqlite3_step(begin_stmt);
    sqlite3_reset(begin_stmt);
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("BEGIN failed: ") + errmsg(c_));
    }
  }

  CachedTransaction(const CachedTransaction&) = delete;
  CachedTransaction& operator=(const CachedTransaction&) = delete;

  ~CachedTransaction() {
    if (!open_) return;
    if (is_pg(c_)) {
      pg_run(c_, "ROLLBACK");
    } else {
      sqlite3_step(rollback_stmt_);
      sqlite3_reset(rollback_stmt_);
    }
  }

  void commit() {
    if (is_pg(c_)) {
      if (!pg_run(c_, "COMMIT")) throw std::runtime_error(std::string("COMMIT failed: ") + c_->pg_error);
      open_ = false;
      return;
    }
    const int rc = sqlite3_step(commit_stmt_);
    sqlite3_reset(commit_stmt_);
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("COMMIT failed: ") + errmsg(c_));
    }
    open_ = false;
  }

 private:
  Conn* c_;
  sqlite3_stmt* commit_stmt_ = nullptr;
  sqlite3_stmt* rollback_stmt_ = nullptr;
  bool open_ = true;
};

std::string ascii_lower(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (unsigned char ch : text) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<unsigned char>(ch - 'A' + 'a');
    out.push_back(static_cast<char>(ch));
  }
  return out;
}

// Emails are stored lowercased. A Google subject is stored as given.
std::string admin_key(std::string_view entry) {
  if (entry.empty()) return {};
  if (entry.find('@') != std::string_view::npos) return ascii_lower(entry);
  return std::string(entry);
}

bool table_has_column(Conn* db, const char* table, std::string_view column) {
  const std::string sql = std::string("PRAGMA table_info(") + table + ")";
  Statement stmt(db, sql.c_str());
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return false;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("table_info: ") + errmsg(db));
    }
    if (stmt.text(1) == column) {
      return true;
    }
  }
}

Db::EmbedderIdentity read_embedder(const Stmt& stmt) {
  Db::EmbedderIdentity out;
  out.subject = stmt.text(0);
  out.email = stmt.text(1);
  out.name = stmt.text(2);
  out.unlimited = stmt.i64(3) != 0;
  out.balance = stmt.i64(4);
  out.admin = stmt.i64(5) != 0;
  out.has_secret = stmt.i64(6) != 0;
  out.secret_prefix = stmt.text(7);
  out.custom_domain.mode = stmt.text(8);
  out.custom_domain.scheme = stmt.text(9);
  if (out.custom_domain.scheme.empty()) out.custom_domain.scheme = "https";
  out.custom_domain.host = stmt.text(10);
  out.custom_domain.prefix = stmt.text(11);
  out.custom_domain.verified = stmt.i64(12) != 0;
  out.custom_domain.verify_token = stmt.text(13);
  out.custom_domain.encode_targets = stmt.i64(14) != 0;
  out.trial_started_ns = stmt.i64(15);
  out.trial_remaining_bytes = stmt.i64(16);
  out.trial_ended = stmt.i64(17) != 0;
  return out;
}

}  // namespace

Db::Db(std::string_view path) {
  const std::string path_str(path);
  db_ = new Conn;
  const bool postgres = path_str.rfind("postgres://", 0) == 0 || path_str.rfind("postgresql://", 0) == 0;
  if (postgres) {
    db_->pg = PQconnectdb(path_str.c_str());
    if (PQstatus(db_->pg) != CONNECTION_OK) {
      const std::string msg = std::string("postgres connect: ") + PQerrorMessage(db_->pg);
      PQfinish(db_->pg);
      delete db_;
      db_ = nullptr;
      throw std::runtime_error(msg);
    }
  } else if (sqlite3_open(path_str.c_str(), &db_->lite) != SQLITE_OK) {
    const std::string msg = db_->lite != nullptr ? sqlite3_errmsg(db_->lite) : "sqlite open failed";
    if (db_->lite != nullptr) sqlite3_close(db_->lite);
    delete db_;
    db_ = nullptr;
    throw std::runtime_error(msg);
  }
  try {
    if (postgres) {
      // Hosts starting together must not race on DDL.
      exec("SET client_min_messages = warning");
      exec("SELECT pg_advisory_lock(7770421)");
    } else {
      sqlite3_busy_timeout(db_->lite, 5000);
      // WAL mode enables concurrent reads/writes across processes and removes per-commit fsync overhead.
      // Switching a brand-new file from rollback journal to WAL can hit an immediate SQLITE_BUSY
      // lock-upgrade error when multiple processes start simultaneously, so retry briefly with backoff.
      // On ":memory:" databases journal_mode=WAL is a harmless no-op.
      for (int attempt = 0;; ++attempt) {
        char* err = nullptr;
        const int rc = sqlite3_exec(
            db_->lite,
            "PRAGMA journal_mode = WAL;"
            "PRAGMA synchronous = NORMAL;"
            "PRAGMA temp_store = MEMORY;"
            "PRAGMA cache_size = -16000;",
            nullptr, nullptr, &err);
        if (rc == SQLITE_OK) break;
        const std::string msg = err != nullptr ? err : sqlite3_errmsg(db_->lite);
        sqlite3_free(err);
        if ((rc == SQLITE_BUSY || rc == SQLITE_LOCKED) && attempt < 40) {
          std::this_thread::sleep_for(std::chrono::milliseconds(10 + (attempt % 7) * 15));
          continue;
        }
        throw std::runtime_error(msg);
      }
    }
    // Serialize DDL across concurrent processes starting against a fresh SQLite database.
    std::optional<Transaction> lite_schema_tx;
    if (!postgres) lite_schema_tx.emplace(db_);
    exec(
        "CREATE TABLE IF NOT EXISTS embedders ("
        "  id TEXT PRIMARY KEY NOT NULL,"
        "  balance INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS users ("
        "  id TEXT PRIMARY KEY NOT NULL,"
        "  embedder_id TEXT NOT NULL,"
        "  remaining INTEGER NOT NULL,"
        "  consumed INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS sessions ("
        "  token_hash TEXT PRIMARY KEY NOT NULL,"
        "  embedder_id TEXT NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  expiry_ns INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS oauth_states ("
        "  state_hash TEXT PRIMARY KEY NOT NULL,"
        "  expiry_ns INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS dashboard_sessions ("
        "  token_hash TEXT PRIMARY KEY NOT NULL,"
        "  embedder_id TEXT NOT NULL,"
        "  csrf_token TEXT NOT NULL,"
        "  expiry_ns INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS admins ("
        "  entry TEXT PRIMARY KEY NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS feedback ("
        "  id TEXT PRIMARY KEY NOT NULL,"
        "  category TEXT NOT NULL,"
        "  title TEXT NOT NULL,"
        "  message TEXT NOT NULL,"
        "  email TEXT NOT NULL,"
        "  source TEXT NOT NULL,"
        "  status TEXT NOT NULL DEFAULT 'new',"
        "  priority TEXT NOT NULL DEFAULT 'normal',"
        "  created_ms BIGINT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS feedback_created ON feedback (created_ms, id);"
        "CREATE INDEX IF NOT EXISTS feedback_status_created ON feedback (status, created_ms, id);"
        "CREATE TABLE IF NOT EXISTS feedback_rate ("
        "  bucket BIGINT NOT NULL,"
        "  client TEXT NOT NULL,"
        "  submissions INTEGER NOT NULL,"
        "  PRIMARY KEY (bucket, client)"
        ");"
        "CREATE TABLE IF NOT EXISTS free_demo_quotas ("
        "  embedder_id TEXT PRIMARY KEY NOT NULL,"
        "  window_start_ns INTEGER NOT NULL,"
        "  bytes_used INTEGER NOT NULL,"
        "  requests_used INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS free_demo_sessions ("
        "  token_hash TEXT PRIMARY KEY NOT NULL,"
        "  embedder_id TEXT NOT NULL,"
        "  expiry_ns INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS cookies ("
        "  user_id TEXT NOT NULL,"
        "  name TEXT NOT NULL,"
        "  value TEXT NOT NULL,"
        "  domain TEXT NOT NULL,"
        "  path TEXT NOT NULL,"
        "  host_only INTEGER NOT NULL,"
        "  secure INTEGER NOT NULL,"
        "  persistent INTEGER NOT NULL,"
        "  expiry_ns INTEGER NOT NULL,"
        "  created_ns INTEGER NOT NULL,"
        "  seq INTEGER NOT NULL,"
        "  PRIMARY KEY (user_id, name, domain, path)"
        ");"
        "CREATE TABLE IF NOT EXISTS x402_nonces ("
        "  nonce_key TEXT PRIMARY KEY NOT NULL,"
        "  embedder_id TEXT NOT NULL,"
        "  payer TEXT NOT NULL,"
        "  network TEXT NOT NULL,"
        "  amount TEXT NOT NULL,"
        "  credited_bytes INTEGER NOT NULL,"
        "  status TEXT NOT NULL,"
        "  tx_hash TEXT NOT NULL DEFAULT '',"
        "  created_ns INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS embedder_custom_domains ("
        "  embedder_id TEXT NOT NULL,"
        "  mode TEXT NOT NULL DEFAULT 'subdomain',"
        "  scheme TEXT NOT NULL DEFAULT 'https',"
        "  host TEXT NOT NULL,"
        "  prefix TEXT NOT NULL DEFAULT '',"
        "  verified INTEGER NOT NULL DEFAULT 0,"
        "  verify_token TEXT NOT NULL DEFAULT '',"
        "  encode_targets INTEGER NOT NULL DEFAULT 0,"
        "  is_default INTEGER NOT NULL DEFAULT 0,"
        "  created_at INTEGER NOT NULL DEFAULT 0,"
        "  PRIMARY KEY (embedder_id, host)"
        ");");
    // Older files have only id and balance. Named seed INSERTs rely on defaults.
    auto ensure_column = [&](const char* table, const char* column, const char* ddl) -> bool {
      if (postgres) {
        Statement chk(
            db_,
            "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name = ? AND column_name = ? LIMIT 1");
        chk.bind_text(1, table);
        chk.bind_text(2, column);
        const bool existed = (chk.step() == SQLITE_ROW);
        if (!existed) {
          exec((std::string("ALTER TABLE ") + table + " ADD COLUMN IF NOT EXISTS " + column + " " + ddl).c_str());
        }
        return !existed;
      }
      if (!table_has_column(db_, table, column)) {
        exec((std::string("ALTER TABLE ") + table + " ADD COLUMN " + column + " " + ddl).c_str());
        return true;
      }
      return false;
    };
    ensure_column("embedders", "email", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "name", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "unlimited", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "admin", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "secret_hash", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "secret_prefix", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "custom_domain_mode", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "custom_domain_scheme", "TEXT NOT NULL DEFAULT 'https'");
    ensure_column("embedders", "custom_domain_host", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "custom_domain_prefix", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "custom_domain_verified", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "custom_domain_verify_token", "TEXT NOT NULL DEFAULT ''");
    ensure_column("embedders", "custom_domain_encode_targets", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "trial_started_ns", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "trial_remaining_bytes", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("embedders", "trial_ended", "INTEGER NOT NULL DEFAULT 0");
    ensure_column("sessions", "unrestricted", "INTEGER NOT NULL DEFAULT 0");
    const bool added_session_custom_host =
        ensure_column("sessions", "custom_domain_host", "TEXT NOT NULL DEFAULT ''");
    exec(
        "CREATE INDEX IF NOT EXISTS idx_embedders_secret_hash ON embedders(secret_hash);"
        "CREATE INDEX IF NOT EXISTS idx_embedders_custom_domain_host ON embedders(custom_domain_host);"
        "CREATE INDEX IF NOT EXISTS idx_ecd_host ON embedder_custom_domains(host);"
        "CREATE INDEX IF NOT EXISTS idx_ecd_embedder ON embedder_custom_domains(embedder_id);"
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_ecd_verified_host ON embedder_custom_domains(host) WHERE verified = 1;"
        "CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expiry_ns);"
        "CREATE INDEX IF NOT EXISTS idx_oauth_states_expiry ON oauth_states(expiry_ns);"
        "CREATE INDEX IF NOT EXISTS idx_dashboard_sessions_expiry ON dashboard_sessions(expiry_ns);"
        "CREATE INDEX IF NOT EXISTS idx_free_demo_sessions_expiry ON free_demo_sessions(expiry_ns);"
        "CREATE INDEX IF NOT EXISTS idx_cookies_user ON cookies(user_id);"
        "CREATE INDEX IF NOT EXISTS idx_cookies_expiry ON cookies(user_id, persistent, expiry_ns);"
        "CREATE INDEX IF NOT EXISTS idx_cookies_user_seq ON cookies(user_id, seq);"
        "CREATE INDEX IF NOT EXISTS idx_cookies_user_domain ON cookies(user_id, domain);"
        "CREATE INDEX IF NOT EXISTS idx_x402_nonces_embedder ON x402_nonces(embedder_id);");
    // Startup migration: backfill legacy embedders.custom_domain_* rows into embedder_custom_domains
    // with is_default = 1 so existing deployments keep working seamlessly.
    exec(
        "INSERT INTO embedder_custom_domains "
        "  (embedder_id, mode, scheme, host, prefix, verified, verify_token, encode_targets, is_default, created_at) "
        "SELECT "
        "  e.id, "
        "  CASE WHEN e.custom_domain_mode <> '' THEN e.custom_domain_mode ELSE 'subdomain' END, "
        "  CASE WHEN e.custom_domain_scheme <> '' THEN e.custom_domain_scheme ELSE 'https' END, "
        "  lower(e.custom_domain_host), "
        "  e.custom_domain_prefix, "
        "  e.custom_domain_verified, "
        "  e.custom_domain_verify_token, "
        "  e.custom_domain_encode_targets, "
        "  1, "
        "  0 "
        "FROM embedders e "
        "WHERE e.custom_domain_host <> '' "
        "  AND NOT EXISTS (SELECT 1 FROM embedder_custom_domains d WHERE d.embedder_id = e.id) "
        "  AND (e.custom_domain_verified = 0 OR NOT EXISTS ("
        "    SELECT 1 FROM embedder_custom_domains d2 WHERE d2.host = lower(e.custom_domain_host) AND d2.verified = 1"
        "  ));");
    if (added_session_custom_host) {
      // One-time upgrade backfill: bind pre-existing live sessions whose embedder already had a verified
      // legacy custom domain so active sessions survive an in-place upgrade.
      exec(
          "UPDATE sessions "
          "SET custom_domain_host = COALESCE(("
          "  SELECT lower(e.custom_domain_host) FROM embedders e "
          "  WHERE e.id = sessions.embedder_id AND e.custom_domain_verified = 1 AND e.custom_domain_host <> ''"
          "), '') "
          "WHERE custom_domain_host = '';");
    }
    if (lite_schema_tx) lite_schema_tx->commit();
    if (postgres) exec("SELECT pg_advisory_unlock(7770421)");
  } catch (...) {
    close_connection();
    throw;
  }
}

Db::~Db() { close_connection(); }

void Db::close_connection() noexcept {
  if (db_ == nullptr) return;
  finalize_statements();
  if (db_->lite != nullptr) sqlite3_close_v2(db_->lite);
  if (db_->pg != nullptr) PQfinish(db_->pg);
  delete db_;
  db_ = nullptr;
}

void Db::finalize_statements() noexcept {
  sqlite3_stmt** all[] = {
      &stmt_lookup_session_,
      &stmt_lookup_session_budgets_,
      &stmt_budgets_user_,
      &stmt_budgets_embedder_,
      &stmt_begin_,
      &stmt_commit_,
      &stmt_rollback_,
      &stmt_apply_user_sel_,
      &stmt_apply_user_upd_,
      &stmt_apply_emb_upd_,
      &stmt_get_embedder_,
      &stmt_lookup_embedder_secret_,
      &stmt_lookup_dash_session_,
      &stmt_load_cookies_,
      &stmt_seed_embedder_,
      &stmt_seed_user_,
      &stmt_prune_sessions_,
      &stmt_insert_session_,
      &stmt_upsert_google_embedder_,
      &stmt_list_embedders_,
      &stmt_check_embedder_,
      &stmt_create_user_,
      &stmt_get_user_,
      &stmt_list_users_,
      &stmt_list_users_for_embedder_,
      &stmt_check_user_,
      &stmt_set_user_remaining_,
      &stmt_count_embedders_,
      &stmt_set_unlimited_,
      &stmt_set_embedder_balance_,
      &stmt_trial_start_sel_,
      &stmt_trial_start_upd_,
      &stmt_trial_expire_sel_,
      &stmt_trial_expire_upd_,
      &stmt_set_embedder_secret_,
      &stmt_custom_domain_conflict_,
      &stmt_set_custom_domain_,
      &stmt_mark_domain_sel_,
      &stmt_mark_domain_upd_,
      &stmt_clear_custom_domain_,
      &stmt_lookup_custom_domain_host_,
      &stmt_lookup_custom_domain_legacy_,
      &stmt_is_verified_subdomain_host_,
      &stmt_list_custom_domains_,
      &stmt_get_custom_domain_,
      &stmt_count_custom_domains_,
      &stmt_upsert_custom_domain_,
      &stmt_clear_default_domains_,
      &stmt_set_default_domain_,
      &stmt_delete_custom_domain_,
      &stmt_delete_all_custom_domains_,
      &stmt_remember_admin_,
      &stmt_forget_admin_,
      &stmt_is_saved_admin_,
      &stmt_list_admins_,
      &stmt_set_admin_bit_,
      &stmt_prune_oauth_states_,
      &stmt_insert_oauth_state_,
      &stmt_consume_oauth_state_,
      &stmt_prune_dash_sessions_,
      &stmt_insert_dash_session_,
      &stmt_delete_dash_session_,
      &stmt_get_free_demo_quota_,
      &stmt_record_free_demo_sel_,
      &stmt_record_free_demo_upsert_,
      &stmt_prune_free_demo_sessions_,
      &stmt_insert_free_demo_session_,
      &stmt_lookup_free_demo_session_,
      &stmt_revoke_free_demo_sessions_,
      &stmt_prune_cookies_,
      &stmt_delete_cookie_,
      &stmt_upsert_cookie_,
      &stmt_has_x402_nonce_,
      &stmt_x402_reserve_ins_,
      &stmt_x402_emb_sel_,
      &stmt_x402_emb_upd_,
      &stmt_x402_commit_upd_,
      &stmt_x402_commit_emb_upd_,
      &stmt_x402_rollback_del_,
  };
  for (sqlite3_stmt** slot : all) {
    if (*slot != nullptr) {
      sqlite3_finalize(*slot);
      *slot = nullptr;
    }
  }
}

void Db::exec(const char* sql) {
  if (db_->pg != nullptr) {
    if (!pg_run(db_, replace_all(sql, "INTEGER", "BIGINT"))) throw std::runtime_error(db_->pg_error);
    return;
  }
  char* err = nullptr;
  if (sqlite3_exec(db_->lite, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    const std::string msg = err != nullptr ? err : sqlite3_errmsg(db_->lite);
    sqlite3_free(err);
    throw std::runtime_error(msg);
  }
}

void Db::seed_embedder(std::string_view embedder_id, std::int64_t balance) {
  CachedStmt stmt(db_, stmt_seed_embedder_, "INSERT INTO embedders (id, balance) VALUES (?, ?)");
  stmt.bind_text(1, embedder_id);
  stmt.bind_int64(2, balance);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("seed_embedder: ") + errmsg(db_));
  }
}

void Db::seed_user(std::string_view user_id, std::string_view embedder_id, std::int64_t remaining) {
  CachedStmt stmt(db_, stmt_seed_user_, "INSERT INTO users (id, embedder_id, remaining, consumed) VALUES (?, ?, ?, 0)");
  stmt.bind_text(1, user_id);
  stmt.bind_text(2, embedder_id);
  stmt.bind_int64(3, remaining);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("seed_user: ") + errmsg(db_));
  }
}

Db::Budgets Db::budgets(std::string_view user_id, std::string_view embedder_id) const {
  Budgets out;
  {
    CachedStmt stmt(db_, stmt_budgets_user_, "SELECT remaining FROM users WHERE id = ?");
    stmt.bind_text(1, user_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("budgets: unknown user");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("budgets: ") + errmsg(db_));
    }
    out.user_remaining = stmt.i64(0);
  }
  {
    CachedStmt stmt(db_, stmt_budgets_embedder_,
                    "SELECT balance, unlimited, trial_started_ns, trial_remaining_bytes, trial_ended "
                    "FROM embedders WHERE id = ?");
    stmt.bind_text(1, embedder_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("budgets: unknown embedder");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("budgets: ") + errmsg(db_));
    }
    out.embedder_remaining = stmt.i64(0);
    out.embedder_unlimited = stmt.i64(1) != 0;
    out.trial_started_ns = stmt.i64(2);
    out.trial_remaining_bytes = stmt.i64(3);
    out.trial_ended = stmt.i64(4) != 0;
  }
  return out;
}

void Db::apply_bytes(std::string_view user_id, std::string_view embedder_id, std::int64_t request_body,
                     std::int64_t response_body) {
  if (request_body < 0 || response_body < 0) {
    throw std::invalid_argument("byte sizes must be non-negative");
  }
  constexpr auto k_max = std::numeric_limits<std::int64_t>::max();
  if (request_body > k_max - response_body) {
    throw std::overflow_error("byte total overflows");
  }
  const std::int64_t total = request_body + response_body;

  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_apply_user_upd_,
                    "UPDATE users "
                    "SET remaining = CASE WHEN remaining <= ? THEN 0 ELSE remaining - ? END, "
                    "    consumed = consumed + ? "
                    "WHERE id = ? AND (? = 0 OR (consumed >= 0 AND consumed <= ?))");
    stmt.bind_int64(1, total);
    stmt.bind_int64(2, total);
    stmt.bind_int64(3, total);
    stmt.bind_text(4, user_id);
    stmt.bind_int64(5, total);
    stmt.bind_int64(6, k_max - total);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("apply_bytes user update: ") + errmsg(db_));
    }
    if (changes(db_) != 1) {
      CachedStmt sel(db_, stmt_apply_user_sel_, "SELECT remaining, consumed FROM users WHERE id = ? /*lock*/");
      sel.bind_text(1, user_id);
      const int rc = sel.step();
      if (rc == SQLITE_DONE) {
        throw std::runtime_error("apply_bytes: unknown user");
      }
      if (rc != SQLITE_ROW) {
        throw std::runtime_error(std::string("apply_bytes: ") + errmsg(db_));
      }
      const std::int64_t consumed = sel.i64(1);
      (void)add_consumed(consumed, total);
      throw std::runtime_error("apply_bytes user update failed");
    }
  }
  {
    CachedStmt stmt(db_, stmt_apply_emb_upd_,
                    "UPDATE embedders "
                    "SET balance = CASE "
                    "      WHEN balance <= 0 AND trial_started_ns > 0 AND trial_ended = 0 THEN balance "
                    "      WHEN balance <= ? THEN 0 "
                    "      ELSE balance - ? "
                    "    END, "
                    "    trial_remaining_bytes = CASE "
                    "      WHEN balance <= 0 AND trial_started_ns > 0 AND trial_ended = 0 "
                    "      THEN (CASE WHEN trial_remaining_bytes <= ? THEN 0 ELSE trial_remaining_bytes - ? END) "
                    "      ELSE trial_remaining_bytes "
                    "    END, "
                    "    trial_ended = CASE "
                    "      WHEN balance <= 0 AND trial_started_ns > 0 AND trial_ended = 0 AND trial_remaining_bytes <= ? "
                    "      THEN 1 "
                    "      ELSE trial_ended "
                    "    END "
                    "WHERE id = ?");
    stmt.bind_int64(1, total);
    stmt.bind_int64(2, total);
    stmt.bind_int64(3, total);
    stmt.bind_int64(4, total);
    stmt.bind_int64(5, total);
    stmt.bind_text(6, embedder_id);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("apply_bytes embedder update: ") + errmsg(db_));
    }
    if (changes(db_) != 1) {
      throw std::runtime_error("apply_bytes: unknown embedder");
    }
  }
  tx.commit();
}

void Db::insert_session(std::string_view raw_token, std::string_view embedder_id, std::string_view user_id,
                        std::chrono::system_clock::time_point expiry, bool unrestricted,
                        std::chrono::system_clock::time_point now, std::string_view custom_domain_host) {
  const std::string hash = sha256_hex(raw_token);
  const std::string lower_host = ascii_lower(custom_domain_host);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt prune(db_, stmt_prune_sessions_, "DELETE FROM sessions WHERE expiry_ns <= ?");
    prune.bind_int64(1, to_ns(now));
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_session prune: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(
        db_, stmt_insert_session_,
        "INSERT INTO sessions (token_hash, embedder_id, user_id, expiry_ns, unrestricted, custom_domain_host) "
        "VALUES (?, ?, ?, ?, ?, ?)");
    stmt.bind_text(1, hash);
    stmt.bind_text(2, embedder_id);
    stmt.bind_text(3, user_id);
    stmt.bind_int64(4, to_ns(expiry));
    stmt.bind_int64(5, unrestricted ? 1 : 0);
    stmt.bind_text(6, lower_host);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_session: ") + errmsg(db_));
    }
  }
  tx.commit();
}

std::optional<Db::Session> Db::lookup_session(std::string_view raw_token,
                                              std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  CachedStmt stmt(db_, stmt_lookup_session_,
                  "SELECT embedder_id, user_id, expiry_ns, unrestricted, token_hash, custom_domain_host "
                  "FROM sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_session: ") + errmsg(db_));
  }
  const std::int64_t expiry_ns = stmt.i64(2);
  // Live only while the stored expiry is strictly after now.
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  Session session;
  session.embedder_id = stmt.text(0);
  session.user_id = stmt.text(1);
  session.expiry = from_ns(expiry_ns);
  session.unrestricted = stmt.i64(3) != 0;
  session.token_hash = stmt.text(4);
  session.custom_domain_host = stmt.text(5);
  return session;
}

std::optional<Db::SessionWithBudgets> Db::lookup_session_with_budgets(
    std::string_view raw_token, std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  CachedStmt stmt(
      db_, stmt_lookup_session_budgets_,
      "SELECT s.embedder_id, s.user_id, s.expiry_ns, u.remaining, e.balance, e.unlimited, "
      "EXISTS(SELECT 1 FROM admins WHERE entry = e.id OR (e.email <> '' AND entry = lower(e.email))), "
      "s.unrestricted, s.token_hash, s.custom_domain_host, "
      "d.mode, d.scheme, d.host, d.prefix, d.verified, d.verify_token, d.encode_targets, "
      "d.is_default, d.created_at, "
      "e.trial_started_ns, e.trial_remaining_bytes, e.trial_ended "
      "FROM sessions s "
      "LEFT JOIN users u ON u.id = s.user_id "
      "LEFT JOIN embedders e ON e.id = s.embedder_id "
      "LEFT JOIN embedder_custom_domains d "
      "  ON d.embedder_id = s.embedder_id AND d.host = s.custom_domain_host AND s.custom_domain_host <> '' "
      "WHERE s.token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_session_with_budgets: ") + errmsg(db_));
  }
  const std::int64_t expiry_ns = stmt.i64(2);
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  if (stmt.is_null(3) || stmt.is_null(4)) {
    return std::nullopt;
  }
  SessionWithBudgets out;
  out.session.embedder_id = stmt.text(0);
  out.session.user_id = stmt.text(1);
  out.session.expiry = from_ns(expiry_ns);
  out.session.unrestricted = stmt.i64(7) != 0;
  out.session.token_hash = stmt.text(8);
  out.session.custom_domain_host = stmt.text(9);
  out.budgets.user_remaining = stmt.i64(3);
  out.budgets.embedder_remaining = stmt.i64(4);
  out.budgets.embedder_unlimited = stmt.i64(5) != 0;
  out.embedder_admin = stmt.i64(6) != 0;
  if (!stmt.is_null(12)) {
    out.custom_domain.mode = stmt.text(10);
    out.custom_domain.scheme = stmt.text(11);
    if (out.custom_domain.scheme.empty()) out.custom_domain.scheme = "https";
    out.custom_domain.host = stmt.text(12);
    out.custom_domain.prefix = stmt.text(13);
    out.custom_domain.verified = stmt.i64(14) != 0;
    out.custom_domain.verify_token = stmt.text(15);
    out.custom_domain.encode_targets = stmt.i64(16) != 0;
    out.custom_domain.is_default = stmt.i64(17) != 0;
    out.custom_domain.created_at = stmt.i64(18);
  }
  out.budgets.trial_started_ns = stmt.i64(19);
  out.budgets.trial_remaining_bytes = stmt.i64(20);
  out.budgets.trial_ended = stmt.i64(21) != 0;
  return out;
}

Db::EmbedderIdentity Db::upsert_google_embedder(std::string_view subject, std::string_view email,
                                                std::string_view name) {
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_upsert_google_embedder_,
                    "INSERT INTO embedders (id, balance, email, name, unlimited) VALUES (?, 0, ?, ?, 0) "
                    "ON CONFLICT(id) DO UPDATE SET "
                    "email = excluded.email, "
                    "name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE embedders.name END");
    stmt.bind_text(1, subject);
    stmt.bind_text(2, email);
    stmt.bind_text(3, name);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_google_embedder: ") + errmsg(db_));
    }
  }
  const std::optional<EmbedderIdentity> row = get_embedder(subject);
  if (!row) {
    throw std::runtime_error("upsert_google_embedder: missing row");
  }
  tx.commit();
  return *row;
}

std::optional<Db::EmbedderIdentity> Db::get_embedder(std::string_view subject) const {
  EmbedderIdentity out;
  {
    CachedStmt stmt(db_, stmt_get_embedder_, "SELECT id, email, name, unlimited, balance, "
                       "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                       "OR (embedders.email <> '' AND entry = lower(embedders.email))), "
                       "(secret_hash <> ''), secret_prefix, "
                       "custom_domain_mode, custom_domain_scheme, custom_domain_host, custom_domain_prefix, "
                       "custom_domain_verified, custom_domain_verify_token, custom_domain_encode_targets, "
                       "trial_started_ns, trial_remaining_bytes, trial_ended "
                       "FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return std::nullopt;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("get_embedder: ") + errmsg(db_));
    }
    out = read_embedder(stmt);
  }
  out.custom_domains = list_embedder_custom_domains(out.subject);
  if (!out.custom_domains.empty()) {
    out.custom_domain = out.custom_domains.front();
  } else if (out.custom_domain.configured()) {
    out.custom_domain.is_default = true;
    out.custom_domains.push_back(out.custom_domain);
  }
  return out;
}

std::vector<Db::EmbedderIdentity> Db::list_embedders() const {
  std::vector<EmbedderIdentity> rows;
  {
    CachedStmt stmt(db_, stmt_list_embedders_,
                    "SELECT id, email, name, unlimited, balance, "
                    "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                    "OR (embedders.email <> '' AND entry = lower(embedders.email))), "
                    "(secret_hash <> ''), secret_prefix, "
                    "custom_domain_mode, custom_domain_scheme, custom_domain_host, custom_domain_prefix, "
                    "custom_domain_verified, custom_domain_verify_token, custom_domain_encode_targets, "
                    "trial_started_ns, trial_remaining_bytes, trial_ended "
                    "FROM embedders ORDER BY email, id");
    for (;;) {
      const int rc = stmt.step();
      if (rc == SQLITE_DONE) break;
      if (rc != SQLITE_ROW) {
        throw std::runtime_error(std::string("list_embedders: ") + errmsg(db_));
      }
      rows.push_back(read_embedder(stmt));
    }
  }
  for (EmbedderIdentity& row : rows) {
    row.custom_domains = list_embedder_custom_domains(row.subject);
    if (!row.custom_domains.empty()) {
      row.custom_domain = row.custom_domains.front();
    } else if (row.custom_domain.configured()) {
      row.custom_domain.is_default = true;
      row.custom_domains.push_back(row.custom_domain);
    }
  }
  return rows;
}

bool Db::create_user(std::string_view user_id, std::string_view embedder_id, std::int64_t remaining) {
  if (user_id.empty() || embedder_id.empty() || remaining < 0) return false;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, embedder_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("create_user embedder check: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_create_user_,
                    "INSERT OR IGNORE INTO users (id, embedder_id, remaining, consumed) VALUES (?, ?, ?, 0)");
    stmt.bind_text(1, user_id);
    stmt.bind_text(2, embedder_id);
    stmt.bind_int64(3, remaining);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("create_user: ") + errmsg(db_));
    }
    if (changes(db_) != 1) {
      return false;
    }
  }
  tx.commit();
  return true;
}

std::optional<Db::UserAccount> Db::get_user(std::string_view user_id) const {
  if (user_id.empty()) return std::nullopt;
  CachedStmt stmt(db_, stmt_get_user_, "SELECT id, embedder_id, remaining, consumed FROM users WHERE id = ?");
  stmt.bind_text(1, user_id);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) return std::nullopt;
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("get_user: ") + errmsg(db_));
  }
  UserAccount row;
  row.id = stmt.text(0);
  row.embedder_id = stmt.text(1);
  row.remaining = stmt.i64(2);
  row.consumed = stmt.i64(3);
  return row;
}

std::vector<Db::UserAccount> Db::list_users() const {
  std::vector<UserAccount> rows;
  CachedStmt stmt(db_, stmt_list_users_, "SELECT id, embedder_id, remaining, consumed FROM users ORDER BY embedder_id, id");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_users: ") + errmsg(db_));
    }
    UserAccount row;
    row.id = stmt.text(0);
    row.embedder_id = stmt.text(1);
    row.remaining = stmt.i64(2);
    row.consumed = stmt.i64(3);
    rows.push_back(std::move(row));
  }
}

std::vector<Db::UserAccount> Db::list_users_for_embedder(std::string_view embedder_id) const {
  std::vector<UserAccount> rows;
  CachedStmt stmt(db_, stmt_list_users_for_embedder_,
                  "SELECT id, embedder_id, remaining, consumed FROM users WHERE embedder_id = ? ORDER BY id");
  stmt.bind_text(1, embedder_id);
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_users_for_embedder: ") + errmsg(db_));
    }
    UserAccount row;
    row.id = stmt.text(0);
    row.embedder_id = stmt.text(1);
    row.remaining = stmt.i64(2);
    row.consumed = stmt.i64(3);
    rows.push_back(std::move(row));
  }
}

bool Db::set_user_remaining(std::string_view user_id, std::int64_t remaining) {
  if (remaining < 0) return false;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_user_, "SELECT id FROM users WHERE id = ?");
    stmt.bind_text(1, user_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_user_remaining: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_user_remaining_, "UPDATE users SET remaining = ? WHERE id = ?");
    stmt.bind_int64(1, remaining);
    stmt.bind_text(2, user_id);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_user_remaining: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

std::int64_t Db::count_embedders() const {
  CachedStmt stmt(db_, stmt_count_embedders_, "SELECT COUNT(*) FROM embedders");
  if (stmt.step() != SQLITE_ROW) {
    throw std::runtime_error(std::string("count_embedders: ") + errmsg(db_));
  }
  return stmt.i64(0);
}

bool Db::set_unlimited(std::string_view subject, bool on) {
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return false;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_unlimited: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_unlimited_, "UPDATE embedders SET unlimited = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_unlimited: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

bool Db::set_embedder_balance(std::string_view subject, std::int64_t balance) {
  if (subject.empty() || balance < 0) return false;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_embedder_balance: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_embedder_balance_, "UPDATE embedders SET balance = ? WHERE id = ?");
    stmt.bind_int64(1, balance);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_embedder_balance: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

Db::TrialStartResult Db::start_embedder_trial(std::string_view subject, std::int64_t trial_bytes,
                                              int trial_duration_seconds,
                                              std::chrono::system_clock::time_point now) {
  if (subject.empty()) return TrialStartResult::missing;
  if (trial_bytes <= 0 || trial_duration_seconds <= 0) return TrialStartResult::disabled;
  const std::int64_t now_ns = to_ns(now);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_trial_start_sel_, "SELECT trial_started_ns, trial_ended FROM embedders WHERE id = ? /*lock*/");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return TrialStartResult::missing;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("start_embedder_trial: ") + errmsg(db_));
    }
    const std::int64_t started_ns = stmt.i64(0);
    const std::int64_t ended = stmt.i64(1);
    if (started_ns > 0 || ended != 0) {
      return TrialStartResult::already_used;
    }
  }
  {
    CachedStmt upd(db_, stmt_trial_start_upd_,
                   "UPDATE embedders SET trial_started_ns = ?, trial_remaining_bytes = ?, trial_ended = 0 "
                   "WHERE id = ?");
    upd.bind_int64(1, now_ns > 0 ? now_ns : 1);
    upd.bind_int64(2, trial_bytes);
    upd.bind_text(3, subject);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("start_embedder_trial update: ") + errmsg(db_));
    }
  }
  tx.commit();
  return TrialStartResult::ok;
}

bool Db::expire_embedder_trial_if_needed(std::string_view subject, int trial_duration_seconds,
                                         std::chrono::system_clock::time_point now) {
  if (subject.empty()) return false;
  const std::int64_t now_ns = to_ns(now);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  std::int64_t started_ns = 0;
  std::int64_t remaining_bytes = 0;
  std::int64_t ended = 0;
  {
    CachedStmt stmt(db_, stmt_trial_expire_sel_,
                    "SELECT trial_started_ns, trial_remaining_bytes, trial_ended FROM embedders WHERE id = ? /*lock*/");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("expire_embedder_trial_if_needed: ") + errmsg(db_));
    }
    started_ns = stmt.i64(0);
    remaining_bytes = stmt.i64(1);
    ended = stmt.i64(2);
  }
  if (ended != 0) {
    tx.commit();
    return true;
  }
  if (started_ns <= 0) {
    tx.commit();
    return false;
  }
  bool should_end = remaining_bytes <= 0 || trial_duration_seconds <= 0;
  if (!should_end) {
    const std::int64_t dur_ns = static_cast<std::int64_t>(trial_duration_seconds) * 1000000000LL;
    if (started_ns > std::numeric_limits<std::int64_t>::max() - dur_ns || now_ns >= started_ns + dur_ns) {
      should_end = true;
    }
  }
  if (!should_end) {
    tx.commit();
    return false;
  }
  {
    CachedStmt upd(db_, stmt_trial_expire_upd_, "UPDATE embedders SET trial_ended = 1 WHERE id = ?");
    upd.bind_text(1, subject);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("expire_embedder_trial_if_needed update: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

bool Db::set_embedder_secret(std::string_view subject, std::string_view raw_secret, std::string_view prefix) {
  if (subject.empty() || raw_secret.empty()) return false;
  const std::string hash = sha256_hex(raw_secret);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_embedder_secret: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_embedder_secret_, "UPDATE embedders SET secret_hash = ?, secret_prefix = ? WHERE id = ?");
    stmt.bind_text(1, hash);
    stmt.bind_text(2, prefix);
    stmt.bind_text(3, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_embedder_secret: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

std::optional<Db::EmbedderIdentity> Db::lookup_embedder_by_secret(std::string_view raw_secret) const {
  if (raw_secret.empty()) return std::nullopt;
  const std::string hash = sha256_hex(raw_secret);
  EmbedderIdentity out;
  {
    CachedStmt stmt(db_, stmt_lookup_embedder_secret_, "SELECT id, email, name, unlimited, balance, "
                       "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                       "OR (embedders.email <> '' AND entry = lower(embedders.email))), "
                       "(secret_hash <> ''), secret_prefix, "
                       "custom_domain_mode, custom_domain_scheme, custom_domain_host, custom_domain_prefix, "
                       "custom_domain_verified, custom_domain_verify_token, custom_domain_encode_targets, "
                       "trial_started_ns, trial_remaining_bytes, trial_ended "
                       "FROM embedders WHERE secret_hash = ? AND secret_hash <> ''");
    stmt.bind_text(1, hash);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return std::nullopt;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("lookup_embedder_by_secret: ") + errmsg(db_));
    }
    out = read_embedder(stmt);
  }
  out.custom_domains = list_embedder_custom_domains(out.subject);
  if (!out.custom_domains.empty()) {
    out.custom_domain = out.custom_domains.front();
  } else if (out.custom_domain.configured()) {
    out.custom_domain.is_default = true;
    out.custom_domains.push_back(out.custom_domain);
  }
  return out;
}

std::vector<Db::CustomDomain> Db::list_embedder_custom_domains(std::string_view subject) const {
  std::vector<CustomDomain> rows;
  if (subject.empty()) return rows;
  CachedStmt stmt(
      db_, stmt_list_custom_domains_,
      "SELECT mode, scheme, host, prefix, verified, verify_token, encode_targets, is_default, created_at "
      "FROM embedder_custom_domains WHERE embedder_id = ? "
      "ORDER BY is_default DESC, verified DESC, created_at ASC, host ASC");
  stmt.bind_text(1, subject);
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_embedder_custom_domains: ") + errmsg(db_));
    }
    CustomDomain d;
    d.mode = stmt.text(0);
    d.scheme = stmt.text(1);
    if (d.scheme.empty()) d.scheme = "https";
    d.host = stmt.text(2);
    d.prefix = stmt.text(3);
    d.verified = stmt.i64(4) != 0;
    d.verify_token = stmt.text(5);
    d.encode_targets = stmt.i64(6) != 0;
    d.is_default = stmt.i64(7) != 0;
    d.created_at = stmt.i64(8);
    rows.push_back(std::move(d));
  }
}

std::optional<Db::CustomDomain> Db::get_embedder_custom_domain(std::string_view subject, std::string_view host) const {
  if (subject.empty() || host.empty()) return std::nullopt;
  const std::string lower_host = ascii_lower(host);
  CachedStmt stmt(
      db_, stmt_get_custom_domain_,
      "SELECT mode, scheme, host, prefix, verified, verify_token, encode_targets, is_default, created_at "
      "FROM embedder_custom_domains WHERE embedder_id = ? AND host = ?");
  stmt.bind_text(1, subject);
  stmt.bind_text(2, lower_host);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) return std::nullopt;
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("get_embedder_custom_domain: ") + errmsg(db_));
  }
  CustomDomain d;
  d.mode = stmt.text(0);
  d.scheme = stmt.text(1);
  if (d.scheme.empty()) d.scheme = "https";
  d.host = stmt.text(2);
  d.prefix = stmt.text(3);
  d.verified = stmt.i64(4) != 0;
  d.verify_token = stmt.text(5);
  d.encode_targets = stmt.i64(6) != 0;
  d.is_default = stmt.i64(7) != 0;
  d.created_at = stmt.i64(8);
  return d;
}

std::optional<Db::CustomDomain> Db::get_default_embedder_custom_domain(std::string_view subject) const {
  const auto domains = list_embedder_custom_domains(subject);
  if (domains.empty()) return std::nullopt;
  return domains.front();
}

Db::CustomDomainWriteResult Db::upsert_embedder_custom_domain(std::string_view subject, const CustomDomain& domain,
                                                              std::size_t max_domains) {
  if (subject.empty()) return CustomDomainWriteResult::missing;
  const std::string lower_host = ascii_lower(domain.host);
  if (lower_host.empty()) return CustomDomainWriteResult::missing;
  const std::string scheme = domain.scheme.empty() ? std::string("https") : ascii_lower(domain.scheme);
  const std::int64_t created_at =
      domain.created_at > 0
          ? domain.created_at
          : std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                .count();

  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return CustomDomainWriteResult::missing;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain: ") + errmsg(db_));
    }
  }
  {
    CachedStmt chk(db_, stmt_custom_domain_conflict_,
                   "SELECT embedder_id FROM embedder_custom_domains WHERE host = ? AND verified = 1 "
                   "AND embedder_id <> ? LIMIT 1");
    chk.bind_text(1, lower_host);
    chk.bind_text(2, subject);
    const int rc = chk.step();
    if (rc == SQLITE_ROW) return CustomDomainWriteResult::conflict;
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain conflict check: ") + errmsg(db_));
    }
  }

  const auto existing = get_embedder_custom_domain(subject, lower_host);
  std::int64_t total_count = 0;
  {
    CachedStmt cnt(db_, stmt_count_custom_domains_,
                   "SELECT COUNT(*) FROM embedder_custom_domains WHERE embedder_id = ?");
    cnt.bind_text(1, subject);
    if (cnt.step() != SQLITE_ROW) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain count: ") + errmsg(db_));
    }
    total_count = cnt.i64(0);
  }
  if (!existing && max_domains > 0 && static_cast<std::size_t>(total_count) >= max_domains) {
    return CustomDomainWriteResult::limit_exceeded;
  }

  bool make_default = domain.is_default;
  if (!make_default) {
    if (existing) {
      make_default = existing->is_default;
    } else if (total_count == 0) {
      make_default = true;
    }
  }
  if (make_default) {
    CachedStmt clr(db_, stmt_clear_default_domains_,
                   "UPDATE embedder_custom_domains SET is_default = 0 WHERE embedder_id = ?");
    clr.bind_text(1, subject);
    if (clr.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain clear default: ") + errmsg(db_));
    }
  }
  {
    CachedStmt ins(
        db_, stmt_upsert_custom_domain_,
        "INSERT INTO embedder_custom_domains "
        "(embedder_id, mode, scheme, host, prefix, verified, verify_token, encode_targets, is_default, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(embedder_id, host) DO UPDATE SET "
        "mode = excluded.mode, scheme = excluded.scheme, prefix = excluded.prefix, "
        "verified = excluded.verified, verify_token = excluded.verify_token, "
        "encode_targets = excluded.encode_targets, is_default = excluded.is_default");
    ins.bind_text(1, subject);
    ins.bind_text(2, domain.mode);
    ins.bind_text(3, scheme);
    ins.bind_text(4, lower_host);
    ins.bind_text(5, domain.prefix);
    ins.bind_int64(6, domain.verified ? 1 : 0);
    ins.bind_text(7, domain.verify_token);
    ins.bind_int64(8, domain.encode_targets ? 1 : 0);
    ins.bind_int64(9, make_default ? 1 : 0);
    ins.bind_int64(10, existing ? existing->created_at : created_at);
    if (ins.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain upsert: ") + errmsg(db_));
    }
  }

  // Keep legacy embedders.custom_domain_* columns synced with the default domain.
  const auto def_dom = get_default_embedder_custom_domain(subject);
  if (def_dom) {
    CachedStmt stmt(db_, stmt_set_custom_domain_,
                    "UPDATE embedders SET "
                    "custom_domain_mode = ?, custom_domain_scheme = ?, custom_domain_host = ?, "
                    "custom_domain_prefix = ?, custom_domain_verified = ?, custom_domain_verify_token = ?, "
                    "custom_domain_encode_targets = ? "
                    "WHERE id = ?");
    stmt.bind_text(1, def_dom->mode);
    stmt.bind_text(2, def_dom->scheme);
    stmt.bind_text(3, def_dom->host);
    stmt.bind_text(4, def_dom->prefix);
    stmt.bind_int64(5, def_dom->verified ? 1 : 0);
    stmt.bind_text(6, def_dom->verify_token);
    stmt.bind_int64(7, def_dom->encode_targets ? 1 : 0);
    stmt.bind_text(8, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_embedder_custom_domain legacy sync: ") + errmsg(db_));
    }
  }
  tx.commit();
  return CustomDomainWriteResult::ok;
}

Db::CustomDomainWriteResult Db::set_embedder_custom_domain(std::string_view subject, const CustomDomain& domain) {
  return upsert_embedder_custom_domain(subject, domain, 0);
}

Db::CustomDomainWriteResult Db::mark_custom_domain_verified(std::string_view subject,
                                                            std::string_view expected_host,
                                                            std::string_view expected_token) {
  if (subject.empty() || expected_host.empty() || expected_token.empty()) {
    return CustomDomainWriteResult::missing;
  }
  const std::string lower_host = ascii_lower(expected_host);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_mark_domain_sel_,
                    "SELECT verify_token, verified FROM embedder_custom_domains "
                    "WHERE embedder_id = ? AND host = ? /*lock*/");
    stmt.bind_text(1, subject);
    stmt.bind_text(2, lower_host);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return CustomDomainWriteResult::missing;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("mark_custom_domain_verified: ") + errmsg(db_));
    }
    if (stmt.text(0) != expected_token) {
      return CustomDomainWriteResult::missing;
    }
  }
  {
    CachedStmt chk(db_, stmt_custom_domain_conflict_,
                   "SELECT embedder_id FROM embedder_custom_domains WHERE host = ? AND verified = 1 "
                   "AND embedder_id <> ? LIMIT 1");
    chk.bind_text(1, lower_host);
    chk.bind_text(2, subject);
    const int rc = chk.step();
    if (rc == SQLITE_ROW) return CustomDomainWriteResult::conflict;
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("mark_custom_domain_verified conflict: ") + errmsg(db_));
    }
  }
  {
    CachedStmt upd(db_, stmt_mark_domain_upd_,
                   "UPDATE embedder_custom_domains SET verified = 1 WHERE embedder_id = ? AND host = ?");
    upd.bind_text(1, subject);
    upd.bind_text(2, lower_host);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("mark_custom_domain_verified update: ") + errmsg(db_));
    }
  }
  // If no verified domain is currently marked default, promote this newly verified domain to default.
  const auto domains = list_embedder_custom_domains(subject);
  bool has_verified_default = false;
  for (const auto& d : domains) {
    if (d.is_default && d.verified) {
      has_verified_default = true;
      break;
    }
  }
  if (!has_verified_default) {
    {
      CachedStmt clr(db_, stmt_clear_default_domains_,
                     "UPDATE embedder_custom_domains SET is_default = 0 WHERE embedder_id = ?");
      clr.bind_text(1, subject);
      if (clr.step() != SQLITE_DONE) {
        throw std::runtime_error(std::string("mark_custom_domain_verified clear default: ") + errmsg(db_));
      }
    }
    {
      CachedStmt setd(db_, stmt_set_default_domain_,
                      "UPDATE embedder_custom_domains SET is_default = 1 WHERE embedder_id = ? AND host = ?");
      setd.bind_text(1, subject);
      setd.bind_text(2, lower_host);
      if (setd.step() != SQLITE_DONE) {
        throw std::runtime_error(std::string("mark_custom_domain_verified set default: ") + errmsg(db_));
      }
    }
  }
  const auto def_dom = get_default_embedder_custom_domain(subject);
  if (def_dom) {
    CachedStmt stmt(db_, stmt_set_custom_domain_,
                    "UPDATE embedders SET "
                    "custom_domain_mode = ?, custom_domain_scheme = ?, custom_domain_host = ?, "
                    "custom_domain_prefix = ?, custom_domain_verified = ?, custom_domain_verify_token = ?, "
                    "custom_domain_encode_targets = ? "
                    "WHERE id = ?");
    stmt.bind_text(1, def_dom->mode);
    stmt.bind_text(2, def_dom->scheme);
    stmt.bind_text(3, def_dom->host);
    stmt.bind_text(4, def_dom->prefix);
    stmt.bind_int64(5, def_dom->verified ? 1 : 0);
    stmt.bind_text(6, def_dom->verify_token);
    stmt.bind_int64(7, def_dom->encode_targets ? 1 : 0);
    stmt.bind_text(8, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("mark_custom_domain_verified legacy sync: ") + errmsg(db_));
    }
  }
  tx.commit();
  return CustomDomainWriteResult::ok;
}

Db::CustomDomainWriteResult Db::set_default_custom_domain(std::string_view subject, std::string_view host) {
  if (subject.empty() || host.empty()) return CustomDomainWriteResult::missing;
  const std::string lower_host = ascii_lower(host);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  const auto target = get_embedder_custom_domain(subject, lower_host);
  if (!target) return CustomDomainWriteResult::missing;
  if (!target->verified) return CustomDomainWriteResult::unverified;
  {
    CachedStmt clr(db_, stmt_clear_default_domains_,
                   "UPDATE embedder_custom_domains SET is_default = 0 WHERE embedder_id = ?");
    clr.bind_text(1, subject);
    if (clr.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_default_custom_domain clear: ") + errmsg(db_));
    }
  }
  {
    CachedStmt setd(db_, stmt_set_default_domain_,
                    "UPDATE embedder_custom_domains SET is_default = 1 WHERE embedder_id = ? AND host = ?");
    setd.bind_text(1, subject);
    setd.bind_text(2, lower_host);
    if (setd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_default_custom_domain update: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_custom_domain_,
                    "UPDATE embedders SET "
                    "custom_domain_mode = ?, custom_domain_scheme = ?, custom_domain_host = ?, "
                    "custom_domain_prefix = ?, custom_domain_verified = ?, custom_domain_verify_token = ?, "
                    "custom_domain_encode_targets = ? "
                    "WHERE id = ?");
    stmt.bind_text(1, target->mode);
    stmt.bind_text(2, target->scheme);
    stmt.bind_text(3, target->host);
    stmt.bind_text(4, target->prefix);
    stmt.bind_int64(5, target->verified ? 1 : 0);
    stmt.bind_text(6, target->verify_token);
    stmt.bind_int64(7, target->encode_targets ? 1 : 0);
    stmt.bind_text(8, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_default_custom_domain legacy sync: ") + errmsg(db_));
    }
  }
  tx.commit();
  return CustomDomainWriteResult::ok;
}

bool Db::remove_embedder_custom_domain(std::string_view subject, std::string_view host) {
  if (subject.empty() || host.empty()) return false;
  const std::string lower_host = ascii_lower(host);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt del(db_, stmt_delete_custom_domain_,
                   "DELETE FROM embedder_custom_domains WHERE embedder_id = ? AND host = ?");
    del.bind_text(1, subject);
    del.bind_text(2, lower_host);
    if (del.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("remove_embedder_custom_domain: ") + errmsg(db_));
    }
    if (changes(db_) == 0) {
      return false;
    }
  }
  const auto remaining = list_embedder_custom_domains(subject);
  if (remaining.empty()) {
    CachedStmt upd(db_, stmt_clear_custom_domain_,
                   "UPDATE embedders SET custom_domain_mode = '', custom_domain_scheme = 'https', "
                   "custom_domain_host = '', custom_domain_prefix = '', custom_domain_verified = 0, "
                   "custom_domain_verify_token = '', custom_domain_encode_targets = 0 WHERE id = ?");
    upd.bind_text(1, subject);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("remove_embedder_custom_domain legacy clear: ") + errmsg(db_));
    }
  } else {
    bool any_default = false;
    for (const auto& d : remaining) {
      if (d.is_default) {
        any_default = true;
        break;
      }
    }
    const CustomDomain& next_def = remaining.front();
    if (!any_default) {
      CachedStmt setd(db_, stmt_set_default_domain_,
                      "UPDATE embedder_custom_domains SET is_default = 1 WHERE embedder_id = ? AND host = ?");
      setd.bind_text(1, subject);
      setd.bind_text(2, next_def.host);
      if (setd.step() != SQLITE_DONE) {
        throw std::runtime_error(std::string("remove_embedder_custom_domain promote default: ") + errmsg(db_));
      }
    }
    CachedStmt stmt(db_, stmt_set_custom_domain_,
                    "UPDATE embedders SET "
                    "custom_domain_mode = ?, custom_domain_scheme = ?, custom_domain_host = ?, "
                    "custom_domain_prefix = ?, custom_domain_verified = ?, custom_domain_verify_token = ?, "
                    "custom_domain_encode_targets = ? "
                    "WHERE id = ?");
    stmt.bind_text(1, next_def.mode);
    stmt.bind_text(2, next_def.scheme);
    stmt.bind_text(3, next_def.host);
    stmt.bind_text(4, next_def.prefix);
    stmt.bind_int64(5, next_def.verified ? 1 : 0);
    stmt.bind_text(6, next_def.verify_token);
    stmt.bind_int64(7, next_def.encode_targets ? 1 : 0);
    stmt.bind_text(8, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("remove_embedder_custom_domain legacy sync: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

bool Db::clear_embedder_custom_domain(std::string_view subject) {
  if (subject.empty()) return false;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("clear_embedder_custom_domain: ") + errmsg(db_));
    }
  }
  {
    CachedStmt del(db_, stmt_delete_all_custom_domains_,
                   "DELETE FROM embedder_custom_domains WHERE embedder_id = ?");
    del.bind_text(1, subject);
    if (del.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("clear_embedder_custom_domain delete: ") + errmsg(db_));
    }
  }
  {
    CachedStmt upd(db_, stmt_clear_custom_domain_,
                   "UPDATE embedders SET custom_domain_mode = '', custom_domain_scheme = 'https', "
                   "custom_domain_host = '', custom_domain_prefix = '', custom_domain_verified = 0, "
                   "custom_domain_verify_token = '', custom_domain_encode_targets = 0 WHERE id = ?");
    upd.bind_text(1, subject);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("clear_embedder_custom_domain update: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

std::optional<Db::EmbedderIdentity> Db::lookup_embedder_by_custom_domain_host(std::string_view host) const {
  if (host.empty()) return std::nullopt;
  const std::string lower_host = ascii_lower(host);
  {
    CachedStmt stmt(db_, stmt_lookup_custom_domain_host_,
                    "SELECT e.id, e.email, e.name, e.unlimited, e.balance, "
                    "EXISTS(SELECT 1 FROM admins WHERE entry = e.id "
                    "OR (e.email <> '' AND entry = lower(e.email))), "
                    "(e.secret_hash <> ''), e.secret_prefix, "
                    "d.mode, d.scheme, d.host, d.prefix, "
                    "d.verified, d.verify_token, d.encode_targets, "
                    "e.trial_started_ns, e.trial_remaining_bytes, e.trial_ended, "
                    "d.is_default, d.created_at "
                    "FROM embedder_custom_domains d "
                    "JOIN embedders e ON e.id = d.embedder_id "
                    "WHERE d.host = ? "
                    "ORDER BY d.verified DESC, d.embedder_id ASC LIMIT 1");
    stmt.bind_text(1, lower_host);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) {
      EmbedderIdentity out = read_embedder(stmt);
      out.custom_domain.is_default = stmt.i64(18) != 0;
      out.custom_domain.created_at = stmt.i64(19);
      return out;
    }
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("lookup_embedder_by_custom_domain_host: ") + errmsg(db_));
    }
  }
  // Legacy fallback for external scripts/tests updating embedders.custom_domain_* directly.
  {
    CachedStmt stmt(db_, stmt_lookup_custom_domain_legacy_,
                    "SELECT id, email, name, unlimited, balance, "
                    "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                    "OR (embedders.email <> '' AND entry = lower(embedders.email))), "
                    "(secret_hash <> ''), secret_prefix, "
                    "custom_domain_mode, custom_domain_scheme, custom_domain_host, custom_domain_prefix, "
                    "custom_domain_verified, custom_domain_verify_token, custom_domain_encode_targets, "
                    "trial_started_ns, trial_remaining_bytes, trial_ended "
                    "FROM embedders WHERE custom_domain_host = ? AND custom_domain_host <> '' "
                    "ORDER BY custom_domain_verified DESC, id ASC LIMIT 1");
    stmt.bind_text(1, lower_host);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return std::nullopt;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("lookup_embedder_by_custom_domain_host legacy: ") + errmsg(db_));
    }
    return read_embedder(stmt);
  }
}

bool Db::is_verified_subdomain_host(std::string_view domain) const {
  if (domain.empty()) return false;
  const std::string lower_domain = ascii_lower(domain);
  CachedStmt stmt(db_, stmt_is_verified_subdomain_host_,
                  "SELECT 1 FROM embedder_custom_domains "
                  "WHERE mode = 'subdomain' AND verified = 1 AND host = ? LIMIT 1");
  stmt.bind_text(1, lower_domain);
  const int rc = stmt.step();
  if (rc == SQLITE_ROW) return true;
  if (rc == SQLITE_DONE) return false;
  throw std::runtime_error(std::string("is_verified_subdomain_host: ") + errmsg(db_));
}

void Db::remember_admin(std::string_view entry) {
  const std::string key = admin_key(entry);
  if (key.empty()) return;
  CachedStmt stmt(db_, stmt_remember_admin_, "INSERT OR IGNORE INTO admins (entry) VALUES (?)");
  stmt.bind_text(1, key);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("remember_admin: ") + errmsg(db_));
  }
}

void Db::forget_admin(std::string_view entry) {
  const std::string key = admin_key(entry);
  if (key.empty()) return;
  CachedStmt stmt(db_, stmt_forget_admin_, "DELETE FROM admins WHERE entry = ?");
  stmt.bind_text(1, key);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("forget_admin: ") + errmsg(db_));
  }
}

bool Db::is_saved_admin(std::string_view subject, std::string_view email) const {
  if (!subject.empty()) {
    CachedStmt stmt(db_, stmt_is_saved_admin_, "SELECT 1 FROM admins WHERE entry = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) return true;
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("is_saved_admin: ") + errmsg(db_));
    }
  }
  const std::string mail = ascii_lower(email);
  if (mail.empty()) return false;
  CachedStmt stmt(db_, stmt_is_saved_admin_, "SELECT 1 FROM admins WHERE entry = ?");
  stmt.bind_text(1, mail);
  const int rc = stmt.step();
  if (rc == SQLITE_ROW) return true;
  if (rc != SQLITE_DONE) {
    throw std::runtime_error(std::string("is_saved_admin: ") + errmsg(db_));
  }
  return false;
}

std::vector<std::string> Db::list_admins() const {
  std::vector<std::string> rows;
  CachedStmt stmt(db_, stmt_list_admins_, "SELECT entry FROM admins ORDER BY entry");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_admins: ") + errmsg(db_));
    }
    rows.push_back(stmt.text(0));
  }
}

bool Db::submit_feedback(const Feedback& report, std::string_view client_ip) {
  const std::int64_t bucket = report.created_ms / 600'000;
  Transaction tx(db_);
  {
    Statement cleanup(db_, "DELETE FROM feedback_rate WHERE bucket < ?");
    cleanup.bind_int64(1, bucket - 1);
    if (cleanup.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("clean feedback rate: ") + errmsg(db_));
    }
  }
  {
    Statement quota(db_, "INSERT INTO feedback_rate (bucket, client, submissions) VALUES (?, ?, 1) "
                        "ON CONFLICT (bucket, client) DO UPDATE SET submissions = feedback_rate.submissions + 1 "
                        "WHERE feedback_rate.submissions < 5");
    quota.bind_int64(1, bucket);
    quota.bind_text(2, sha256_hex(std::to_string(bucket) + ":" + std::string(client_ip)));
    if (quota.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("check feedback rate: ") + errmsg(db_));
    }
    if (changes(db_) == 0) return false;
  }
  Statement insert(db_, "INSERT INTO feedback (id, category, title, message, email, source, created_ms) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)");
  insert.bind_text(1, report.id);
  insert.bind_text(2, report.category);
  insert.bind_text(3, report.title);
  insert.bind_text(4, report.message);
  insert.bind_text(5, report.email);
  insert.bind_text(6, report.source);
  insert.bind_int64(7, report.created_ms);
  if (insert.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("submit feedback: ") + errmsg(db_));
  }
  tx.commit();
  return true;
}

std::vector<Feedback> Db::list_feedback(std::string_view status, std::int64_t before_ms,
                                       std::string_view before_id) const {
  Statement stmt(db_, status.empty()
    ? "SELECT id, category, title, message, email, source, status, priority, created_ms FROM feedback "
      "WHERE (created_ms, id) < (?, ?) ORDER BY created_ms DESC, id DESC LIMIT 26"
    : "SELECT id, category, title, message, email, source, status, priority, created_ms FROM feedback "
      "WHERE (created_ms, id) < (?, ?) AND status = ? ORDER BY created_ms DESC, id DESC LIMIT 26");
  stmt.bind_int64(1, before_ms);
  stmt.bind_text(2, before_id);
  if (!status.empty()) stmt.bind_text(3, status);
  std::vector<Feedback> rows;
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list feedback: ") + errmsg(db_));
    }
    rows.push_back({stmt.text(0), stmt.text(1), stmt.text(2), stmt.text(3), stmt.text(4),
                    stmt.text(5), stmt.text(6), stmt.text(7), stmt.i64(8)});
  }
}

bool Db::triage_feedback(std::string_view id, std::string_view status, std::string_view priority) {
  Statement stmt(db_, "UPDATE feedback SET status = ?, priority = ? WHERE id = ?");
  stmt.bind_text(1, status);
  stmt.bind_text(2, priority);
  stmt.bind_text(3, id);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("triage feedback: ") + errmsg(db_));
  }
  return changes(db_) != 0;
}

bool Db::set_admin_bit(std::string_view subject, bool on) {
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt stmt(db_, stmt_check_embedder_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_admin_bit: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_set_admin_bit_, "UPDATE embedders SET admin = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_admin_bit: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

bool Db::set_admin(std::string_view subject, bool on) {
  const std::optional<EmbedderIdentity> row = get_embedder(subject);
  if (!row) return false;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  if (on) {
    remember_admin(row->subject);
    if (!row->email.empty()) remember_admin(row->email);
  } else {
    forget_admin(row->subject);
    if (!row->email.empty()) forget_admin(row->email);
  }
  {
    CachedStmt stmt(db_, stmt_set_admin_bit_, "UPDATE embedders SET admin = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_admin: ") + errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

void Db::insert_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point expiry,
                            std::chrono::system_clock::time_point now) {
  const std::string hash = sha256_hex(raw_state);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt prune(db_, stmt_prune_oauth_states_, "DELETE FROM oauth_states WHERE expiry_ns <= ?");
    prune.bind_int64(1, to_ns(now));
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_oauth_state prune: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_insert_oauth_state_, "INSERT INTO oauth_states (state_hash, expiry_ns) VALUES (?, ?)");
    stmt.bind_text(1, hash);
    stmt.bind_int64(2, to_ns(expiry));
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_oauth_state: ") + errmsg(db_));
    }
  }
  tx.commit();
}

bool Db::consume_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point now) {
  const std::string hash = sha256_hex(raw_state);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  std::optional<std::int64_t> expiry_ns;
  {
    CachedStmt stmt(db_, stmt_consume_oauth_state_, "DELETE FROM oauth_states WHERE state_hash = ? RETURNING expiry_ns");
    stmt.bind_text(1, hash);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) {
      expiry_ns = stmt.i64(0);
    } else if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("consume_oauth_state: ") + errmsg(db_));
    }
  }
  tx.commit();
  return expiry_ns.has_value() && *expiry_ns > to_ns(now);
}

void Db::insert_dashboard_session(std::string_view raw_token, std::string_view embedder_id,
                                  std::string_view csrf, std::chrono::system_clock::time_point expiry,
                                  std::chrono::system_clock::time_point now) {
  const std::string hash = sha256_hex(raw_token);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt prune(db_, stmt_prune_dash_sessions_, "DELETE FROM dashboard_sessions WHERE expiry_ns <= ?");
    prune.bind_int64(1, to_ns(now));
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_dashboard_session prune: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_insert_dash_session_,
                    "INSERT INTO dashboard_sessions (token_hash, embedder_id, csrf_token, expiry_ns) "
                    "VALUES (?, ?, ?, ?)");
    stmt.bind_text(1, hash);
    stmt.bind_text(2, embedder_id);
    stmt.bind_text(3, csrf);
    stmt.bind_int64(4, to_ns(expiry));
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_dashboard_session: ") + errmsg(db_));
    }
  }
  tx.commit();
}

std::optional<Db::DashboardSession> Db::lookup_dashboard_session(std::string_view raw_token,
                                                                 std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  CachedStmt stmt(db_, stmt_lookup_dash_session_, "SELECT embedder_id, csrf_token, expiry_ns FROM dashboard_sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_dashboard_session: ") + errmsg(db_));
  }
  const std::int64_t expiry_ns = stmt.i64(2);
  // Live only while the stored expiry is strictly after now.
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  DashboardSession session;
  session.embedder_id = stmt.text(0);
  session.csrf = stmt.text(1);
  session.expiry = from_ns(expiry_ns);
  return session;
}

void Db::delete_dashboard_session(std::string_view raw_token) {
  const std::string hash = sha256_hex(raw_token);
  CachedStmt stmt(db_, stmt_delete_dash_session_, "DELETE FROM dashboard_sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("delete_dashboard_session: ") + errmsg(db_));
  }
}

Db::FreeDemoQuota Db::get_free_demo_quota(std::string_view embedder_id,
                                          std::chrono::system_clock::time_point now,
                                          std::chrono::seconds window_duration) const {
  CachedStmt stmt(db_, stmt_get_free_demo_quota_,
                  "SELECT window_start_ns, bytes_used, requests_used "
                  "FROM free_demo_quotas WHERE embedder_id = ?");
  stmt.bind_text(1, embedder_id);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return FreeDemoQuota{0, 0, now};
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("get_free_demo_quota: ") + errmsg(db_));
  }
  const std::int64_t window_start_ns = stmt.i64(0);
  const std::int64_t bytes_used = stmt.i64(1);
  const std::int64_t requests_used = stmt.i64(2);
  const auto window_start = from_ns(window_start_ns);
  if (window_duration.count() <= 0 || now >= window_start + window_duration) {
    return FreeDemoQuota{0, 0, now};
  }
  FreeDemoQuota out;
  out.bytes_used = bytes_used;
  out.requests_used = requests_used;
  out.window_start = window_start;
  return out;
}

Db::FreeDemoQuota Db::record_free_demo_usage(std::string_view embedder_id,
                                             std::int64_t request_body,
                                             std::int64_t response_body,
                                             std::chrono::system_clock::time_point now,
                                             std::chrono::seconds window_duration,
                                             std::int64_t request_delta) {
  if (request_body < 0 || response_body < 0 || request_delta < 0) {
    throw std::invalid_argument("byte sizes and request delta must be non-negative");
  }
  constexpr auto k_max = std::numeric_limits<std::int64_t>::max();
  if (request_body > k_max - response_body) {
    throw std::overflow_error("byte total overflows");
  }
  const std::int64_t total = request_body + response_body;
  const std::int64_t now_ns = to_ns(now);

  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  std::int64_t new_window_start_ns = now_ns;
  std::int64_t new_bytes_used = total;
  std::int64_t new_requests_used = request_delta;

  {
    CachedStmt stmt(db_, stmt_record_free_demo_sel_,
                    "SELECT window_start_ns, bytes_used, requests_used "
                    "FROM free_demo_quotas WHERE embedder_id = ? /*lock*/");
    stmt.bind_text(1, embedder_id);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) {
      const std::int64_t stored_start_ns = stmt.i64(0);
      const std::int64_t stored_bytes = stmt.i64(1);
      const std::int64_t stored_requests = stmt.i64(2);
      const auto stored_start = from_ns(stored_start_ns);
      if (window_duration.count() > 0 && now < stored_start + window_duration) {
        new_window_start_ns = stored_start_ns;
        new_bytes_used = add_consumed(stored_bytes, total);
        new_requests_used = add_consumed(stored_requests, request_delta);
      }
    } else if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("record_free_demo_usage: ") + errmsg(db_));
    }
  }

  {
    CachedStmt stmt(db_, stmt_record_free_demo_upsert_,
                    "INSERT INTO free_demo_quotas (embedder_id, window_start_ns, bytes_used, requests_used) "
                    "VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(embedder_id) DO UPDATE SET "
                    "window_start_ns = excluded.window_start_ns, "
                    "bytes_used = excluded.bytes_used, "
                    "requests_used = excluded.requests_used");
    stmt.bind_text(1, embedder_id);
    stmt.bind_int64(2, new_window_start_ns);
    stmt.bind_int64(3, new_bytes_used);
    stmt.bind_int64(4, new_requests_used);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("record_free_demo_usage upsert: ") + errmsg(db_));
    }
  }

  tx.commit();
  FreeDemoQuota out;
  out.bytes_used = new_bytes_used;
  out.requests_used = new_requests_used;
  out.window_start = from_ns(new_window_start_ns);
  return out;
}

void Db::insert_free_demo_session(std::string_view raw_token,
                                  std::string_view embedder_id,
                                  std::chrono::system_clock::time_point expiry,
                                  std::chrono::system_clock::time_point now) {
  const std::string hash = sha256_hex(raw_token);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt prune(db_, stmt_prune_free_demo_sessions_,
                     "DELETE FROM free_demo_sessions WHERE embedder_id = ? AND expiry_ns <= ?");
    prune.bind_text(1, embedder_id);
    prune.bind_int64(2, to_ns(now));
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_free_demo_session prune: ") + errmsg(db_));
    }
  }
  {
    CachedStmt stmt(db_, stmt_insert_free_demo_session_,
                    "INSERT INTO free_demo_sessions (token_hash, embedder_id, expiry_ns) VALUES (?, ?, ?)");
    stmt.bind_text(1, hash);
    stmt.bind_text(2, embedder_id);
    stmt.bind_int64(3, to_ns(expiry));
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("insert_free_demo_session: ") + errmsg(db_));
    }
  }
  tx.commit();
}

std::optional<Db::FreeDemoSession> Db::lookup_free_demo_session(std::string_view raw_token,
                                                                std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  CachedStmt stmt(db_, stmt_lookup_free_demo_session_,
                  "SELECT embedder_id, expiry_ns FROM free_demo_sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_free_demo_session: ") + errmsg(db_));
  }
  const std::int64_t expiry_ns = stmt.i64(1);
  // Live only while the stored expiry is strictly after now.
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  FreeDemoSession session;
  session.embedder_id = stmt.text(0);
  session.expiry = from_ns(expiry_ns);
  return session;
}

void Db::revoke_free_demo_sessions(std::string_view embedder_id) {
  CachedStmt stmt(db_, stmt_revoke_free_demo_sessions_, "DELETE FROM free_demo_sessions WHERE embedder_id = ?");
  stmt.bind_text(1, embedder_id);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("revoke_free_demo_sessions: ") + errmsg(db_));
  }
}

void Db::apply_cookie_mutations(std::string_view user_id, const std::vector<jar::CookieMutation>& mutations,
                                std::chrono::system_clock::time_point now) {
  if (mutations.empty()) return;
  const std::int64_t now_ns = to_ns(now);
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt prune(db_, stmt_prune_cookies_, "DELETE FROM cookies WHERE user_id = ? AND persistent = 1 AND expiry_ns <= ?");
    prune.bind_text(1, user_id);
    prune.bind_int64(2, now_ns);
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("apply_cookie_mutations prune: ") + errmsg(db_));
    }
  }
  for (const jar::CookieMutation& m : mutations) {
    if (m.remove) {
      CachedStmt del(db_, stmt_delete_cookie_,
                     "DELETE FROM cookies WHERE user_id = ? AND name = ? AND domain = ? AND path = ?");
      del.bind_text(1, user_id);
      del.bind_text(2, m.cookie.name);
      del.bind_text(3, m.cookie.domain);
      del.bind_text(4, m.cookie.path);
      if (del.step() != SQLITE_DONE) {
        throw std::runtime_error(std::string("apply_cookie_mutations delete: ") + errmsg(db_));
      }
    } else {
      CachedStmt upsert(
          db_, stmt_upsert_cookie_,
          "INSERT INTO cookies "
          "(user_id, name, value, domain, path, host_only, secure, persistent, expiry_ns, created_ns, seq) "
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT MAX(seq) FROM cookies WHERE user_id = ?), 0) + 1) "
          "ON CONFLICT(user_id, name, domain, path) DO UPDATE SET "
          "value = excluded.value, "
          "host_only = excluded.host_only, "
          "secure = excluded.secure, "
          "persistent = excluded.persistent, "
          "expiry_ns = excluded.expiry_ns");
      upsert.bind_text(1, user_id);
      upsert.bind_text(2, m.cookie.name);
      upsert.bind_text(3, m.cookie.value);
      upsert.bind_text(4, m.cookie.domain);
      upsert.bind_text(5, m.cookie.path);
      upsert.bind_int64(6, m.cookie.host_only ? 1 : 0);
      upsert.bind_int64(7, m.cookie.secure ? 1 : 0);
      upsert.bind_int64(8, m.cookie.persistent ? 1 : 0);
      upsert.bind_int64(9, m.cookie.expiry_ns);
      upsert.bind_int64(10, m.cookie.created_ns);
      upsert.bind_text(11, user_id);
      if (upsert.step() != SQLITE_DONE) {
        throw std::runtime_error(std::string("apply_cookie_mutations upsert: ") + errmsg(db_));
      }
    }
  }
  tx.commit();
}

std::vector<jar::CookieRecord> Db::load_cookies(std::string_view user_id,
                                                std::chrono::system_clock::time_point now) {
  const std::int64_t now_ns = to_ns(now);
  std::vector<jar::CookieRecord> live;
  bool saw_expired = false;
  {
    CachedStmt stmt(db_, stmt_load_cookies_,
                    "SELECT name, value, domain, path, host_only, secure, persistent, expiry_ns, created_ns, seq "
                    "FROM cookies WHERE user_id = ?");
    stmt.bind_text(1, user_id);
    for (;;) {
      const int rc = stmt.step();
      if (rc == SQLITE_DONE) break;
      if (rc != SQLITE_ROW) {
        throw std::runtime_error(std::string("load_cookies: ") + errmsg(db_));
      }
      jar::CookieRecord rec;
      rec.user_id.assign(user_id);
      rec.name = stmt.text(0);
      rec.value = stmt.text(1);
      rec.domain = stmt.text(2);
      rec.path = stmt.text(3);
      rec.host_only = stmt.i64(4) != 0;
      rec.secure = stmt.i64(5) != 0;
      rec.persistent = stmt.i64(6) != 0;
      rec.expiry_ns = stmt.i64(7);
      rec.created_ns = stmt.i64(8);
      rec.seq = stmt.i64(9);
      if (rec.persistent && rec.expiry_ns <= now_ns) {
        saw_expired = true;
      } else {
        live.push_back(std::move(rec));
      }
    }
  }
  if (saw_expired) {
    CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
    CachedStmt prune(db_, stmt_prune_cookies_, "DELETE FROM cookies WHERE user_id = ? AND persistent = 1 AND expiry_ns <= ?");
    prune.bind_text(1, user_id);
    prune.bind_int64(2, now_ns);
    if (prune.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("load_cookies prune: ") + errmsg(db_));
    }
    tx.commit();
  }
  return live;
}

bool Db::has_x402_nonce(std::string_view nonce_key) const {
  CachedStmt stmt(db_, stmt_has_x402_nonce_, "SELECT 1 FROM x402_nonces WHERE nonce_key = ?");
  stmt.bind_text(1, nonce_key);
  const int rc = stmt.step();
  if (rc == SQLITE_ROW) return true;
  if (rc == SQLITE_DONE) return false;
  throw std::runtime_error(std::string("has_x402_nonce: ") + errmsg(db_));
}

Db::TopupReserveResult Db::reserve_x402_topup_credit(std::string_view nonce_key, std::string_view embedder_id,
                                                     std::string_view payer, std::string_view network,
                                                     std::string_view amount, std::int64_t credit_bytes,
                                                     std::int64_t now_ns, std::int64_t& new_balance) {
  if (credit_bytes <= 0) {
    throw std::invalid_argument("credit_bytes must be positive");
  }
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt ins(
        db_, stmt_x402_reserve_ins_,
        "INSERT OR IGNORE INTO x402_nonces "
        "(nonce_key, embedder_id, payer, network, amount, credited_bytes, status, tx_hash, created_ns) "
        "VALUES (?, ?, ?, ?, ?, ?, 'pending', '', ?)");
    ins.bind_text(1, nonce_key);
    ins.bind_text(2, embedder_id);
    ins.bind_text(3, payer);
    ins.bind_text(4, network);
    ins.bind_text(5, amount);
    ins.bind_int64(6, credit_bytes);
    ins.bind_int64(7, now_ns);
    if (ins.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("reserve_x402_topup_credit insert: ") + errmsg(db_));
    }
    if (changes(db_) == 0) {
      return TopupReserveResult::replayed;
    }
  }
  std::int64_t balance = 0;
  {
    CachedStmt sel(db_, stmt_x402_emb_sel_, "SELECT balance FROM embedders WHERE id = ? /*lock*/");
    sel.bind_text(1, embedder_id);
    const int rc = sel.step();
    if (rc == SQLITE_DONE) {
      return TopupReserveResult::unknown_embedder;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("reserve_x402_topup_credit select: ") + errmsg(db_));
    }
    balance = sel.i64(0);
  }
  if (balance > std::numeric_limits<std::int64_t>::max() - credit_bytes) {
    return TopupReserveResult::overflow;
  }
  const std::int64_t updated = balance + credit_bytes;
  {
    CachedStmt upd(db_, stmt_x402_emb_upd_, "UPDATE embedders SET balance = ? WHERE id = ?");
    upd.bind_int64(1, updated);
    upd.bind_text(2, embedder_id);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("reserve_x402_topup_credit update: ") + errmsg(db_));
    }
  }
  tx.commit();
  new_balance = updated;
  return TopupReserveResult::ok;
}

void Db::commit_x402_topup_settlement(std::string_view nonce_key, std::string_view tx_hash) {
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt upd(db_, stmt_x402_commit_upd_, "UPDATE x402_nonces SET status = 'settled', tx_hash = ? WHERE nonce_key = ?");
    upd.bind_text(1, tx_hash);
    upd.bind_text(2, nonce_key);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("commit_x402_topup_settlement: ") + errmsg(db_));
    }
  }
  {
    CachedStmt upd_emb(db_, stmt_x402_commit_emb_upd_,
                       "UPDATE embedders SET trial_ended = 1 "
                       "WHERE id = (SELECT embedder_id FROM x402_nonces WHERE nonce_key = ?) AND trial_ended = 0");
    upd_emb.bind_text(1, nonce_key);
    if (upd_emb.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("commit_x402_topup_settlement embedder: ") + errmsg(db_));
    }
  }
  tx.commit();
}

void Db::rollback_x402_topup_credit(std::string_view nonce_key, std::string_view embedder_id,
                                    std::int64_t credit_bytes) {
  if (credit_bytes <= 0) return;
  CachedTransaction tx(db_, stmt_begin_, stmt_commit_, stmt_rollback_);
  {
    CachedStmt del(db_, stmt_x402_rollback_del_, "DELETE FROM x402_nonces WHERE nonce_key = ? AND status = 'pending'");
    del.bind_text(1, nonce_key);
    if (del.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("rollback_x402_topup_credit delete: ") + errmsg(db_));
    }
    if (changes(db_) == 0) {
      tx.commit();
      return;
    }
  }
  std::int64_t balance = 0;
  {
    CachedStmt sel(db_, stmt_x402_emb_sel_, "SELECT balance FROM embedders WHERE id = ? /*lock*/");
    sel.bind_text(1, embedder_id);
    const int rc = sel.step();
    if (rc == SQLITE_DONE) {
      tx.commit();
      return;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("rollback_x402_topup_credit select: ") + errmsg(db_));
    }
    balance = sel.i64(0);
  }
  const std::int64_t reverted = debit_floor(balance, credit_bytes);
  {
    CachedStmt upd(db_, stmt_x402_emb_upd_, "UPDATE embedders SET balance = ? WHERE id = ?");
    upd.bind_int64(1, reverted);
    upd.bind_text(2, embedder_id);
    if (upd.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("rollback_x402_topup_credit update: ") + errmsg(db_));
    }
  }
  tx.commit();
}

}  // namespace wormhole::store
