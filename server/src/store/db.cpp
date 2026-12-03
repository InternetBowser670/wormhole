#include "store/db.hpp"

#include <sqlite3.h>

#include <limits>
#include <stdexcept>

namespace wormhole::store {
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
  std::string msg(data);
  msg.push_back(static_cast<char>(0x80));
  while ((msg.size() % 64) != 56) {
    msg.push_back('\0');
  }
  for (int shift = 56; shift >= 0; shift -= 8) {
    msg.push_back(static_cast<char>((bit_len >> shift) & 0xffu));
  }

  for (std::size_t off = 0; off < msg.size(); off += 64) {
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      const auto* p = reinterpret_cast<const unsigned char*>(msg.data() + off) + (i * 4);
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

class Transaction {
 public:
  explicit Transaction(sqlite3* db) : db_(db) {
    char* err = nullptr;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, &err) != SQLITE_OK) {
      const std::string msg = err != nullptr ? err : "BEGIN failed";
      sqlite3_free(err);
      throw std::runtime_error(msg);
    }
  }

  Transaction(const Transaction&) = delete;
  Transaction& operator=(const Transaction&) = delete;

  ~Transaction() {
    if (open_) {
      sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }

  void commit() {
    char* err = nullptr;
    if (sqlite3_exec(db_, "COMMIT", nullptr, nullptr, &err) != SQLITE_OK) {
      const std::string msg = err != nullptr ? err : "COMMIT failed";
      sqlite3_free(err);
      throw std::runtime_error(msg);
    }
    open_ = false;
  }

 private:
  sqlite3* db_;
  bool open_ = true;
};

class Statement {
 public:
  Statement(sqlite3* db, const char* sql) : db_(db) {
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
      throw std::runtime_error(std::string("prepare: ") + sqlite3_errmsg(db_));
    }
  }

  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;

  ~Statement() { sqlite3_finalize(stmt_); }

  void bind_text(int index, std::string_view value) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
      throw std::invalid_argument("text value too long");
    }
    const char* data = value.data() == nullptr ? "" : value.data();
    if (sqlite3_bind_text(stmt_, index, data, static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
      throw std::runtime_error(std::string("bind text: ") + sqlite3_errmsg(db_));
    }
  }

  void bind_int64(int index, std::int64_t value) {
    if (sqlite3_bind_int64(stmt_, index, value) != SQLITE_OK) {
      throw std::runtime_error(std::string("bind int: ") + sqlite3_errmsg(db_));
    }
  }

  int step() { return sqlite3_step(stmt_); }

  sqlite3_stmt* get() const { return stmt_; }

 private:
  sqlite3* db_;
  sqlite3_stmt* stmt_ = nullptr;
};

std::string column_text(sqlite3_stmt* stmt, int column) {
  const auto* text = sqlite3_column_text(stmt, column);
  if (text == nullptr) {
    return {};
  }
  const int n = sqlite3_column_bytes(stmt, column);
  return std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(n));
}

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

bool embedders_has_column(sqlite3* db, std::string_view column) {
  Statement stmt(db, "PRAGMA table_info(embedders)");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return false;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("table_info: ") + sqlite3_errmsg(db));
    }
    if (column_text(stmt.get(), 1) == column) {
      return true;
    }
  }
}

Db::EmbedderIdentity read_embedder(sqlite3_stmt* stmt) {
  Db::EmbedderIdentity out;
  out.subject = column_text(stmt, 0);
  out.email = column_text(stmt, 1);
  out.name = column_text(stmt, 2);
  out.unlimited = sqlite3_column_int64(stmt, 3) != 0;
  out.balance = sqlite3_column_int64(stmt, 4);
  out.admin = sqlite3_column_int64(stmt, 5) != 0;
  return out;
}

}  // namespace

Db::Db(std::string_view path) {
  const std::string path_str(path);
  if (sqlite3_open(path_str.c_str(), &db_) != SQLITE_OK) {
    const std::string msg = db_ != nullptr ? sqlite3_errmsg(db_) : "sqlite open failed";
    if (db_ != nullptr) {
      sqlite3_close(db_);
      db_ = nullptr;
    }
    throw std::runtime_error(msg);
  }
  try {
    sqlite3_busy_timeout(db_, 5000);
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
        ");");
    // Older files have only id and balance. Named seed INSERTs rely on defaults.
    if (!embedders_has_column(db_, "email")) {
      exec("ALTER TABLE embedders ADD COLUMN email TEXT NOT NULL DEFAULT ''");
    }
    if (!embedders_has_column(db_, "name")) {
      exec("ALTER TABLE embedders ADD COLUMN name TEXT NOT NULL DEFAULT ''");
    }
    if (!embedders_has_column(db_, "unlimited")) {
      exec("ALTER TABLE embedders ADD COLUMN unlimited INTEGER NOT NULL DEFAULT 0");
    }
    if (!embedders_has_column(db_, "admin")) {
      exec("ALTER TABLE embedders ADD COLUMN admin INTEGER NOT NULL DEFAULT 0");
    }
  } catch (...) {
    sqlite3_close(db_);
    db_ = nullptr;
    throw;
  }
}

Db::~Db() {
  if (db_ != nullptr) {
    sqlite3_close_v2(db_);
    db_ = nullptr;
  }
}

void Db::exec(const char* sql) {
  char* err = nullptr;
  if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    const std::string msg = err != nullptr ? err : sqlite3_errmsg(db_);
    sqlite3_free(err);
    throw std::runtime_error(msg);
  }
}

void Db::seed_embedder(std::string_view embedder_id, std::int64_t balance) {
  Statement stmt(db_, "INSERT INTO embedders (id, balance) VALUES (?, ?)");
  stmt.bind_text(1, embedder_id);
  stmt.bind_int64(2, balance);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("seed_embedder: ") + sqlite3_errmsg(db_));
  }
}

void Db::seed_user(std::string_view user_id, std::string_view embedder_id, std::int64_t remaining) {
  Statement stmt(db_, "INSERT INTO users (id, embedder_id, remaining, consumed) VALUES (?, ?, ?, 0)");
  stmt.bind_text(1, user_id);
  stmt.bind_text(2, embedder_id);
  stmt.bind_int64(3, remaining);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("seed_user: ") + sqlite3_errmsg(db_));
  }
}

Db::Budgets Db::budgets(std::string_view user_id, std::string_view embedder_id) const {
  Budgets out;
  {
    Statement stmt(db_, "SELECT remaining FROM users WHERE id = ?");
    stmt.bind_text(1, user_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("budgets: unknown user");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("budgets: ") + sqlite3_errmsg(db_));
    }
    out.user_remaining = sqlite3_column_int64(stmt.get(), 0);
  }
  {
    Statement stmt(db_, "SELECT balance, unlimited FROM embedders WHERE id = ?");
    stmt.bind_text(1, embedder_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("budgets: unknown embedder");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("budgets: ") + sqlite3_errmsg(db_));
    }
    out.embedder_remaining = sqlite3_column_int64(stmt.get(), 0);
    out.embedder_unlimited = sqlite3_column_int64(stmt.get(), 1) != 0;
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

  Transaction tx(db_);
  std::int64_t remaining = 0;
  std::int64_t consumed = 0;
  std::int64_t balance = 0;
  {
    Statement stmt(db_, "SELECT remaining, consumed FROM users WHERE id = ?");
    stmt.bind_text(1, user_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("apply_bytes: unknown user");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("apply_bytes: ") + sqlite3_errmsg(db_));
    }
    remaining = sqlite3_column_int64(stmt.get(), 0);
    consumed = sqlite3_column_int64(stmt.get(), 1);
  }
  {
    Statement stmt(db_, "SELECT balance FROM embedders WHERE id = ?");
    stmt.bind_text(1, embedder_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      throw std::runtime_error("apply_bytes: unknown embedder");
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("apply_bytes: ") + sqlite3_errmsg(db_));
    }
    balance = sqlite3_column_int64(stmt.get(), 0);
  }

  const std::int64_t new_remaining = debit_floor(remaining, total);
  const std::int64_t new_balance = debit_floor(balance, total);
  const std::int64_t new_consumed = add_consumed(consumed, total);

  {
    Statement stmt(db_, "UPDATE users SET remaining = ?, consumed = ? WHERE id = ? RETURNING id");
    stmt.bind_int64(1, new_remaining);
    stmt.bind_int64(2, new_consumed);
    stmt.bind_text(3, user_id);
    if (stmt.step() != SQLITE_ROW) {
      throw std::runtime_error(std::string("apply_bytes user update: ") + sqlite3_errmsg(db_));
    }
  }
  {
    Statement stmt(db_, "UPDATE embedders SET balance = ? WHERE id = ? RETURNING id");
    stmt.bind_int64(1, new_balance);
    stmt.bind_text(2, embedder_id);
    if (stmt.step() != SQLITE_ROW) {
      throw std::runtime_error(std::string("apply_bytes embedder update: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
}

void Db::insert_session(std::string_view raw_token, std::string_view embedder_id, std::string_view user_id,
                        std::chrono::system_clock::time_point expiry) {
  const std::string hash = sha256_hex(raw_token);
  Statement stmt(db_,
                 "INSERT INTO sessions (token_hash, embedder_id, user_id, expiry_ns) VALUES (?, ?, ?, ?)");
  stmt.bind_text(1, hash);
  stmt.bind_text(2, embedder_id);
  stmt.bind_text(3, user_id);
  stmt.bind_int64(4, to_ns(expiry));
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("insert_session: ") + sqlite3_errmsg(db_));
  }
}

std::optional<Db::Session> Db::lookup_session(std::string_view raw_token,
                                              std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  Statement stmt(db_, "SELECT embedder_id, user_id, expiry_ns FROM sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_session: ") + sqlite3_errmsg(db_));
  }
  const std::int64_t expiry_ns = sqlite3_column_int64(stmt.get(), 2);
  // Live only while the stored expiry is strictly after now.
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  Session session;
  session.embedder_id = column_text(stmt.get(), 0);
  session.user_id = column_text(stmt.get(), 1);
  session.expiry = from_ns(expiry_ns);
  return session;
}

Db::EmbedderIdentity Db::upsert_google_embedder(std::string_view subject, std::string_view email,
                                                std::string_view name) {
  Transaction tx(db_);
  {
    Statement stmt(db_,
                   "INSERT INTO embedders (id, balance, email, name, unlimited) VALUES (?, 0, ?, ?, 0) "
                   "ON CONFLICT(id) DO UPDATE SET "
                   "email = excluded.email, "
                   "name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE embedders.name END");
    stmt.bind_text(1, subject);
    stmt.bind_text(2, email);
    stmt.bind_text(3, name);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("upsert_google_embedder: ") + sqlite3_errmsg(db_));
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
  Statement stmt(db_,
                 "SELECT id, email, name, unlimited, balance, "
                 "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                 "OR (embedders.email <> '' AND entry = lower(embedders.email))) "
                 "FROM embedders WHERE id = ?");
  stmt.bind_text(1, subject);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("get_embedder: ") + sqlite3_errmsg(db_));
  }
  return read_embedder(stmt.get());
}

std::vector<Db::EmbedderIdentity> Db::list_embedders() const {
  std::vector<EmbedderIdentity> rows;
  Statement stmt(db_,
                 "SELECT id, email, name, unlimited, balance, "
                 "EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
                 "OR (embedders.email <> '' AND entry = lower(embedders.email))) "
                 "FROM embedders ORDER BY email, id");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_embedders: ") + sqlite3_errmsg(db_));
    }
    rows.push_back(read_embedder(stmt.get()));
  }
}

std::vector<Db::UserAccount> Db::list_users() const {
  std::vector<UserAccount> rows;
  Statement stmt(db_, "SELECT id, embedder_id, remaining, consumed FROM users ORDER BY embedder_id, id");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_users: ") + sqlite3_errmsg(db_));
    }
    UserAccount row;
    row.id = column_text(stmt.get(), 0);
    row.embedder_id = column_text(stmt.get(), 1);
    row.remaining = sqlite3_column_int64(stmt.get(), 2);
    row.consumed = sqlite3_column_int64(stmt.get(), 3);
    rows.push_back(std::move(row));
  }
}

bool Db::set_user_remaining(std::string_view user_id, std::int64_t remaining) {
  if (remaining < 0) return false;
  Transaction tx(db_);
  {
    Statement stmt(db_, "SELECT id FROM users WHERE id = ?");
    stmt.bind_text(1, user_id);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_user_remaining: ") + sqlite3_errmsg(db_));
    }
  }
  {
    Statement stmt(db_, "UPDATE users SET remaining = ? WHERE id = ?");
    stmt.bind_int64(1, remaining);
    stmt.bind_text(2, user_id);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_user_remaining: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

std::int64_t Db::count_embedders() const {
  Statement stmt(db_, "SELECT COUNT(*) FROM embedders");
  if (stmt.step() != SQLITE_ROW) {
    throw std::runtime_error(std::string("count_embedders: ") + sqlite3_errmsg(db_));
  }
  return sqlite3_column_int64(stmt.get(), 0);
}

bool Db::set_unlimited(std::string_view subject, bool on) {
  Transaction tx(db_);
  {
    Statement stmt(db_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) {
      return false;
    }
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_unlimited: ") + sqlite3_errmsg(db_));
    }
  }
  {
    Statement stmt(db_, "UPDATE embedders SET unlimited = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_unlimited: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

void Db::remember_admin(std::string_view entry) {
  const std::string key = admin_key(entry);
  if (key.empty()) return;
  Statement stmt(db_, "INSERT OR IGNORE INTO admins (entry) VALUES (?)");
  stmt.bind_text(1, key);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("remember_admin: ") + sqlite3_errmsg(db_));
  }
}

void Db::forget_admin(std::string_view entry) {
  const std::string key = admin_key(entry);
  if (key.empty()) return;
  Statement stmt(db_, "DELETE FROM admins WHERE entry = ?");
  stmt.bind_text(1, key);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("forget_admin: ") + sqlite3_errmsg(db_));
  }
}

bool Db::is_saved_admin(std::string_view subject, std::string_view email) const {
  if (!subject.empty()) {
    Statement stmt(db_, "SELECT 1 FROM admins WHERE entry = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) return true;
    if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("is_saved_admin: ") + sqlite3_errmsg(db_));
    }
  }
  const std::string mail = ascii_lower(email);
  if (mail.empty()) return false;
  Statement stmt(db_, "SELECT 1 FROM admins WHERE entry = ?");
  stmt.bind_text(1, mail);
  const int rc = stmt.step();
  if (rc == SQLITE_ROW) return true;
  if (rc != SQLITE_DONE) {
    throw std::runtime_error(std::string("is_saved_admin: ") + sqlite3_errmsg(db_));
  }
  return false;
}

std::vector<std::string> Db::list_admins() const {
  std::vector<std::string> rows;
  Statement stmt(db_, "SELECT entry FROM admins ORDER BY entry");
  for (;;) {
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return rows;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("list_admins: ") + sqlite3_errmsg(db_));
    }
    rows.push_back(column_text(stmt.get(), 0));
  }
}

bool Db::set_admin_bit(std::string_view subject, bool on) {
  Transaction tx(db_);
  {
    Statement stmt(db_, "SELECT id FROM embedders WHERE id = ?");
    stmt.bind_text(1, subject);
    const int rc = stmt.step();
    if (rc == SQLITE_DONE) return false;
    if (rc != SQLITE_ROW) {
      throw std::runtime_error(std::string("set_admin_bit: ") + sqlite3_errmsg(db_));
    }
  }
  {
    Statement stmt(db_, "UPDATE embedders SET admin = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_admin_bit: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

bool Db::set_admin(std::string_view subject, bool on) {
  const std::optional<EmbedderIdentity> row = get_embedder(subject);
  if (!row) return false;
  Transaction tx(db_);
  if (on) {
    remember_admin(row->subject);
    if (!row->email.empty()) remember_admin(row->email);
  } else {
    forget_admin(row->subject);
    if (!row->email.empty()) forget_admin(row->email);
  }
  {
    Statement stmt(db_, "UPDATE embedders SET admin = ? WHERE id = ?");
    stmt.bind_int64(1, on ? 1 : 0);
    stmt.bind_text(2, subject);
    if (stmt.step() != SQLITE_DONE) {
      throw std::runtime_error(std::string("set_admin: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
  return true;
}

void Db::insert_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point expiry) {
  const std::string hash = sha256_hex(raw_state);
  Statement stmt(db_, "INSERT INTO oauth_states (state_hash, expiry_ns) VALUES (?, ?)");
  stmt.bind_text(1, hash);
  stmt.bind_int64(2, to_ns(expiry));
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("insert_oauth_state: ") + sqlite3_errmsg(db_));
  }
}

bool Db::consume_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point now) {
  const std::string hash = sha256_hex(raw_state);
  Transaction tx(db_);
  std::optional<std::int64_t> expiry_ns;
  {
    Statement stmt(db_, "DELETE FROM oauth_states WHERE state_hash = ? RETURNING expiry_ns");
    stmt.bind_text(1, hash);
    const int rc = stmt.step();
    if (rc == SQLITE_ROW) {
      expiry_ns = sqlite3_column_int64(stmt.get(), 0);
    } else if (rc != SQLITE_DONE) {
      throw std::runtime_error(std::string("consume_oauth_state: ") + sqlite3_errmsg(db_));
    }
  }
  tx.commit();
  return expiry_ns.has_value() && *expiry_ns > to_ns(now);
}

void Db::insert_dashboard_session(std::string_view raw_token, std::string_view embedder_id,
                                  std::string_view csrf, std::chrono::system_clock::time_point expiry) {
  const std::string hash = sha256_hex(raw_token);
  Statement stmt(db_,
                 "INSERT INTO dashboard_sessions (token_hash, embedder_id, csrf_token, expiry_ns) "
                 "VALUES (?, ?, ?, ?)");
  stmt.bind_text(1, hash);
  stmt.bind_text(2, embedder_id);
  stmt.bind_text(3, csrf);
  stmt.bind_int64(4, to_ns(expiry));
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("insert_dashboard_session: ") + sqlite3_errmsg(db_));
  }
}

std::optional<Db::DashboardSession> Db::lookup_dashboard_session(std::string_view raw_token,
                                                                 std::chrono::system_clock::time_point now) const {
  const std::string hash = sha256_hex(raw_token);
  Statement stmt(db_,
                 "SELECT embedder_id, csrf_token, expiry_ns FROM dashboard_sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  const int rc = stmt.step();
  if (rc == SQLITE_DONE) {
    return std::nullopt;
  }
  if (rc != SQLITE_ROW) {
    throw std::runtime_error(std::string("lookup_dashboard_session: ") + sqlite3_errmsg(db_));
  }
  const std::int64_t expiry_ns = sqlite3_column_int64(stmt.get(), 2);
  // Live only while the stored expiry is strictly after now.
  if (expiry_ns <= to_ns(now)) {
    return std::nullopt;
  }
  DashboardSession session;
  session.embedder_id = column_text(stmt.get(), 0);
  session.csrf = column_text(stmt.get(), 1);
  session.expiry = from_ns(expiry_ns);
  return session;
}

void Db::delete_dashboard_session(std::string_view raw_token) {
  const std::string hash = sha256_hex(raw_token);
  Statement stmt(db_, "DELETE FROM dashboard_sessions WHERE token_hash = ?");
  stmt.bind_text(1, hash);
  if (stmt.step() != SQLITE_DONE) {
    throw std::runtime_error(std::string("delete_dashboard_session: ") + sqlite3_errmsg(db_));
  }
}

}  // namespace wormhole::store
