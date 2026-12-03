#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace wormhole::store {

class Db {
 public:
  explicit Db(std::string_view path);
  ~Db();

  Db(const Db&) = delete;
  Db& operator=(const Db&) = delete;

  void seed_embedder(std::string_view embedder_id, std::int64_t balance);
  void seed_user(std::string_view user_id, std::string_view embedder_id, std::int64_t remaining);

  struct Budgets {
    std::int64_t user_remaining;
    std::int64_t embedder_remaining;
    bool embedder_unlimited = false;
  };

  Budgets budgets(std::string_view user_id, std::string_view embedder_id) const;

  // One transaction. Subtracts request_body + response_body from both ledgers,
  // floors each at 0, and adds that same total to the user's consumed counter.
  void apply_bytes(std::string_view user_id, std::string_view embedder_id, std::int64_t request_body,
                   std::int64_t response_body);

  // raw_token is hashed before it is stored. This is the library seam, not an HTTP route.
  void insert_session(std::string_view raw_token, std::string_view embedder_id, std::string_view user_id,
                      std::chrono::system_clock::time_point expiry);

  struct Session {
    std::string embedder_id;
    std::string user_id;
    std::chrono::system_clock::time_point expiry;
  };

  // nullopt when the token is unknown or expiry is not strictly after now.
  // The raw token is not part of the result.
  std::optional<Session> lookup_session(std::string_view raw_token,
                                        std::chrono::system_clock::time_point now) const;

  struct EmbedderIdentity {
    std::string subject;
    std::string email;
    std::string name;
    bool unlimited = false;
    bool admin = false;
    std::int64_t balance = 0;
  };

  // id is the Google subject. New row: balance 0, unlimited 0, admin 0.
  // Conflict on id: update email always; update name only when the new name is
  // non-empty. Balance, unlimited, and admin stay put. Does not insert a second row.
  EmbedderIdentity upsert_google_embedder(std::string_view subject, std::string_view email,
                                          std::string_view name);

  std::optional<EmbedderIdentity> get_embedder(std::string_view subject) const;
  std::vector<EmbedderIdentity> list_embedders() const;
  std::int64_t count_embedders() const;

  // false if the subject does not exist. Does not insert.
  bool set_unlimited(std::string_view subject, bool on);

  // Admin list. An entry is a Google subject or an email. Emails are matched
  // case-insensitively. This is not a process flag.
  void remember_admin(std::string_view entry);
  void forget_admin(std::string_view entry);
  bool is_saved_admin(std::string_view subject, std::string_view email) const;
  std::vector<std::string> list_admins() const;
  // Writes the admin column only. Does not change the admin list.
  // False if the subject does not exist.
  bool set_admin_bit(std::string_view subject, bool on);
  // Grants or revokes a stored embedder on the admin list and the admin column.
  // False if the subject does not exist. Does not insert an embedder.
  bool set_admin(std::string_view subject, bool on);

  struct UserAccount {
    std::string id;
    std::string embedder_id;
    std::int64_t remaining = 0;
    std::int64_t consumed = 0;
  };

  std::vector<UserAccount> list_users() const;
  // false if the user does not exist or remaining is negative. Does not insert.
  bool set_user_remaining(std::string_view user_id, std::int64_t remaining);

  void insert_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point expiry);
  // true only when the hash is present and expiry_ns is strictly after now.
  // Deletes the row when it was present, including when it is already expired.
  bool consume_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point now);

  struct DashboardSession {
    std::string embedder_id;
    std::string csrf;
    std::chrono::system_clock::time_point expiry;
  };

  // raw_token is hashed before storage. csrf is stored as given.
  void insert_dashboard_session(std::string_view raw_token, std::string_view embedder_id,
                                std::string_view csrf, std::chrono::system_clock::time_point expiry);

  // nullopt when unknown or expiry_ns is not strictly after now.
  std::optional<DashboardSession> lookup_dashboard_session(std::string_view raw_token,
                                                           std::chrono::system_clock::time_point now) const;
  void delete_dashboard_session(std::string_view raw_token);

 private:
  sqlite3* db_ = nullptr;

  void exec(const char* sql);
};

using EmbedderIdentity = Db::EmbedderIdentity;
using DashboardSession = Db::DashboardSession;
using UserAccount = Db::UserAccount;

}  // namespace wormhole::store
