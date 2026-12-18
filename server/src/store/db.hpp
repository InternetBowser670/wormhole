#pragma once

#include "jar/jar.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3_stmt;

namespace wormhole::store {

struct Feedback {
  std::string id;
  std::string category;
  std::string title;
  std::string message;
  std::string email;
  std::string source;
  std::string status;
  std::string priority;
  std::int64_t created_ms = 0;
};

struct Conn;

class Db {
 public:
  // path is a SQLite file, or a postgres:// / postgresql:// URL for a shared hosted database.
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
    std::int64_t trial_started_ns = 0;
    std::int64_t trial_remaining_bytes = 0;
    bool trial_ended = false;
  };

  Budgets budgets(std::string_view user_id, std::string_view embedder_id) const;

  // One transaction. Subtracts request_body + response_body from both ledgers,
  // floors each at 0, and adds that same total to the user's consumed counter.
  void apply_bytes(std::string_view user_id, std::string_view embedder_id, std::int64_t request_body,
                   std::int64_t response_body);

  // raw_token is hashed before it is stored. Prunes expired sessions as of now.
  void insert_session(std::string_view raw_token, std::string_view embedder_id, std::string_view user_id,
                      std::chrono::system_clock::time_point expiry, bool unrestricted = false,
                      std::chrono::system_clock::time_point now = std::chrono::system_clock::now(),
                      std::string_view custom_domain_host = "");

  struct Session {
    std::string embedder_id;
    std::string user_id;
    std::chrono::system_clock::time_point expiry;
    bool unrestricted = false;
    std::string token_hash;
    std::string custom_domain_host;
  };

  // nullopt when the token is unknown or expiry is not strictly after now.
  // The raw token is not part of the result.
  std::optional<Session> lookup_session(std::string_view raw_token,
                                        std::chrono::system_clock::time_point now) const;

  struct CustomDomain {
    std::string mode;               // "", "path_rewrite", "subdomain"
    std::string scheme = "https";   // "https" or "http"
    std::string host;               // lowercase normalized host[:port]
    std::string prefix;             // "" or "/neutral-prefix" (no trailing slash)
    bool verified = false;
    std::string verify_token;       // "whv_..."
    bool encode_targets = false;
    bool is_default = false;
    std::int64_t created_at = 0;    // epoch seconds

    bool configured() const noexcept {
      return !host.empty() && (mode == "path_rewrite" || mode == "subdomain");
    }
    bool active() const noexcept { return verified && configured(); }
    std::string origin() const {
      if (host.empty()) return {};
      return (scheme.empty() ? std::string("https") : scheme) + "://" + host;
    }
    std::string public_base() const {
      if (host.empty()) return {};
      return origin() + prefix;
    }
  };

  struct SessionWithBudgets {
    Session session;
    Budgets budgets;
    bool embedder_admin = false;
    CustomDomain custom_domain;
  };

  // Single-query lookup of a live session joined with its user and embedder budgets.
  // Returns nullopt if the token is unknown, expired, or its user/embedder row is missing.
  std::optional<SessionWithBudgets> lookup_session_with_budgets(std::string_view raw_token,
                                                                std::chrono::system_clock::time_point now) const;

  struct EmbedderIdentity {
    std::string subject;
    std::string email;
    std::string name;
    bool unlimited = false;
    bool admin = false;
    std::int64_t balance = 0;
    bool has_secret = false;
    std::string secret_prefix;
    CustomDomain custom_domain;
    std::vector<CustomDomain> custom_domains;
    std::int64_t trial_started_ns = 0;
    std::int64_t trial_remaining_bytes = 0;
    bool trial_ended = false;
  };

  enum class CustomDomainWriteResult { ok, missing, conflict, limit_exceeded, unverified };
  enum class TrialStartResult { ok, missing, already_used, disabled };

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
  // false if negative or the subject does not exist. Does not insert.
  bool set_embedder_balance(std::string_view subject, std::int64_t balance);
  // Once-per-account operator trial activation and expiry sync.
  TrialStartResult start_embedder_trial(std::string_view subject, std::int64_t trial_bytes,
                                        int trial_duration_seconds, std::chrono::system_clock::time_point now);
  bool expire_embedder_trial_if_needed(std::string_view subject, int trial_duration_seconds,
                                       std::chrono::system_clock::time_point now);
  // Hashes raw_secret via SHA-256 before storing. false if the subject does not exist or secret is empty.
  bool set_embedder_secret(std::string_view subject, std::string_view raw_secret, std::string_view prefix);
  // nullopt if raw_secret is empty or not found.
  std::optional<EmbedderIdentity> lookup_embedder_by_secret(std::string_view raw_secret) const;

  // Custom-domain configuration and verification state per embedder (multi-domain).
  std::vector<CustomDomain> list_embedder_custom_domains(std::string_view subject) const;
  std::optional<CustomDomain> get_embedder_custom_domain(std::string_view subject, std::string_view host) const;
  std::optional<CustomDomain> get_default_embedder_custom_domain(std::string_view subject) const;
  CustomDomainWriteResult upsert_embedder_custom_domain(std::string_view subject, const CustomDomain& domain,
                                                        std::size_t max_domains = 0);
  CustomDomainWriteResult set_embedder_custom_domain(std::string_view subject, const CustomDomain& domain);
  CustomDomainWriteResult mark_custom_domain_verified(std::string_view subject, std::string_view expected_host,
                                                      std::string_view expected_token);
  CustomDomainWriteResult set_default_custom_domain(std::string_view subject, std::string_view host);
  bool remove_embedder_custom_domain(std::string_view subject, std::string_view host);
  bool clear_embedder_custom_domain(std::string_view subject);
  std::optional<EmbedderIdentity> lookup_embedder_by_custom_domain_host(std::string_view host) const;
  bool is_verified_subdomain_host(std::string_view domain) const;

  // Admin list. An entry is a Google subject or an email. Emails are matched
  // case-insensitively. This is not a process flag.
  void remember_admin(std::string_view entry);
  void forget_admin(std::string_view entry);
  bool is_saved_admin(std::string_view subject, std::string_view email) const;
  std::vector<std::string> list_admins() const;
  bool submit_feedback(const Feedback& report, std::string_view client_ip);
  std::vector<Feedback> list_feedback(std::string_view status, std::int64_t before_ms,
                                      std::string_view before_id) const;
  bool triage_feedback(std::string_view id, std::string_view status, std::string_view priority);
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

  bool create_user(std::string_view user_id, std::string_view embedder_id, std::int64_t remaining);
  std::optional<UserAccount> get_user(std::string_view user_id) const;
  std::vector<UserAccount> list_users() const;
  std::vector<UserAccount> list_users_for_embedder(std::string_view embedder_id) const;
  // false if the user does not exist or remaining is negative. Does not insert.
  bool set_user_remaining(std::string_view user_id, std::int64_t remaining);

  void insert_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point expiry,
                          std::chrono::system_clock::time_point now = std::chrono::system_clock::now());
  // true only when the hash is present and expiry_ns is strictly after now.
  // Deletes the row when it was present, including when it is already expired.
  bool consume_oauth_state(std::string_view raw_state, std::chrono::system_clock::time_point now);

  struct DashboardSession {
    std::string embedder_id;
    std::string csrf;
    std::chrono::system_clock::time_point expiry;
  };

  // raw_token is hashed before storage. csrf is stored as given. Prunes expired rows as of now.
  void insert_dashboard_session(std::string_view raw_token, std::string_view embedder_id,
                                std::string_view csrf, std::chrono::system_clock::time_point expiry,
                                std::chrono::system_clock::time_point now = std::chrono::system_clock::now());

  // nullopt when unknown or expiry_ns is not strictly after now.
  std::optional<DashboardSession> lookup_dashboard_session(std::string_view raw_token,
                                                           std::chrono::system_clock::time_point now) const;
  void delete_dashboard_session(std::string_view raw_token);

  struct FreeDemoQuota {
    std::int64_t bytes_used = 0;
    std::int64_t requests_used = 0;
    std::chrono::system_clock::time_point window_start{};
  };

  struct FreeDemoSession {
    std::string embedder_id;
    std::chrono::system_clock::time_point expiry{};
  };

  // Returns current quota for embedder_id within window_duration.
  // If no row exists or now >= window_start + window_duration, returns zeroed usage with window_start = now.
  FreeDemoQuota get_free_demo_quota(std::string_view embedder_id,
                                    std::chrono::system_clock::time_point now,
                                    std::chrono::seconds window_duration) const;

  // Atomically increments bytes_used by (request_body + response_body) and requests_used by request_delta.
  // If no row exists or now >= stored window_start + window_duration, resets window_start = now first.
  FreeDemoQuota record_free_demo_usage(std::string_view embedder_id,
                                       std::int64_t request_body,
                                       std::int64_t response_body,
                                       std::chrono::system_clock::time_point now,
                                       std::chrono::seconds window_duration,
                                       std::int64_t request_delta = 1);

  // Stores SHA-256 hash of raw_token in free_demo_sessions. Also prunes expired sessions for embedder_id (where expiry_ns <= now_ns).
  void insert_free_demo_session(std::string_view raw_token,
                                std::string_view embedder_id,
                                std::chrono::system_clock::time_point expiry,
                                std::chrono::system_clock::time_point now);

  // Returns nullopt if unknown or expiry_ns <= now.
  std::optional<FreeDemoSession> lookup_free_demo_session(std::string_view raw_token,
                                                          std::chrono::system_clock::time_point now) const;

  // Deletes all free_demo_sessions for embedder_id (used on sign-out).
  void revoke_free_demo_sessions(std::string_view embedder_id);

  // Per-user, per-site shared cookie jar (backed by SQLite WAL or PostgreSQL).
  // Applies all cookie upserts and deletes (Max-Age<=0 / past Expires) and prunes expired
  // cookies for user_id in a single atomic transaction.
  void apply_cookie_mutations(std::string_view user_id, const std::vector<jar::CookieMutation>& mutations,
                              std::chrono::system_clock::time_point now);

  // Loads all non-expired cookies for user_id as of now.
  // Deletes any expired persistent cookies encountered for user_id from the store.
  std::vector<jar::CookieRecord> load_cookies(std::string_view user_id,
                                              std::chrono::system_clock::time_point now);

  enum class TopupReserveResult {
    ok,
    replayed,
    unknown_embedder,
    overflow,
  };

  // Persistent single-use x402 nonce store & atomic credit/rollback operations.
  bool has_x402_nonce(std::string_view nonce_key) const;
  TopupReserveResult reserve_x402_topup_credit(std::string_view nonce_key, std::string_view embedder_id,
                                               std::string_view payer, std::string_view network,
                                               std::string_view amount, std::int64_t credit_bytes,
                                               std::int64_t now_ns, std::int64_t& new_balance);
  void commit_x402_topup_settlement(std::string_view nonce_key, std::string_view tx_hash);
  void rollback_x402_topup_credit(std::string_view nonce_key, std::string_view embedder_id,
                                  std::int64_t credit_bytes);

 private:
  Conn* db_ = nullptr;

  mutable sqlite3_stmt* stmt_lookup_session_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_session_budgets_ = nullptr;
  mutable sqlite3_stmt* stmt_budgets_user_ = nullptr;
  mutable sqlite3_stmt* stmt_budgets_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_begin_ = nullptr;
  mutable sqlite3_stmt* stmt_commit_ = nullptr;
  mutable sqlite3_stmt* stmt_rollback_ = nullptr;
  mutable sqlite3_stmt* stmt_apply_user_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_apply_user_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_apply_emb_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_get_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_embedder_secret_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_dash_session_ = nullptr;
  mutable sqlite3_stmt* stmt_load_cookies_ = nullptr;
  mutable sqlite3_stmt* stmt_seed_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_seed_user_ = nullptr;
  mutable sqlite3_stmt* stmt_prune_sessions_ = nullptr;
  mutable sqlite3_stmt* stmt_insert_session_ = nullptr;
  mutable sqlite3_stmt* stmt_upsert_google_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_list_embedders_ = nullptr;
  mutable sqlite3_stmt* stmt_check_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_create_user_ = nullptr;
  mutable sqlite3_stmt* stmt_get_user_ = nullptr;
  mutable sqlite3_stmt* stmt_list_users_ = nullptr;
  mutable sqlite3_stmt* stmt_list_users_for_embedder_ = nullptr;
  mutable sqlite3_stmt* stmt_check_user_ = nullptr;
  mutable sqlite3_stmt* stmt_set_user_remaining_ = nullptr;
  mutable sqlite3_stmt* stmt_count_embedders_ = nullptr;
  mutable sqlite3_stmt* stmt_set_unlimited_ = nullptr;
  mutable sqlite3_stmt* stmt_set_embedder_balance_ = nullptr;
  mutable sqlite3_stmt* stmt_trial_start_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_trial_start_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_trial_expire_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_trial_expire_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_set_embedder_secret_ = nullptr;
  mutable sqlite3_stmt* stmt_custom_domain_conflict_ = nullptr;
  mutable sqlite3_stmt* stmt_set_custom_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_mark_domain_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_mark_domain_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_clear_custom_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_custom_domain_host_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_custom_domain_legacy_ = nullptr;
  mutable sqlite3_stmt* stmt_is_verified_subdomain_host_ = nullptr;
  mutable sqlite3_stmt* stmt_list_custom_domains_ = nullptr;
  mutable sqlite3_stmt* stmt_get_custom_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_count_custom_domains_ = nullptr;
  mutable sqlite3_stmt* stmt_upsert_custom_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_clear_default_domains_ = nullptr;
  mutable sqlite3_stmt* stmt_set_default_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_delete_custom_domain_ = nullptr;
  mutable sqlite3_stmt* stmt_delete_all_custom_domains_ = nullptr;
  mutable sqlite3_stmt* stmt_remember_admin_ = nullptr;
  mutable sqlite3_stmt* stmt_forget_admin_ = nullptr;
  mutable sqlite3_stmt* stmt_is_saved_admin_ = nullptr;
  mutable sqlite3_stmt* stmt_list_admins_ = nullptr;
  mutable sqlite3_stmt* stmt_set_admin_bit_ = nullptr;
  mutable sqlite3_stmt* stmt_prune_oauth_states_ = nullptr;
  mutable sqlite3_stmt* stmt_insert_oauth_state_ = nullptr;
  mutable sqlite3_stmt* stmt_consume_oauth_state_ = nullptr;
  mutable sqlite3_stmt* stmt_prune_dash_sessions_ = nullptr;
  mutable sqlite3_stmt* stmt_insert_dash_session_ = nullptr;
  mutable sqlite3_stmt* stmt_delete_dash_session_ = nullptr;
  mutable sqlite3_stmt* stmt_get_free_demo_quota_ = nullptr;
  mutable sqlite3_stmt* stmt_record_free_demo_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_record_free_demo_upsert_ = nullptr;
  mutable sqlite3_stmt* stmt_prune_free_demo_sessions_ = nullptr;
  mutable sqlite3_stmt* stmt_insert_free_demo_session_ = nullptr;
  mutable sqlite3_stmt* stmt_lookup_free_demo_session_ = nullptr;
  mutable sqlite3_stmt* stmt_revoke_free_demo_sessions_ = nullptr;
  mutable sqlite3_stmt* stmt_prune_cookies_ = nullptr;
  mutable sqlite3_stmt* stmt_delete_cookie_ = nullptr;
  mutable sqlite3_stmt* stmt_upsert_cookie_ = nullptr;
  mutable sqlite3_stmt* stmt_has_x402_nonce_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_reserve_ins_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_emb_sel_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_emb_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_commit_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_commit_emb_upd_ = nullptr;
  mutable sqlite3_stmt* stmt_x402_rollback_del_ = nullptr;

  void close_connection() noexcept;
  void finalize_statements() noexcept;
  void exec(const char* sql);
};

using EmbedderIdentity = Db::EmbedderIdentity;
using CustomDomain = Db::CustomDomain;
using CustomDomainWriteResult = Db::CustomDomainWriteResult;
using DashboardSession = Db::DashboardSession;
using UserAccount = Db::UserAccount;
using FreeDemoQuota = Db::FreeDemoQuota;
using FreeDemoSession = Db::FreeDemoSession;

}  // namespace wormhole::store
