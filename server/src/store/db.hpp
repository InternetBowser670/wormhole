#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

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

 private:
  sqlite3* db_ = nullptr;

  void exec(const char* sql);
};

}  // namespace wormhole::store
