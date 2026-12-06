#pragma once

#include "store/db.hpp"

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::auth {

enum class Code { ok, state_mismatch, bad_signature, bad_issuer, bad_audience, expired, malformed };

const char* code_name(Code);

struct Identity {
  std::string subject;
  std::string email;
  std::string name;
};

struct VerifyInput {
  std::string jwt;
  std::string jwks_json;
  std::string issuer;
  std::string audience;
  std::chrono::system_clock::time_point now{};
};

struct VerifyResult {
  Code code = Code::malformed;
  Identity identity;
};

VerifyResult verify_id_token(const VerifyInput&);

struct Config {
  std::string client_id;
  std::string client_secret;
  std::string redirect_uri;
  std::string issuer;
};

struct BeginResult {
  std::string state;
  std::string location;
};

BeginResult begin_sign_in(store::Db&, const Config&, std::chrono::system_clock::time_point now);

struct FinishResult {
  Code code = Code::state_mismatch;
  std::string session_token;
  std::string csrf;
  store::EmbedderIdentity embedder;
};

FinishResult finish_sign_in(store::Db&, const Config&, std::string_view cookie_state, std::string_view query_state,
                            std::string_view id_token, std::string_view jwks_json,
                            std::chrono::system_clock::time_point now);

// True when that embedder's subject or email is already on the admin list.
// Sign-in does not add an email that is not already listed.
bool is_admin(const store::Db&, std::string_view subject);

enum class GrantCode { applied, forbidden, missing };

GrantCode grant_unlimited(store::Db&, std::string_view actor_subject, std::string_view target_subject, bool unlimited);
// Writes the admin column on a stored embedder. Does not insert a missing row.
GrantCode grant_admin(store::Db&, std::string_view actor_subject, std::string_view target_subject, bool admin);

std::string render_logged_out();
// Directory sections are emitted only when admin is true. Passing the lists
// for a non-admin does not include them in the page.
std::string render_signed_in(const store::EmbedderIdentity& who, bool admin, std::string_view csrf,
                             const std::vector<store::EmbedderIdentity>& embedders = {},
                             const std::vector<store::UserAccount>& users = {},
                             const std::vector<std::string>& admins = {},
                             bool topup_enabled = true,
                             int trial_duration_seconds = 600,
                             std::int64_t trial_bytes = 40000000,
                             bool trial_media_blocked = true,
                             std::chrono::system_clock::time_point now = std::chrono::system_clock::now());

std::optional<std::string> id_token_from_json(std::string_view json);

std::string generate_token();

}  // namespace wormhole::auth
