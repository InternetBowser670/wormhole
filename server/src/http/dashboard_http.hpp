#pragma once

#include "domain_verify.hpp"
#include "http_wire.hpp"

#include "auth/auth.hpp"
#include "guard/guard.hpp"
#include "store/db.hpp"
#include "x402/x402.hpp"

#include <mutex>
#include <string>
#include <string_view>

namespace wormhole::http {

struct AuthContext {
  store::Db* db = nullptr;
  proxy::Service* service = nullptr;
  std::mutex db_mutex;
  auth::Config config;
  std::string public_origin;
  std::string dashboard_origin;
  bool dashboard_origin_explicit = false;
  std::string token_url;
  std::string jwks_url;
  std::string jwks_file;
  DomainVerifyConfig domain_verify;
  guard::Resolver resolver;
  std::string tls_check_token;
  x402::BillingConfig billing;
};

bool dashboard_path(std::string_view path);
bool dashboard_api_path(std::string_view path);

HttpResponse handle_dashboard_options(const AuthContext& auth, const Incoming& incoming);
HttpResponse handle_google_start(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head);
HttpResponse handle_google_callback(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head);
HttpResponse handle_dashboard_session(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_dashboard_logout(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_dashboard(AuthContext& auth, const Incoming& incoming, StaticCache& static_cache,
                              std::string_view path, bool head);
HttpResponse handle_grant(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_user_remaining(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_admin(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_balance(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_trial(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_secret(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_domain(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_domain_verify(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_demo_status(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_demo_session(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse make_dashboard_error(const AuthContext& auth, const Incoming& incoming, int status,
                                  std::string_view message, bool head);

}  // namespace wormhole::http
