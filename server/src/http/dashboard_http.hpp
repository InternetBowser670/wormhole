#pragma once

#include "domain_verify.hpp"
#include "http_wire.hpp"

#include "auth/auth.hpp"
#include "guard/guard.hpp"
#include "store/db.hpp"
#include "x402/x402.hpp"

#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace wormhole::http {

struct AuthContext {
  struct TransparentStringHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view sv) const noexcept {
      return std::hash<std::string_view>{}(sv);
    }
  };
  struct CustomDomainCacheEntry {
    std::optional<store::EmbedderIdentity> owner;
    std::chrono::steady_clock::time_point expires;
  };

  store::Db* db = nullptr;
  proxy::Service* service = nullptr;
  std::mutex db_mutex;
  mutable std::shared_mutex custom_domain_cache_mu;
  std::unordered_map<std::string, CustomDomainCacheEntry, TransparentStringHash, std::equal_to<>>
      custom_domain_cache;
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

  bool try_lookup_custom_domain_cached(std::string_view host,
                                       std::optional<store::EmbedderIdentity>& out) const {
    const auto now = std::chrono::steady_clock::now();
    std::shared_lock lock(custom_domain_cache_mu);
    const auto it = custom_domain_cache.find(host);
    if (it == custom_domain_cache.end() || it->second.expires <= now) {
      return false;
    }
    out = it->second.owner;
    return true;
  }

  std::optional<store::EmbedderIdentity> lookup_custom_domain(std::string_view host) {
    std::optional<store::EmbedderIdentity> cached;
    if (try_lookup_custom_domain_cached(host, cached)) {
      return cached;
    }
    std::optional<store::EmbedderIdentity> owner;
    if (db != nullptr) {
      std::lock_guard<std::mutex> lock(db_mutex);
      owner = db->lookup_embedder_by_custom_domain_host(host);
    }
    const auto now = std::chrono::steady_clock::now();
    std::unique_lock lock(custom_domain_cache_mu);
    if (custom_domain_cache.size() >= 1024) {
      custom_domain_cache.clear();
    }
    custom_domain_cache.insert_or_assign(
        std::string(host), CustomDomainCacheEntry{owner, now + std::chrono::seconds(5)});
    return owner;
  }

  void invalidate_custom_domain_cache() {
    std::unique_lock lock(custom_domain_cache_mu);
    custom_domain_cache.clear();
  }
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
HttpResponse handle_feedback_triage(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head);
HttpResponse handle_embedder_balance(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_trial(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_secret(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_domain(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_domain_verify(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_embedder_domain_default(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_demo_status(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse handle_demo_session(AuthContext& auth, const Incoming& incoming, bool head);
HttpResponse make_dashboard_error(const AuthContext& auth, const Incoming& incoming, int status,
                                  std::string_view message, bool head);

}  // namespace wormhole::http
