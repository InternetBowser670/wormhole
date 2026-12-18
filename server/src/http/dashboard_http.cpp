#include "dashboard_http.hpp"
#include "oauth_http.hpp"

#include "proxy/custom_domain.hpp"
#include "session/session.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

HttpResponse make_response(int status, std::string content_type, proxy::Headers extra, std::string body, bool head) {
  HttpResponse res;
  res.status = status;
  res.content_type = std::move(content_type);
  res.headers = std::move(extra);
  res.body = std::move(body);
  res.head_only = head;
  return res;
}

std::string cookie_value(const proxy::Headers& headers, std::string_view name) {
  const std::string raw = header_value(headers, "cookie");
  std::size_t i = 0;
  while (i < raw.size()) {
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == ';')) ++i;
    if (i >= raw.size()) break;
    const auto eq = raw.find('=', i);
    const auto semi = raw.find(';', i);
    if (eq == std::string::npos || (semi != std::string::npos && semi < eq)) {
      i = semi == std::string::npos ? raw.size() : semi + 1;
      continue;
    }
    std::string_view key(raw.data() + i, eq - i);
    while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.remove_suffix(1);
    const std::size_t value_end = semi == std::string::npos ? raw.size() : semi;
    if (key == name) return raw.substr(eq + 1, value_end - (eq + 1));
    i = value_end == raw.size() ? raw.size() : value_end + 1;
  }
  return {};
}

bool form_decode(std::string_view in, std::string& out) {
  std::string plus(in);
  for (char& ch : plus) {
    if (ch == '+') ch = ' ';
  }
  return percent_decode(plus, out);
}

bool parse_form(std::string_view query, std::vector<std::pair<std::string, std::string>>& out) {
  out.clear();
  std::size_t i = 0;
  while (i < query.size()) {
    std::size_t amp = query.find('&', i);
    if (amp == std::string_view::npos) amp = query.size();
    const std::string_view part = query.substr(i, amp - i);
    if (!part.empty()) {
      const auto eq = part.find('=');
      const std::string_view raw_key = eq == std::string_view::npos ? part : part.substr(0, eq);
      const std::string_view raw_val = eq == std::string_view::npos ? std::string_view{} : part.substr(eq + 1);
      std::string key;
      std::string value;
      if (!form_decode(raw_key, key) || !form_decode(raw_val, value)) return false;
      out.emplace_back(std::move(key), std::move(value));
    }
    if (amp == query.size()) break;
    i = amp + 1;
  }
  return true;
}

const std::string* form_field(const std::vector<std::pair<std::string, std::string>>& fields, std::string_view key) {
  const std::string* found = nullptr;
  for (const auto& item : fields) {
    if (item.first == key) found = &item.second;
  }
  return found;
}

std::string form_encode(std::string_view text) {
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(text.size());
  for (unsigned char ch : text) {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
        ch == '.' || ch == '~') {
      out.push_back(static_cast<char>(ch));
    } else if (ch == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 15]);
    }
  }
  return out;
}

std::string read_limited(const std::string& path, std::size_t cap) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  std::string data;
  char buf[4096];
  while (in) {
    in.read(buf, sizeof buf);
    const auto n = in.gcount();
    if (n <= 0) break;
    if (data.size() + static_cast<std::size_t>(n) > cap) return std::string(cap + 1, 'x');
    data.append(buf, static_cast<std::size_t>(n));
  }
  return data;
}

std::string fetch_id_token(const AuthContext& auth, std::string_view redirect_uri, std::string_view code) {
  const std::string body = "grant_type=authorization_code&code=" + form_encode(code) +
                           "&redirect_uri=" + form_encode(redirect_uri) +
                           "&client_id=" + form_encode(auth.config.client_id) +
                           "&client_secret=" + form_encode(auth.config.client_secret);
  const HttpResult response = http_request(auth.token_url, "POST", "application/x-www-form-urlencoded", body);
  if (response.status != 200) {
    std::cerr << "oauth token fetch failed: status=" << response.status << " error=" << response.error << '\n';
    return {};
  }
  const std::optional<std::string> token = auth::id_token_from_json(response.body);
  return token ? *token : std::string{};
}

std::string load_jwks(const AuthContext& auth) {
  constexpr std::size_t cap = 1024 * 1024;
  if (!auth.jwks_file.empty()) return read_limited(auth.jwks_file, cap);
  const HttpResult response = http_request(auth.jwks_url, "GET", "", "");
  if (response.status != 200) {
    std::cerr << "oauth jwks fetch failed: status=" << response.status << " error=" << response.error << '\n';
    return {};
  }
  if (response.body.size() > cap) return response.body.substr(0, cap + 1);
  return response.body;
}

bool wants_json(const proxy::Headers& headers) {
  std::string accept = header_value(headers, "accept");
  for (char& ch : accept) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  }
  return accept.find("application/json") != std::string::npos;
}

bool is_https_origin(std::string_view origin) { return origin.rfind("https://", 0) == 0; }

std::string effective_public_origin(const AuthContext& auth, const Incoming& incoming) {
  return incoming.effective_origin.empty() ? auth.public_origin : incoming.effective_origin;
}

std::string effective_dashboard_origin(const AuthContext& auth, const Incoming& incoming) {
  if (auth.dashboard_origin_explicit) return auth.dashboard_origin;
  const std::string pub = effective_public_origin(auth, incoming);
  if (pub == auth.public_origin) return auth.dashboard_origin;
  return derive_dashboard_origin(pub);
}

std::string cookie_attrs(const AuthContext& auth, const Incoming& incoming, int max_age) {
  std::string attrs = "; HttpOnly; Path=/; SameSite=Lax; Max-Age=" + std::to_string(max_age);
  if (is_https_origin(effective_public_origin(auth, incoming))) attrs += "; Secure";
  return attrs;
}

std::string safe_next_path(std::string_view next) {
  if (next == "/admin") return "/admin";
  if (next == "/demo") return "/demo";
  return "/dashboard";
}

std::string dashboard_redirect_url(const AuthContext& auth, const Incoming& incoming,
                                   std::string_view next_path = "/dashboard") {
  const std::string dash = effective_dashboard_origin(auth, incoming);
  if (!dash.empty()) return dash + safe_next_path(next_path);
  return "/dashboard/";
}

bool origin_allowed_for_cors(const AuthContext& auth, const Incoming& incoming, std::string_view req_origin) {
  if (req_origin.empty()) return false;
  const std::string dash = effective_dashboard_origin(auth, incoming);
  const std::string pub = effective_public_origin(auth, incoming);
  if (!dash.empty() && req_origin == dash) return true;
  if (!pub.empty() && req_origin == pub) return true;
  return false;
}

bool origin_allowed_for_post(const AuthContext& auth, const Incoming& incoming) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (req_origin.empty()) return true;
  return origin_allowed_for_cors(auth, incoming, req_origin);
}

void append_cors_headers(const AuthContext& auth, const Incoming& incoming, proxy::Headers& out) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (origin_allowed_for_cors(auth, incoming, req_origin)) {
    out.emplace_back("Access-Control-Allow-Origin", req_origin);
    out.emplace_back("Access-Control-Allow-Credentials", "true");
    out.emplace_back("Vary", "Origin");
  }
}

std::string custom_domain_json(const store::CustomDomain& domain, bool include_verify_token) {
  std::string out = "{\"mode\":";
  out += js_quote(domain.mode);
  out += ",\"scheme\":";
  out += js_quote(domain.scheme.empty() ? std::string_view("https") : std::string_view(domain.scheme));
  out += ",\"host\":";
  out += js_quote(domain.host);
  out += ",\"prefix\":";
  out += js_quote(domain.prefix);
  out += ",\"publicBase\":";
  out += js_quote(domain.public_base());
  out += ",\"verified\":";
  out += domain.verified ? "true" : "false";
  out += ",\"encodeTargets\":";
  out += domain.encode_targets ? "true" : "false";
  out += ",\"isDefault\":";
  out += domain.is_default ? "true" : "false";
  out += ",\"createdAt\":";
  out += std::to_string(domain.created_at);
  out += ",\"txtRecordName\":";
  out += js_quote(domain.host.empty() ? std::string{} : proxy::domain_txt_record_name(domain.host));
  out += ",\"challengeUrl\":";
  out += js_quote(domain.host.empty() ? std::string{} : proxy::domain_challenge_url(domain.scheme, domain.host));
  if (include_verify_token) {
    out += ",\"verifyToken\":";
    out += js_quote(domain.verify_token);
    out += ",\"txtRecordValue\":";
    out += js_quote(domain.verify_token.empty() ? std::string{} : proxy::domain_txt_record_value(domain.verify_token));
  }
  out += "}";
  return out;
}

std::string trial_json(const store::EmbedderIdentity& row, const x402::BillingConfig& billing, std::int64_t now_ns) {
  const bool configured = billing.trial_duration_seconds > 0 && billing.trial_bytes > 0;
  std::string status = "disabled";
  bool eligible = false;
  bool active = false;
  bool ended = row.trial_ended;
  const std::int64_t started_sec = row.trial_started_ns > 0 ? (row.trial_started_ns / 1000000000LL) : 0;
  std::int64_t expires_sec = 0;
  std::int64_t remaining_sec = 0;
  std::int64_t remaining_bytes = row.trial_remaining_bytes > 0 ? row.trial_remaining_bytes : 0;

  if (row.trial_started_ns > 0 && billing.trial_duration_seconds > 0) {
    const std::int64_t dur_ns = static_cast<std::int64_t>(billing.trial_duration_seconds) * 1000000000LL;
    const std::int64_t exp_ns =
        row.trial_started_ns > std::numeric_limits<std::int64_t>::max() - dur_ns
            ? std::numeric_limits<std::int64_t>::max()
            : row.trial_started_ns + dur_ns;
    expires_sec = exp_ns / 1000000000LL;
    if (!row.trial_ended && row.trial_remaining_bytes > 0 && now_ns < exp_ns) {
      remaining_sec = (exp_ns - now_ns + 999999999LL) / 1000000000LL;
    }
  }

  if (row.admin || row.unlimited || row.balance > 0) {
    status = "not_applicable";
  } else if (row.trial_started_ns <= 0 && !row.trial_ended) {
    if (configured) {
      status = "eligible";
      eligible = true;
    } else {
      status = "disabled";
    }
  } else if (row.trial_remaining_bytes <= 0) {
    status = "exhausted";
    ended = true;
    remaining_bytes = 0;
  } else if (!configured || remaining_sec <= 0) {
    status = "expired";
    ended = true;
    remaining_sec = 0;
  } else if (row.trial_ended) {
    status = "exhausted";
    ended = true;
    remaining_sec = 0;
  } else {
    status = "active";
    active = true;
  }

  std::string out = "{\"status\":";
  out += js_quote(status);
  out += ",\"eligible\":";
  out += eligible ? "true" : "false";
  out += ",\"active\":";
  out += active ? "true" : "false";
  out += ",\"ended\":";
  out += ended ? "true" : "false";
  out += ",\"startedAtEpochSec\":";
  out += std::to_string(started_sec);
  out += ",\"expiresAtEpochSec\":";
  out += std::to_string(expires_sec);
  out += ",\"remainingSeconds\":";
  out += std::to_string(remaining_sec);
  out += ",\"remainingBytes\":";
  out += std::to_string(remaining_bytes);
  out += ",\"totalBytes\":";
  out += std::to_string(billing.trial_bytes);
  out += ",\"durationSeconds\":";
  out += std::to_string(billing.trial_duration_seconds);
  out += ",\"mediaBlocked\":";
  out += billing.trial_media_blocked ? "true" : "false";
  out += "}";
  return out;
}

std::string embedder_json(const store::EmbedderIdentity& row, const x402::BillingConfig& billing,
                          std::int64_t now_ns, bool include_verify_token = false) {
  std::string out = "{\"subject\":";
  out += js_quote(row.subject);
  out += ",\"email\":";
  out += js_quote(row.email);
  out += ",\"name\":";
  out += js_quote(row.name);
  out += ",\"admin\":";
  out += row.admin ? "true" : "false";
  out += ",\"unlimited\":";
  out += row.unlimited ? "true" : "false";
  out += ",\"balance\":";
  out += std::to_string(row.balance);
  out += ",\"hasSecret\":";
  out += row.has_secret ? "true" : "false";
  out += ",\"secretPrefix\":";
  out += js_quote(row.secret_prefix);
  out += ",\"customDomain\":";
  out += custom_domain_json(row.custom_domain, include_verify_token);
  out += ",\"customDomains\":[";
  for (std::size_t i = 0; i < row.custom_domains.size(); ++i) {
    if (i > 0) out.push_back(',');
    out += custom_domain_json(row.custom_domains[i], include_verify_token);
  }
  out += "]";
  out += ",\"trial\":";
  out += trial_json(row, billing, now_ns);
  out += "}";
  return out;
}

std::string user_list_json(const std::vector<store::UserAccount>& users) {
  std::string out = "[";
  for (std::size_t i = 0; i < users.size(); ++i) {
    if (i > 0) out.push_back(',');
    out += "{\"id\":";
    out += js_quote(users[i].id);
    out += ",\"embedderId\":";
    out += js_quote(users[i].embedder_id);
    out += ",\"consumed\":";
    out += std::to_string(users[i].consumed);
    out += ",\"remaining\":";
    out += std::to_string(users[i].remaining);
    out += "}";
  }
  out += "]";
  return out;
}

std::string billing_json(const x402::BillingConfig& b) {
  std::int64_t op_credit = 0;
  std::int64_t ov_credit = 0;
  (void)x402::compute_credit_bytes(b.amount, b.bytes_per_unit, op_credit);
  (void)x402::compute_credit_bytes(b.overage_amount, b.overage_bytes_per_unit, ov_credit);
  std::string out = "{\"enabled\":";
  out += b.enabled ? "true" : "false";
  out += ",\"network\":";
  out += js_quote(b.network);
  out += ",\"asset\":";
  out += js_quote(b.asset);
  out += ",\"assetName\":";
  out += js_quote(b.asset_name);
  out += ",\"assetVersion\":";
  out += js_quote(b.asset_version);
  out += ",\"payTo\":";
  out += js_quote(b.pay_to);
  out += ",\"amount\":";
  out += js_quote(std::to_string(b.amount));
  out += ",\"bytesPerUnit\":";
  out += std::to_string(b.bytes_per_unit);
  out += ",\"creditBytes\":";
  out += std::to_string(op_credit);
  out += ",\"overageAmount\":";
  out += js_quote(std::to_string(b.overage_amount));
  out += ",\"overageBytesPerUnit\":";
  out += std::to_string(b.overage_bytes_per_unit);
  out += ",\"overageCreditBytes\":";
  out += std::to_string(ov_credit);
  out += ",\"trialDurationSeconds\":";
  out += std::to_string(b.trial_duration_seconds);
  out += ",\"trialBytes\":";
  out += std::to_string(b.trial_bytes);
  out += ",\"trialMediaBlocked\":";
  out += b.trial_media_blocked ? "true" : "false";
  out += ",\"devSignerEnabled\":";
  out += b.dev_signer_enabled ? "true" : "false";
  out += ",\"facilitatorMode\":";
  out += js_quote(b.facilitator_url.empty() ? "in-process" : "remote");
  out += "}";
  return out;
}

std::string dashboard_state_json(bool signed_in, bool google_configured, const x402::BillingConfig& billing,
                                 std::int64_t now_ns, const store::EmbedderIdentity* who, std::string_view csrf,
                                 bool admin, const std::vector<store::UserAccount>& own_users,
                                 const std::vector<store::EmbedderIdentity>& embedders,
                                 const std::vector<store::UserAccount>& users,
                                 const std::vector<std::string>& admins, bool include_ok = false) {
  std::string out = "{";
  if (include_ok) out += "\"ok\":true,";
  out += "\"signedIn\":";
  out += signed_in ? "true" : "false";
  out += ",\"googleConfigured\":";
  out += google_configured ? "true" : "false";
  out += ",\"billing\":";
  out += billing_json(billing);
  if (signed_in && who != nullptr) {
    out += ",\"csrf\":";
    out += js_quote(csrf);
    out += ",\"embedder\":";
    out += embedder_json(*who, billing, now_ns, true);
    out += ",\"ownUsers\":";
    out += user_list_json(own_users);
    if (admin) {
      out += ",\"admins\":[";
      for (std::size_t i = 0; i < admins.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += js_quote(admins[i]);
      }
      out += "],\"embedders\":[";
      for (std::size_t i = 0; i < embedders.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += embedder_json(embedders[i], billing, now_ns);
      }
      out += "],\"users\":";
      out += user_list_json(users);
    }
  }
  out += "}\n";
  return out;
}

HttpResponse logged_out_response(StaticCache& static_cache, std::string_view path, bool head) {
  if (path == "/dashboard") {
    proxy::Headers extra;
    extra.emplace_back("Location", "/dashboard/");
    const std::string body =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body>"
        "<p><a href=\"/auth/google\">Sign in with Google</a></p><p>Moved.</p></body></html>";
    return make_response(302, "text/html; charset=utf-8", std::move(extra), body, head);
  }
  StaticHit file = static_cache.serve("/dashboard/index.html", "");
  HttpResponse res;
  res.status = file.status;
  res.content_type = std::move(file.content_type);
  res.shared_body = std::move(file.shared_body);
  res.body = std::move(file.body);
  res.head_only = head;
  return res;
}

std::optional<store::DashboardSession> dashboard_session_locked(store::Db& db, const proxy::Headers& headers) {
  const std::string token = cookie_value(headers, "wh_dashboard");
  if (token.empty()) return std::nullopt;
  return db.lookup_dashboard_session(token, std::chrono::system_clock::now());
}

std::string signed_in_page_locked(AuthContext& auth, const store::EmbedderIdentity& who, std::string_view csrf,
                                  bool admin, std::chrono::system_clock::time_point now = std::chrono::system_clock::now()) {
  if (!admin) {
    return auth::render_signed_in(who, false, csrf, {}, {}, {}, auth.billing.enabled,
                                  auth.billing.trial_duration_seconds, auth.billing.trial_bytes,
                                  auth.billing.trial_media_blocked, now);
  }
  return auth::render_signed_in(who, true, csrf, auth.db->list_embedders(), auth.db->list_users(),
                                auth.db->list_admins(), auth.billing.enabled,
                                auth.billing.trial_duration_seconds, auth.billing.trial_bytes,
                                auth.billing.trial_media_blocked, now);
}

std::string signed_in_json_locked(AuthContext& auth, const store::EmbedderIdentity& who, std::string_view csrf,
                                  bool admin, bool include_ok) {
  const bool configured = !auth.config.client_id.empty();
  const auto own_users = auth.db->list_users_for_embedder(who.subject);
  const std::int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
  if (!admin) {
    return dashboard_state_json(true, configured, auth.billing, now_ns, &who, csrf, false, own_users, {}, {}, {},
                                include_ok);
  }
  return dashboard_state_json(true, configured, auth.billing, now_ns, &who, csrf, true, own_users,
                              auth.db->list_embedders(), auth.db->list_users(), auth.db->list_admins(), include_ok);
}

void insert_before_body(std::string& html, const std::string& paragraph) {
  const auto at = html.rfind("</body>");
  if (at == std::string::npos) html += paragraph;
  else html.insert(at, paragraph);
}

std::string demo_limits_json(const proxy::FreeDemoLimits& limits) {
  std::string out = "{\"dailyBytes\":";
  out += std::to_string(limits.daily_bytes);
  out += ",\"dailyRequests\":";
  out += std::to_string(limits.daily_requests);
  out += ",\"requestsPerMinute\":";
  out += std::to_string(limits.requests_per_minute);
  out += ",\"maxBodyBytes\":";
  out += std::to_string(limits.max_body);
  out += ",\"inflightCap\":";
  out += std::to_string(limits.inflight_cap);
  out += ",\"sessionTtlSeconds\":";
  out += std::to_string(limits.session_ttl_seconds);
  out += ",\"maxTabs\":";
  out += std::to_string(limits.max_tabs);
  out += ",\"methods\":[\"GET\",\"HEAD\"],\"mediaBlocked\":true}";
  return out;
}

std::string demo_usage_json(const proxy::FreeDemoLimits& limits, const store::FreeDemoQuota& quota,
                            int requests_last_minute) {
  const std::int64_t bytes_rem = std::max<std::int64_t>(0, limits.daily_bytes - quota.bytes_used);
  const std::int64_t req_rem = std::max<std::int64_t>(0, limits.daily_requests - quota.requests_used);
  const std::int64_t reset_sec = std::chrono::duration_cast<std::chrono::seconds>(
      (quota.window_start + std::chrono::seconds(limits.window_seconds)).time_since_epoch()).count();
  std::string out = "{\"bytesUsed\":";
  out += std::to_string(quota.bytes_used);
  out += ",\"bytesRemaining\":";
  out += std::to_string(bytes_rem);
  out += ",\"requestsUsed\":";
  out += std::to_string(quota.requests_used);
  out += ",\"requestsRemaining\":";
  out += std::to_string(req_rem);
  out += ",\"requestsLastMinute\":";
  out += std::to_string(requests_last_minute);
  out += ",\"windowResetEpochSec\":";
  out += std::to_string(reset_sec);
  out += "}";
  return out;
}

std::string demo_status_json(bool signed_in, bool google_configured, const x402::BillingConfig& billing,
                             std::int64_t now_ns, const store::EmbedderIdentity* who, std::string_view csrf,
                             const proxy::FreeDemoLimits& limits, const store::FreeDemoQuota* quota,
                             int requests_last_minute, std::string_view session_token,
                             std::int64_t expires_at_epoch_sec, int session_ttl_seconds,
                             std::string_view proxy_base) {
  const bool admin_unlimited = signed_in && who != nullptr && who->admin;
  std::string out = "{\"ok\":true,\"signedIn\":";
  out += signed_in ? "true" : "false";
  out += ",\"googleConfigured\":";
  out += google_configured ? "true" : "false";
  out += ",\"unlimited\":";
  out += admin_unlimited ? "true" : "false";
  out += ",\"limits\":";
  out += demo_limits_json(limits);
  if (signed_in && who != nullptr && quota != nullptr) {
    out += ",\"csrf\":";
    out += js_quote(csrf);
    out += ",\"embedder\":";
    out += embedder_json(*who, billing, now_ns, true);
    out += ",\"usage\":";
    out += demo_usage_json(limits, *quota, requests_last_minute);
    if (!session_token.empty()) {
      out += ",\"session\":{\"token\":";
      out += js_quote(session_token);
      out += ",\"expiresAtEpochSec\":";
      out += std::to_string(expires_at_epoch_sec);
      out += ",\"ttlSeconds\":";
      out += std::to_string(session_ttl_seconds);
      out += ",\"proxyBase\":";
      out += js_quote(proxy_base);
      out += "}";
    }
  }
  out += "}\n";
  return out;
}

}  // namespace

bool dashboard_path(std::string_view path) {
  return path == "/dashboard" || path == "/dashboard/" || path == "/dashboard/index.html";
}

bool dashboard_api_path(std::string_view path) {
  return path == "/dashboard/session" || path == "/dashboard/grant" || path == "/dashboard/users" ||
         path == "/dashboard/admin" || path == "/dashboard/balance" || path == "/dashboard/trial" ||
         path == "/dashboard/secret" || path == "/dashboard/domain" || path == "/dashboard/domains" ||
         path == "/dashboard/domain/verify" || path == "/dashboard/domain/default" ||
         path == "/dashboard/logout" || path == "/dashboard/demo/status" || path == "/dashboard/demo/session" ||
         path == "/dashboard/feedback";
}

HttpResponse make_dashboard_error(const AuthContext& auth, const Incoming& incoming, int status,
                                  std::string_view message, bool head) {
  if (wants_json(incoming.headers)) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    append_cors_headers(auth, incoming, extra);
    const std::string body = "{\"ok\":false,\"error\":" + js_quote(message) + "}\n";
    return make_response(status, "application/json; charset=utf-8", std::move(extra), body, head);
  }
  return make_response(status, "text/html; charset=utf-8", {}, html_page(message), head);
}

HttpResponse handle_dashboard_options(const AuthContext& auth, const Incoming& incoming) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (!origin_allowed_for_cors(auth, incoming, req_origin)) {
    return make_response(403, "text/html; charset=utf-8", {}, html_page("Origin not allowed."), false);
  }
  proxy::Headers extra;
  append_cors_headers(auth, incoming, extra);
  extra.emplace_back("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  extra.emplace_back("Access-Control-Allow-Headers", "Content-Type, Accept");
  extra.emplace_back("Access-Control-Max-Age", "600");
  return make_response(204, "text/plain; charset=utf-8", std::move(extra), "", true);
}

HttpResponse handle_google_start(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head) {
  if (auth.config.client_id.empty()) {
    return make_response(503, "text/html; charset=utf-8", {}, html_page("Google sign-in is not configured."), head);
  }
  std::string next_path = "/dashboard";
  std::vector<std::pair<std::string, std::string>> fields;
  if (!query.empty() && parse_form(query, fields)) {
    if (const std::string* next = form_field(fields, "next")) {
      next_path = safe_next_path(*next);
    }
  }
  auth::Config req_config = auth.config;
  req_config.redirect_uri = effective_public_origin(auth, incoming) + "/auth/google/callback";
  auth::BeginResult started;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    started = auth::begin_sign_in(*auth.db, req_config, std::chrono::system_clock::now());
  }
  const std::string dash = effective_dashboard_origin(auth, incoming);
  proxy::Headers extra;
  extra.emplace_back("Location", started.location);
  extra.emplace_back("Set-Cookie", "wh_oauth_state=" + started.state + cookie_attrs(auth, incoming, 600));
  if (!dash.empty()) {
    extra.emplace_back("Set-Cookie", "wh_oauth_next=" + next_path + cookie_attrs(auth, incoming, 600));
  }
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Redirecting to Google."), head);
}

HttpResponse handle_google_callback(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head) {
  if (auth.config.client_id.empty()) {
    return make_response(503, "text/html; charset=utf-8", {}, html_page("Google sign-in is not configured."), head);
  }
  const std::string pub = effective_public_origin(auth, incoming);
  const std::string dash = effective_dashboard_origin(auth, incoming);
  auth::Config req_config = auth.config;
  req_config.redirect_uri = pub + "/auth/google/callback";
  std::vector<std::pair<std::string, std::string>> fields;
  const std::string err_next = cookie_value(incoming.headers, "wh_oauth_next") == "/demo" ? "/demo" : "/dashboard";
  if (!parse_form(query, fields)) {
    if (!dash.empty()) {
      proxy::Headers extra;
      extra.emplace_back("Location", dash + err_next + "?auth_error=malformed");
      extra.emplace_back("Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, incoming, 0));
      extra.emplace_back("Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, incoming, 0));
      return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Sign-in failed."), head);
    }
    return make_response(400, "text/html; charset=utf-8", {}, html_page("auth_result=malformed"), head);
  }
  const std::string* query_state = form_field(fields, "state");
  const std::string* code = form_field(fields, "code");
  const std::string cookie = cookie_value(incoming.headers, "wh_oauth_state");
  const std::string query_state_text = query_state == nullptr ? std::string() : *query_state;
  const bool match = !cookie.empty() && query_state != nullptr && cookie == *query_state;
  std::string id_token;
  std::string jwks;
  if (match) {
    if (code != nullptr && !code->empty()) id_token = fetch_id_token(auth, req_config.redirect_uri, *code);
    if (!id_token.empty()) jwks = load_jwks(auth);
  }
  auth::FinishResult finished;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    finished = auth::finish_sign_in(*auth.db, req_config, cookie, query_state_text, id_token, jwks,
                                    std::chrono::system_clock::now());
  }
  if (finished.code != auth::Code::ok) {
    std::cerr << "oauth callback rejected: " << auth::code_name(finished.code) << '\n';
    if (!dash.empty()) {
      proxy::Headers extra;
      extra.emplace_back(
          "Location", dash + err_next + "?auth_error=" + std::string(auth::code_name(finished.code)));
      extra.emplace_back("Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, incoming, 0));
      extra.emplace_back("Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, incoming, 0));
      return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Sign-in failed."), head);
    }
    return make_response(400, "text/html; charset=utf-8", {},
                         html_page(std::string("auth_result=") + auth::code_name(finished.code)), head);
  }
  const std::string next_path = safe_next_path(cookie_value(incoming.headers, "wh_oauth_next"));
  proxy::Headers extra;
  extra.emplace_back("Location", dashboard_redirect_url(auth, incoming, next_path));
  extra.emplace_back("Set-Cookie", "wh_dashboard=" + finished.session_token + cookie_attrs(auth, incoming, 43200));
  extra.emplace_back("Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, incoming, 0));
  if (!dash.empty()) {
    extra.emplace_back("Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, incoming, 0));
  }
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Signed in."), head);
}

HttpResponse handle_dashboard_session(AuthContext& auth, const Incoming& incoming, bool head) {
  const bool configured = !auth.config.client_id.empty();
  const auto now = std::chrono::system_clock::now();
  const std::int64_t now_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
  std::string body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      body = dashboard_state_json(false, configured, auth.billing, now_ns, nullptr, "", false, {}, {}, {}, {});
    } else {
      std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
      if (!who) {
        body = dashboard_state_json(false, configured, auth.billing, now_ns, nullptr, "", false, {}, {}, {}, {});
      } else {
        if (!who->admin && !who->unlimited && who->balance == 0 && who->trial_started_ns > 0 && !who->trial_ended) {
          if (auth.db->expire_embedder_trial_if_needed(who->subject, auth.billing.trial_duration_seconds, now)) {
            who = auth.db->get_embedder(session->embedder_id);
          }
        }
        const bool admin = auth::is_admin(*auth.db, who->subject);
        body = signed_in_json_locked(auth, *who, session->csrf, admin, false);
      }
    }
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  append_cors_headers(auth, incoming, extra);
  return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(body), head);
}

HttpResponse handle_dashboard_logout(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  const std::string token = cookie_value(incoming.headers, "wh_dashboard");
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (session) {
      if (csrf == nullptr || *csrf != session->csrf) {
        return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
      }
      if (!token.empty()) auth.db->delete_dashboard_session(token);
      auth.db->revoke_free_demo_sessions(session->embedder_id);
    }
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  extra.emplace_back("Set-Cookie", "wh_dashboard=" + cookie_attrs(auth, incoming, 0));
  append_cors_headers(auth, incoming, extra);
  if (wants_json(incoming.headers)) {
    const std::int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count();
    const std::string body = dashboard_state_json(false, !auth.config.client_id.empty(), auth.billing, now_ns, nullptr,
                                                  "", false, {}, {}, {}, {}, true);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), body, head);
  }
  extra.emplace_back("Location", dashboard_redirect_url(auth, incoming));
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Signed out."), head);
}

HttpResponse handle_dashboard(AuthContext& auth, const Incoming& incoming, StaticCache& static_cache,
                              std::string_view path, bool head) {
  const std::string dash = effective_dashboard_origin(auth, incoming);
  if (!dash.empty()) {
    proxy::Headers extra;
    extra.emplace_back("Location", dash + "/dashboard");
    return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Moved to the dashboard."), head);
  }
  std::string html;
  const auto now = std::chrono::system_clock::now();
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return logged_out_response(static_cache, path, head);
    }
    std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return logged_out_response(static_cache, path, head);
    }
    if (!who->admin && !who->unlimited && who->balance == 0 && who->trial_started_ns > 0 && !who->trial_ended) {
      if (auth.db->expire_embedder_trial_if_needed(who->subject, auth.billing.trial_duration_seconds, now)) {
        who = auth.db->get_embedder(session->embedder_id);
      }
    }
    const bool admin = auth::is_admin(*auth.db, who->subject);
    html = signed_in_page_locked(auth, *who, session->csrf, admin, now);
  }
  return make_response(200, "text/html; charset=utf-8", {}, std::move(html), head);
}

HttpResponse handle_grant(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* subject = form_field(fields, "subject");
  const std::string* unlimited = form_field(fields, "unlimited");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (subject == nullptr || subject->empty() || unlimited == nullptr || csrf == nullptr) {
      return make_dashboard_error(auth, incoming, 400, "The form was incomplete.", head);
    }
    if (*csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (*unlimited != "0" && *unlimited != "1") {
      return make_dashboard_error(auth, incoming, 400, "The access value was unreadable.", head);
    }
    const bool on = *unlimited == "1";
    const auth::GrantCode granted = auth::grant_unlimited(*auth.db, who->subject, *subject, on);
    if (granted == auth::GrantCode::forbidden) {
      return make_dashboard_error(auth, incoming, 403, "You cannot change that access.", head);
    }
    if (granted == auth::GrantCode::missing) {
      return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, true, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, true);
      const std::string paragraph = std::string("<p id=\"grant-result\">grant_bit=") + (on ? "1" : "0") + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  return make_response(200, "text/html; charset=utf-8", {}, std::move(response_body), head);
}

HttpResponse handle_user_remaining(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* user = form_field(fields, "user");
  const std::string* remaining_text = form_field(fields, "remaining");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (user == nullptr || user->empty() || remaining_text == nullptr || csrf == nullptr) {
      return make_dashboard_error(auth, incoming, 400, "The form was incomplete.", head);
    }
    if (*csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (!auth::is_admin(*auth.db, who->subject)) {
      return make_dashboard_error(auth, incoming, 403, "You cannot change that access.", head);
    }
    std::int64_t remaining = 0;
    if (!parse_i64(*remaining_text, remaining)) {
      return make_dashboard_error(auth, incoming, 400, "The remaining value was unreadable.", head);
    }
    if (!auth.db->set_user_remaining(*user, remaining)) {
      return make_dashboard_error(auth, incoming, 404, "That user is not on file.", head);
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, true, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, true);
      const std::string paragraph =
          "<p id=\"user-result\">user=" + html_escape(*user) + " remaining=" + std::to_string(remaining) + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  return make_response(200, "text/html; charset=utf-8", {}, std::move(response_body), head);
}

HttpResponse handle_feedback_triage(AuthContext& auth, const Incoming& incoming, std::string_view query, bool head) {
  const bool update = incoming.method == "POST";
  const auto error = [&](int status, std::string_view message) {
    return make_dashboard_error(auth, incoming, status, message, head);
  };
  if (!update && incoming.method != "GET" && !head) return error(405, "Method not allowed.");
  if (!origin_allowed_for_post(auth, incoming)) return error(403, "Origin not allowed.");
  const auto valid_status = [](std::string_view status) {
    return status == "new" || status == "in-review" || status == "resolved" || status == "dismissed";
  };
  const auto valid_id = [](std::string_view id) {
    return id.size() == 35 && id.starts_with("fb_") && id.substr(3).find_first_not_of("0123456789abcdef") ==
           std::string_view::npos;
  };
  proxy::Headers headers{{"Cache-Control", "no-store"}};
  append_cors_headers(auth, incoming, headers);
  std::vector<store::Feedback> rows;
  try {
    std::lock_guard lock(auth.db_mutex);
    const auto session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session || !auth::is_admin(*auth.db, session->embedder_id)) return error(403, "Admin access required.");
    std::vector<std::pair<std::string, std::string>> fields;
    if (!parse_form(update ? std::string_view(incoming.body) : query, fields)) {
      return error(400, "Feedback request was unreadable.");
    }
    const auto value = [&](std::string_view key) -> std::string_view {
      const auto* field = form_field(fields, key);
      return field ? std::string_view(*field) : std::string_view{};
    };
    const auto status = value("status");
    if (update) {
      if (value("csrf") != session->csrf) return error(403, "The form token does not match.");
      const auto id = value("id");
      const auto priority = value("priority");
      if (!valid_id(id) || !valid_status(status) ||
          (priority != "low" && priority != "normal" && priority != "high")) {
        return error(400, "Choose a valid report, status, and priority.");
      }
      if (!auth.db->triage_feedback(id, status, priority)) return error(404, "Feedback report not found.");
      return make_response(200, "application/json; charset=utf-8", std::move(headers), "{\"ok\":true}\n", head);
    }
    if (!status.empty() && !valid_status(status)) return error(400, "Invalid feedback status.");
    auto before_ms = std::numeric_limits<std::int64_t>::max();
    std::string_view before_id;
    const auto cursor = value("cursor");
    if (!cursor.empty()) {
      const auto split = cursor.find('.');
      if (split == std::string_view::npos || !parse_i64(cursor.substr(0, split), before_ms) ||
          before_ms < 0 || !valid_id(cursor.substr(split + 1))) {
        return error(400, "Invalid feedback page cursor.");
      }
      before_id = cursor.substr(split + 1);
    }
    rows = auth.db->list_feedback(status, before_ms, before_id);
  } catch (const std::exception&) {
    return error(503, "Feedback storage is temporarily unavailable. Try again.");
  }
  const bool more = rows.size() > 25;
  if (more) rows.pop_back();
  std::string body = "{\"reports\":[";
  for (const auto& row : rows) {
    if (body.back() != '[') body += ',';
    body += "{\"id\":" + js_quote(row.id) + ",\"category\":" + js_quote(row.category) +
            ",\"title\":" + js_quote(row.title) + ",\"message\":" + js_quote(row.message) +
            ",\"email\":" + js_quote(row.email) + ",\"source\":" + js_quote(row.source) +
            ",\"status\":" + js_quote(row.status) + ",\"priority\":" + js_quote(row.priority) +
            ",\"createdAt\":" + std::to_string(row.created_ms) + "}";
  }
  body += "],\"nextCursor\":";
  body += more ? js_quote(std::to_string(rows.back().created_ms) + "." + rows.back().id) : "null";
  body += "}\n";
  return make_response(200, "application/json; charset=utf-8", std::move(headers), std::move(body), head);
}

HttpResponse handle_admin(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* subject = form_field(fields, "subject");
  const std::string* admin_text = form_field(fields, "admin");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (subject == nullptr || subject->empty() || admin_text == nullptr || csrf == nullptr) {
      return make_dashboard_error(auth, incoming, 400, "The form was incomplete.", head);
    }
    if (*csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (*admin_text != "0" && *admin_text != "1") {
      return make_dashboard_error(auth, incoming, 400, "The access value was unreadable.", head);
    }
    const bool on = *admin_text == "1";
    const auth::GrantCode granted = auth::grant_admin(*auth.db, who->subject, *subject, on);
    if (granted == auth::GrantCode::forbidden) {
      return make_dashboard_error(auth, incoming, 403, "You cannot change that access.", head);
    }
    if (granted == auth::GrantCode::missing) {
      return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    const bool still = fresh && fresh->admin;
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, still, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, still);
      const std::string paragraph = std::string("<p id=\"admin-result\">admin_bit=") + (on ? "1" : "0") + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  return make_response(200, "text/html; charset=utf-8", {}, std::move(response_body), head);
}

HttpResponse handle_embedder_balance(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* subject = form_field(fields, "subject");
  const std::string* balance_text = form_field(fields, "balance");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (subject == nullptr || subject->empty() || balance_text == nullptr || csrf == nullptr) {
      return make_dashboard_error(auth, incoming, 400, "The form was incomplete.", head);
    }
    if (*csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (!auth::is_admin(*auth.db, who->subject)) {
      return make_dashboard_error(auth, incoming, 403, "You cannot change that balance.", head);
    }
    std::int64_t balance = 0;
    if (!parse_i64(*balance_text, balance)) {
      return make_dashboard_error(auth, incoming, 400, "The balance value was unreadable.", head);
    }
    if (!auth.db->set_embedder_balance(*subject, balance)) {
      return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
    }
    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, true, true);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  extra.emplace_back("Location", "/dashboard/");
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Balance updated."), head);
}

HttpResponse handle_embedder_trial(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (who->admin || who->unlimited || who->balance > 0) {
      return make_dashboard_error(
          auth, incoming, 409,
          "Operator trial is only available for accounts without an active balance or unlimited access.", head);
    }
    const store::Db::TrialStartResult started = auth.db->start_embedder_trial(
        who->subject, auth.billing.trial_bytes, auth.billing.trial_duration_seconds,
        std::chrono::system_clock::now());
    if (started == store::Db::TrialStartResult::disabled) {
      return make_dashboard_error(auth, incoming, 400, "Operator trial is disabled on this server.", head);
    }
    if (started == store::Db::TrialStartResult::already_used) {
      return make_dashboard_error(auth, incoming, 409, "Operator trial has already been used for this account.", head);
    }
    if (started != store::Db::TrialStartResult::ok) {
      return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
    }
    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
      const bool admin = auth::is_admin(*auth.db, who->subject);
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, admin, true);
    }
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (json) {
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  extra.emplace_back("Location", "/dashboard/");
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Operator trial started."), head);
}

HttpResponse handle_embedder_secret(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string raw_secret;
  std::string prefix;
  std::string session_json;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    raw_secret = session::generate_embedder_secret();
    prefix = session::secret_prefix(raw_secret);
    if (!auth.db->set_embedder_secret(who->subject, raw_secret, prefix)) {
      return make_dashboard_error(auth, incoming, 500, "Could not save the API secret.", head);
    }
    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
      const bool admin = auth::is_admin(*auth.db, who->subject);
      session_json = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, admin, false);
      while (!session_json.empty() && (session_json.back() == '\n' || session_json.back() == '\r')) {
        session_json.pop_back();
      }
    }
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (json) {
    append_cors_headers(auth, incoming, extra);
    std::string body = "{\"secret\":";
    body += js_quote(raw_secret);
    body += ",\"secretPrefix\":";
    body += js_quote(prefix);
    body += ",\"session\":";
    body += session_json;
    body += "}\n";
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(body), head);
  }
  std::string html =
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<title>Wormhole API secret</title>"
      "<link rel=\"stylesheet\" href=\"/dashboard/dashboard.css\"></head><body><main>"
      "<h1>API secret generated</h1>"
      "<p>Copy this secret now. Wormhole stores only its SHA-256 hash and will not show it again.</p>"
      "<p><code id=\"generated-secret\">" +
      html_escape(raw_secret) +
      "</code></p>"
      "<p><a href=\"/dashboard/\">Back to dashboard</a></p>"
      "</main></body></html>";
  return make_response(200, "text/html; charset=utf-8", std::move(extra), std::move(html), head);
}

HttpResponse handle_embedder_domain(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::string_view raw_form = incoming.body;
  if (incoming.method == "DELETE" && raw_form.empty()) {
    const auto q = incoming.target.find('?');
    if (q != std::string::npos) {
      raw_form = std::string_view(incoming.target).substr(q + 1);
    }
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(raw_form, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const std::string* action_field = form_field(fields, "action");
  const std::string default_action = incoming.method == "DELETE" ? std::string("remove") : std::string("save");
  const std::string action = action_field == nullptr || action_field->empty() ? default_action : *action_field;
  const bool json = wants_json(incoming.headers);

  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }

    if (action == "clear") {
      const std::string* host_field = form_field(fields, "host");
      if (host_field != nullptr && !host_field->empty()) {
        const std::string norm_host = proxy::canonical_host(*host_field);
        if (!auth.db->remove_embedder_custom_domain(who->subject, norm_host)) {
          return make_dashboard_error(auth, incoming, 404, "That custom domain is not configured on this account.", head);
        }
      } else {
        if (!auth.db->clear_embedder_custom_domain(who->subject)) {
          return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
        }
      }
      auth.invalidate_custom_domain_cache();
    } else if (action == "remove" || action == "delete") {
      const std::string* host_field = form_field(fields, "host");
      if (host_field == nullptr || host_field->empty()) {
        return make_dashboard_error(auth, incoming, 400, "Specify a host to remove.", head);
      }
      const std::string norm_host = proxy::canonical_host(*host_field);
      if (norm_host.empty() || !auth.db->remove_embedder_custom_domain(who->subject, norm_host)) {
        return make_dashboard_error(auth, incoming, 404, "That custom domain is not configured on this account.", head);
      }
      auth.invalidate_custom_domain_cache();
    } else if (action == "save") {
      const std::string* mode_field = form_field(fields, "mode");
      const std::string* host_field = form_field(fields, "host");
      if (host_field == nullptr || host_field->empty()) host_field = form_field(fields, "baseUrl");
      const std::string* prefix_field = form_field(fields, "prefix");
      const std::string* scheme_field = form_field(fields, "scheme");
      const std::string* encode_field = form_field(fields, "encodeTargets");

      const std::string_view mode_sv =
          (mode_field == nullptr || mode_field->empty()) ? std::string_view("subdomain") : std::string_view(*mode_field);
      const std::string_view host_sv = host_field == nullptr ? std::string_view{} : std::string_view(*host_field);
      const std::string_view prefix_sv = prefix_field == nullptr ? std::string_view{} : std::string_view(*prefix_field);
      const std::string_view scheme_sv = scheme_field == nullptr ? std::string_view{} : std::string_view(*scheme_field);

      bool encode_targets = (mode_sv == "path_rewrite");
      if (encode_field != nullptr) {
        encode_targets = (*encode_field == "1" || *encode_field == "true" || *encode_field == "on");
      }

      proxy::CustomDomainSpec spec;
      std::string err;
      if (!proxy::parse_custom_domain_input(mode_sv, host_sv, prefix_sv, scheme_sv, encode_targets, spec, err)) {
        return make_dashboard_error(auth, incoming, 400, err, head);
      }

      const std::string pub_host = proxy::origin_host(effective_public_origin(auth, incoming));
      const std::string cfg_pub_host = proxy::origin_host(auth.public_origin);
      const std::string dash_host = proxy::origin_host(effective_dashboard_origin(auth, incoming));
      const std::string spec_bare = proxy::bare_hostname(spec.host);
      if ((!pub_host.empty() && (spec.host == pub_host || spec_bare == proxy::bare_hostname(pub_host))) ||
          (!cfg_pub_host.empty() && (spec.host == cfg_pub_host || spec_bare == proxy::bare_hostname(cfg_pub_host))) ||
          (!dash_host.empty() && (spec.host == dash_host || spec_bare == proxy::bare_hostname(dash_host)))) {
        return make_dashboard_error(auth, incoming, 400,
                                    "Custom domain cannot match Wormhole's primary or dashboard origin.", head);
      }

      store::CustomDomain next;
      next.mode = spec.mode;
      next.scheme = spec.scheme;
      next.host = spec.host;
      next.prefix = spec.prefix;
      next.encode_targets = spec.encode_targets;

      const auto existing = auth.db->get_embedder_custom_domain(who->subject, next.host);
      const bool same_verified_target =
          existing.has_value() && existing->verified && existing->mode == next.mode &&
          existing->scheme == next.scheme && existing->host == next.host && existing->prefix == next.prefix;
      if (same_verified_target) {
        next.verified = true;
        next.verify_token = existing->verify_token;
        next.is_default = existing->is_default;
      } else {
        next.verified = false;
        next.verify_token = session::generate_domain_verify_token();
        next.is_default = existing.has_value() ? existing->is_default : false;
      }

      constexpr std::size_t k_max_custom_domains = 25;
      const bool is_admin_user = auth::is_admin(*auth.db, who->subject);
      const std::size_t cap = is_admin_user ? 0 : k_max_custom_domains;
      const store::CustomDomainWriteResult written =
          auth.db->upsert_embedder_custom_domain(who->subject, next, cap);
      if (written == store::CustomDomainWriteResult::conflict) {
        return make_dashboard_error(auth, incoming, 409, "That domain is already verified by another embedder.", head);
      }
      if (written == store::CustomDomainWriteResult::limit_exceeded) {
        return make_dashboard_error(
            auth, incoming, 400,
            "You have reached the maximum of 25 custom domains for this account.", head);
      }
      if (written != store::CustomDomainWriteResult::ok) {
        return make_dashboard_error(auth, incoming, 404, "That embedder is not on file.", head);
      }
      auth.invalidate_custom_domain_cache();
    } else {
      return make_dashboard_error(auth, incoming, 400, "Unknown custom domain action.", head);
    }

    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
      const bool admin = auth::is_admin(*auth.db, who->subject);
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, admin, true);
    }
  }

  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (json) {
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  extra.emplace_back("Location", "/dashboard/");
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Custom domain updated."), head);
}

HttpResponse handle_embedder_domain_verify(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const std::string* method_field = form_field(fields, "method");
  const std::string* host_field = form_field(fields, "host");
  const std::string method = method_field == nullptr || method_field->empty() ? std::string("auto") : *method_field;
  const bool json = wants_json(incoming.headers);

  std::string subject;
  std::string session_csrf;
  store::CustomDomain pending;
  bool already_verified = false;
  std::string already_json;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (host_field != nullptr && !host_field->empty()) {
      const std::string norm_host = proxy::canonical_host(*host_field);
      const auto found = auth.db->get_embedder_custom_domain(who->subject, norm_host);
      if (!found || !found->configured()) {
        return make_dashboard_error(auth, incoming, 404, "That custom domain is not configured on this account.", head);
      }
      pending = *found;
    } else {
      if (!who->custom_domain.configured()) {
        return make_dashboard_error(auth, incoming, 400, "Save a custom domain configuration before verifying.", head);
      }
      pending = who->custom_domain;
    }
    subject = who->subject;
    session_csrf = session->csrf;
    if (pending.verified) {
      already_verified = true;
      if (json) {
        const bool admin = auth::is_admin(*auth.db, who->subject);
        already_json = signed_in_json_locked(auth, *who, session->csrf, admin, true);
      }
    }
  }

  if (already_verified) {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    if (json) {
      append_cors_headers(auth, incoming, extra);
      return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(already_json), head);
    }
    extra.emplace_back("Location", "/dashboard/");
    return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Custom domain verified."), head);
  }

  const DomainVerifyResult check = verify_custom_domain_ownership(
      pending.scheme, pending.host, pending.verify_token, method, auth.domain_verify, auth.resolver);
  if (!check.ok) {
    return make_dashboard_error(auth, incoming, 422, check.detail, head);
  }

  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const store::CustomDomainWriteResult marked =
        auth.db->mark_custom_domain_verified(subject, pending.host, pending.verify_token);
    if (marked == store::CustomDomainWriteResult::conflict) {
      return make_dashboard_error(auth, incoming, 409, "That domain is already verified by another embedder.", head);
    }
    if (marked != store::CustomDomainWriteResult::ok) {
      return make_dashboard_error(auth, incoming, 409, "Custom domain changed while verifying. Please retry.", head);
    }
    auth.invalidate_custom_domain_cache();
    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(subject);
      if (fresh) {
        const bool admin = auth::is_admin(*auth.db, subject);
        response_body = signed_in_json_locked(auth, *fresh, session_csrf, admin, true);
      }
    }
  }

  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (json) {
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  extra.emplace_back("Location", "/dashboard/");
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Custom domain verified."), head);
}

HttpResponse handle_embedder_domain_default(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const std::string* host_field = form_field(fields, "host");
  const bool json = wants_json(incoming.headers);

  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    if (host_field == nullptr || host_field->empty()) {
      return make_dashboard_error(auth, incoming, 400, "Specify a custom domain host to set as default.", head);
    }
    const std::string norm_host = proxy::canonical_host(*host_field);
    const store::CustomDomainWriteResult res = auth.db->set_default_custom_domain(who->subject, norm_host);
    if (res == store::CustomDomainWriteResult::unverified) {
      return make_dashboard_error(auth, incoming, 400, "Verify this custom domain before setting it as default.", head);
    }
    if (res != store::CustomDomainWriteResult::ok) {
      return make_dashboard_error(auth, incoming, 404, "That custom domain is not configured on this account.", head);
    }
    auth.invalidate_custom_domain_cache();
    if (json) {
      const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
      const bool admin = auth::is_admin(*auth.db, who->subject);
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, admin, true);
    }
  }

  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (json) {
    append_cors_headers(auth, incoming, extra);
    return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(response_body), head);
  }
  extra.emplace_back("Location", "/dashboard/");
  return make_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Default custom domain updated."),
                       head);
}

HttpResponse handle_demo_status(AuthContext& auth, const Incoming& incoming, bool head) {
  const bool configured = !auth.config.client_id.empty();
  const proxy::FreeDemoLimits default_limits;
  const proxy::FreeDemoLimits& limits = auth.service != nullptr ? auth.service->free_demo_limits() : default_limits;
  const auto now = std::chrono::system_clock::now();
  const std::chrono::seconds window(limits.window_seconds);

  std::optional<store::EmbedderIdentity> who;
  std::string csrf;
  store::FreeDemoQuota quota;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (session) {
      who = auth.db->get_embedder(session->embedder_id);
      if (who) {
        csrf = session->csrf;
        quota = auth.db->get_free_demo_quota(who->subject, now, window);
      }
    }
  }

  const std::int64_t now_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
  std::string body;
  if (!who) {
    body = demo_status_json(false, configured, auth.billing, now_ns, nullptr, "", limits, nullptr, 0, "", 0, 0, "");
  } else {
    const int rpm = auth.service != nullptr ? auth.service->free_demo_requests_last_minute(who->subject) : 0;
    body = demo_status_json(true, configured, auth.billing, now_ns, &(*who), csrf, limits, &quota, rpm, "", 0, 0, "");
  }
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  append_cors_headers(auth, incoming, extra);
  return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(body), head);
}

HttpResponse handle_demo_session(AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming)) {
    return make_dashboard_error(auth, incoming, 403, "Origin not allowed.", head);
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    return make_dashboard_error(auth, incoming, 400, "The form was unreadable.", head);
  }
  const std::string* csrf = form_field(fields, "csrf");
  const bool configured = !auth.config.client_id.empty();
  const proxy::FreeDemoLimits default_limits;
  const proxy::FreeDemoLimits& limits = auth.service != nullptr ? auth.service->free_demo_limits() : default_limits;
  const auto now = std::chrono::system_clock::now();
  const std::chrono::seconds window(limits.window_seconds);

  std::optional<store::EmbedderIdentity> who;
  std::string session_csrf;
  std::string raw_token;
  std::chrono::system_clock::time_point expiry{};
  int ttl_seconds = limits.session_ttl_seconds;
  store::FreeDemoQuota quota;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      return make_dashboard_error(auth, incoming, 403, "Sign in required.", head);
    }
    if (csrf == nullptr || *csrf != session->csrf) {
      return make_dashboard_error(auth, incoming, 403, "The form token does not match.", head);
    }
    session_csrf = session->csrf;
    raw_token = auth::generate_token();
    if (who->admin) ttl_seconds = std::max<int>(43200, limits.session_ttl_seconds);
    expiry = now + std::chrono::seconds(ttl_seconds);
    auth.db->insert_free_demo_session(raw_token, who->subject, expiry, now);
    quota = auth.db->get_free_demo_quota(who->subject, now, window);
  }

  const int rpm = auth.service != nullptr ? auth.service->free_demo_requests_last_minute(who->subject) : 0;
  const std::int64_t expires_sec =
      std::chrono::duration_cast<std::chrono::seconds>(expiry.time_since_epoch()).count();
  const std::int64_t now_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
  const std::string proxy_base = effective_public_origin(auth, incoming) + "/p/" + raw_token + "/";
  std::string body = demo_status_json(true, configured, auth.billing, now_ns, &(*who), session_csrf, limits, &quota,
                                      rpm, raw_token, expires_sec, ttl_seconds, proxy_base);
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  append_cors_headers(auth, incoming, extra);
  return make_response(200, "application/json; charset=utf-8", std::move(extra), std::move(body), head);
}

}  // namespace wormhole::http
