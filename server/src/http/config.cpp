#include "config.hpp"

#include <cctype>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

struct Json {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;
  std::vector<Json> array;
  std::vector<std::pair<std::string, Json>> object;

  const Json* find(std::string_view key) const {
    if (type != Type::Object) return nullptr;
    const Json* found = nullptr;
    for (const auto& entry : object) {
      if (entry.first == key) found = &entry.second;
    }
    return found;
  }
};

class JsonParser {
 public:
  explicit JsonParser(std::string_view input) : in_(input) {}

  bool parse(Json& out) {
    skip_ws();
    if (!parse_value(out, 0)) return false;
    skip_ws();
    return pos_ == in_.size();
  }

 private:
  void skip_ws() {
    while (pos_ < in_.size()) {
      const char ch = in_[pos_];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void append_utf8(std::uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4 > in_.size()) return false;
    out = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = in_[pos_++];
      out <<= 4;
      if (c >= '0' && c <= '9') out |= static_cast<std::uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') out |= static_cast<std::uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') out |= static_cast<std::uint32_t>(c - 'A' + 10);
      else return false;
    }
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= in_.size() || in_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < in_.size()) {
      const unsigned char ch = static_cast<unsigned char>(in_[pos_++]);
      if (ch == '"') return true;
      if (ch < 0x20u) return false;
      if (ch != '\\') {
        out.push_back(static_cast<char>(ch));
        continue;
      }
      if (pos_ >= in_.size()) return false;
      const char esc = in_[pos_++];
      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          std::uint32_t cp = 0;
          if (!parse_hex4(cp)) return false;
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (pos_ + 2 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') return false;
            pos_ += 2;
            std::uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) return false;
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return false;
          }
          append_utf8(cp, out);
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool parse_number(std::string& out) {
    const std::size_t start = pos_;
    if (pos_ < in_.size() && in_[pos_] == '-') ++pos_;
    if (pos_ >= in_.size()) return false;
    if (in_[pos_] == '0') {
      ++pos_;
    } else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    } else {
      return false;
    }
    if (pos_ < in_.size() && in_[pos_] == '.') {
      ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    if (pos_ < in_.size() && (in_[pos_] == 'e' || in_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < in_.size() && (in_[pos_] == '+' || in_[pos_] == '-')) ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    out.assign(in_.substr(start, pos_ - start));
    return true;
  }

  bool parse_literal(std::string_view lit) {
    if (in_.substr(pos_, lit.size()) != lit) return false;
    pos_ += lit.size();
    return true;
  }

  bool parse_value(Json& out, int depth) {
    if (depth > 32) return false;
    skip_ws();
    if (pos_ >= in_.size()) return false;
    const char ch = in_[pos_];
    if (ch == '{') {
      out = Json{};
      out.type = Json::Type::Object;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == '}') {
        ++pos_;
        return true;
      }
      while (true) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return false;
        skip_ws();
        if (pos_ >= in_.size() || in_[pos_] != ':') return false;
        ++pos_;
        Json val;
        if (!parse_value(val, depth + 1)) return false;
        out.object.emplace_back(std::move(key), std::move(val));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == '}') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '[') {
      out = Json{};
      out.type = Json::Type::Array;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == ']') {
        ++pos_;
        return true;
      }
      while (true) {
        Json elem;
        if (!parse_value(elem, depth + 1)) return false;
        out.array.push_back(std::move(elem));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == ']') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '"') {
      out = Json{};
      out.type = Json::Type::String;
      return parse_string(out.text);
    }
    if (ch == 't' && parse_literal("true")) {
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = true;
      return true;
    }
    if (ch == 'f' && parse_literal("false")) {
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = false;
      return true;
    }
    if (ch == 'n' && parse_literal("null")) {
      out = Json{};
      out.type = Json::Type::Null;
      return true;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
      out = Json{};
      out.type = Json::Type::Number;
      return parse_number(out.text);
    }
    return false;
  }

  std::string_view in_;
  std::size_t pos_ = 0;
};

bool get_string(const Json& obj, std::string_view key, std::string& out, bool& seen, std::string& error) {
  seen = false;
  const Json* node = obj.find(key);
  if (node == nullptr || node->type == Json::Type::Null) return true;
  if (node->type != Json::Type::String) {
    error = "config field '" + std::string(key) + "' must be a string";
    return false;
  }
  out = node->text;
  seen = true;
  return true;
}

bool get_bool(const Json& obj, std::string_view key, bool& out, bool& seen, std::string& error) {
  seen = false;
  const Json* node = obj.find(key);
  if (node == nullptr || node->type == Json::Type::Null) return true;
  if (node->type != Json::Type::Bool) {
    error = "config field '" + std::string(key) + "' must be a boolean";
    return false;
  }
  out = node->boolean;
  seen = true;
  return true;
}

bool parse_nonneg_i64(std::string_view text, std::int64_t& out) {
  if (text.empty()) return false;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
  }
  try {
    std::size_t used = 0;
    const long long val = std::stoll(std::string(text), &used, 10);
    if (used != text.size() || val < 0) return false;
    out = static_cast<std::int64_t>(val);
    return true;
  } catch (...) {
    return false;
  }
}

bool get_i64(const Json& obj, std::string_view key, std::int64_t min_val, std::int64_t max_val,
             std::int64_t& out, bool& seen, std::string& error) {
  seen = false;
  const Json* node = obj.find(key);
  if (node == nullptr || node->type == Json::Type::Null) return true;
  std::int64_t val = 0;
  if (node->type != Json::Type::Number || !parse_nonneg_i64(node->text, val) || val < min_val || val > max_val) {
    error = "config field '" + std::string(key) + "' must be an integer in " +
            std::to_string(min_val) + ".." + std::to_string(max_val);
    return false;
  }
  out = val;
  seen = true;
  return true;
}

bool get_int(const Json& obj, std::string_view key, int min_val, int max_val, int& out, bool& seen,
             std::string& error) {
  std::int64_t v = 0;
  if (!get_i64(obj, key, min_val, max_val, v, seen, error)) return false;
  if (seen) out = static_cast<int>(v);
  return true;
}

bool get_string_list(const Json& obj, std::string_view key, std::vector<std::string>& out, std::string& error,
                     bool replace = false) {
  const Json* node = obj.find(key);
  if (node == nullptr || node->type == Json::Type::Null) return true;
  if (node->type != Json::Type::Array) {
    error = "config field '" + std::string(key) + "' must be an array of strings";
    return false;
  }
  if (replace) out.clear();
  for (const Json& elem : node->array) {
    if (elem.type != Json::Type::String) {
      error = "config field '" + std::string(key) + "' entries must be strings";
      return false;
    }
    out.push_back(elem.text);
  }
  return true;
}

std::string ascii_lower(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

}  // namespace

bool load_server_config_json(std::string_view json_text, ServerConfig& out, std::string& error) {
  error.clear();
  Json root;
  JsonParser parser(json_text);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    error = "config file must be a valid JSON object";
    return false;
  }

  bool seen = false;
  if (!get_string(root, "listen", out.listen, seen, error)) return false;
  if (!get_string(root, "publicOrigin", out.public_origin, seen, error)) return false;
  if (!get_string(root, "dashboardOrigin", out.dashboard_origin, seen, error)) return false;
  if (seen) out.dashboard_origin_set = true;
  if (!get_string(root, "db", out.db_path, seen, error)) return false;
  if (!get_string(root, "web", out.web, seen, error)) return false;
  if (!get_string(root, "fixtureUpstream", out.fixture_upstream, seen, error)) return false;
  if (!get_bool(root, "demo", out.demo, seen, error)) return false;
  if (!get_i64(root, "maxBody", 0, 1073741824LL, out.max_body, seen, error)) return false;
  if (seen) out.max_body_set = true;
  if (!get_int(root, "inflight", 0, 1000000, out.inflight, seen, error)) return false;
  if (seen) out.inflight_set = true;
  if (!get_int(root, "drainSeconds", 0, 3600, out.drain_seconds, seen, error)) return false;

  if (!get_string_list(root, "allow", out.allow, error)) return false;

  if (const Json* tp = root.find("trustProxy"); tp != nullptr && tp->type != Json::Type::Null) {
    if (tp->type == Json::Type::String) {
      if (!out.trusted_proxies.add(tp->text)) {
        error = "config field 'trustProxy' contains an invalid IP or CIDR";
        return false;
      }
    } else if (tp->type == Json::Type::Array) {
      for (const Json& elem : tp->array) {
        if (elem.type != Json::Type::String || !out.trusted_proxies.add(elem.text)) {
          error = "config field 'trustProxy' entries must be valid IPs or CIDRs";
          return false;
        }
      }
    } else {
      error = "config field 'trustProxy' must be a string or array of strings";
      return false;
    }
  }

  if (const Json* sess = root.find("sessions"); sess != nullptr && sess->type != Json::Type::Null) {
    if (sess->type != Json::Type::Array) {
      error = "config field 'sessions' must be an array";
      return false;
    }
    for (const Json& item : sess->array) {
      if (item.type != Json::Type::Object) {
        error = "each entry in 'sessions' must be an object";
        return false;
      }
      ServerConfig::Seed seed;
      bool s_tok = false, s_user = false, s_emb = false, s_ub = false, s_eb = false, s_b = false;
      if (!get_string(item, "token", seed.token, s_tok, error) ||
          !get_string(item, "user", seed.user, s_user, error) ||
          !get_string(item, "embedder", seed.embedder, s_emb, error)) {
        return false;
      }
      if (!s_tok || seed.token.empty() || !s_user || seed.user.empty() || !s_emb || seed.embedder.empty()) {
        error = "each session requires non-empty token, user, and embedder";
        return false;
      }
      std::int64_t bytes = 0;
      if (!get_i64(item, "bytes", 0, 1000000000000LL, bytes, s_b, error)) return false;
      if (!get_i64(item, "userBytes", 0, 1000000000000LL, seed.user_remaining, s_ub, error)) return false;
      if (!get_i64(item, "embedderBytes", 0, 1000000000000LL, seed.embedder_remaining, s_eb, error)) return false;
      if (s_b && !s_ub) seed.user_remaining = bytes;
      if (s_b && !s_eb) seed.embedder_remaining = bytes;
      if (!s_b && !s_ub) {
        error = "each session requires bytes or userBytes";
        return false;
      }
      if (!s_b && !s_eb) seed.embedder_remaining = seed.user_remaining;
      out.sessions.push_back(std::move(seed));
    }
  }

  if (const Json* fd = root.find("freeDemo"); fd != nullptr && fd->type != Json::Type::Null) {
    if (fd->type != Json::Type::Object) {
      error = "config field 'freeDemo' must be an object";
      return false;
    }
    if (!get_i64(fd[0], "bytes", 0, 1000000000000LL, out.free_demo_bytes, seen, error)) return false;
    if (!get_i64(fd[0], "requests", 0, 1000000000LL, out.free_demo_requests, seen, error)) return false;
    if (!get_int(fd[0], "rpm", 0, 1000000, out.free_demo_rpm, seen, error)) return false;
    if (!get_i64(fd[0], "maxBody", 0, 1073741824LL, out.free_demo_max_body, seen, error)) return false;
    if (!get_int(fd[0], "ttl", 0, 100000000, out.free_demo_ttl, seen, error)) return false;
    if (!get_int(fd[0], "inflight", 0, 1000000, out.free_demo_inflight, seen, error)) return false;
  }

  if (const Json* eg = root.find("egress"); eg != nullptr && eg->type != Json::Type::Null) {
    if (eg->type != Json::Type::Object) {
      error = "config field 'egress' must be an object";
      return false;
    }
    if (!get_string_list(*eg, "ips", out.egress_ip_specs, error)) return false;
    if (!get_string_list(*eg, "peers", out.egress_peer_specs, error)) return false;
    if (!get_string(*eg, "peerFile", out.egress_peer_file, seen, error)) return false;
    std::string policy_text;
    if (!get_string(*eg, "policy", policy_text, seen, error)) return false;
    if (seen && !parse_egress_policy(policy_text, out.egress_config.policy)) {
      error = "egress.policy must be sticky, per-request, or per-host";
      return false;
    }
    if (!get_int(*eg, "cooldownSeconds", 1, 3600, out.egress_config.cooldown_seconds, seen, error)) return false;
    if (!get_int(*eg, "maxFailures", 1, 1000, out.egress_config.max_failures, seen, error)) return false;
    if (!get_bool(*eg, "freebind", out.egress_config.freebind, seen, error)) return false;

    if (const Json* pf = eg->find("peerFeed"); pf != nullptr && pf->type != Json::Type::Null) {
      if (pf->type != Json::Type::Object) {
        error = "config field 'egress.peerFeed' must be an object";
        return false;
      }
      if (!get_string(*pf, "url", out.egress_peer_feed_url, seen, error)) return false;
      if (!get_string(*pf, "authHeader", out.egress_peer_feed_auth_header, seen, error)) return false;
      if (!get_int(*pf, "intervalSeconds", 5, 86400, out.egress_peer_feed_interval_seconds, seen, error)) return false;
      if (!get_bool(*pf, "probe", out.egress_peer_feed_probe, seen, error)) return false;
    }
  }

  if (const Json* tls = root.find("tls"); tls != nullptr && tls->type != Json::Type::Null) {
    if (tls->type != Json::Type::Object) {
      error = "config field 'tls' must be an object";
      return false;
    }
    std::string profile;
    if (!get_string(*tls, "profile", profile, seen, error)) return false;
    if (seen) {
      const std::string lower = ascii_lower(profile);
      if (lower != "browser" && lower != "default") {
        error = "tls.profile must be 'browser' or 'default'";
        return false;
      }
      out.tls_profile = lower;
    }
    if (!get_bool(*tls, "http2", out.http2_enabled, seen, error)) return false;
  }

  if (const Json* oa = root.find("oauth"); oa != nullptr && oa->type != Json::Type::Null) {
    if (oa->type != Json::Type::Object) {
      error = "config field 'oauth' must be an object";
      return false;
    }
    if (!get_string(*oa, "googleClientId", out.google_client_id, seen, error)) return false;
    if (!get_string(*oa, "googleClientSecret", out.google_client_secret, seen, error)) return false;
    if (!get_string(*oa, "issuer", out.oauth_issuer, seen, error)) return false;
    if (!get_string(*oa, "tokenUrl", out.oauth_token_url, seen, error)) return false;
    if (!get_string(*oa, "jwksUrl", out.oauth_jwks_url, seen, error)) return false;
    if (!get_string(*oa, "jwksFile", out.oauth_jwks_file, seen, error)) return false;
  }

  if (const Json* cd = root.find("customDomain"); cd != nullptr && cd->type != Json::Type::Null) {
    if (cd->type != Json::Type::Object) {
      error = "config field 'customDomain' must be an object";
      return false;
    }
    if (!get_string(*cd, "verifyDnsFile", out.verify_dns_file, seen, error)) return false;
    if (!get_string(*cd, "verifyHttpOrigin", out.verify_http_origin, seen, error)) return false;
    if (!get_string(*cd, "tlsCheckToken", out.tls_check_token, seen, error)) return false;
  }

  if (const Json* bill = root.find("billing"); bill != nullptr && bill->type != Json::Type::Null) {
    if (bill->type != Json::Type::Object) {
      error = "config field 'billing' must be an object";
      return false;
    }
    if (!get_bool(*bill, "enabled", out.billing.enabled, seen, error)) return false;
    if (seen) out.billing_enabled_set = true;
    if (!get_string(*bill, "network", out.billing.network, seen, error)) return false;
    if (!get_string(*bill, "asset", out.billing.asset, seen, error)) return false;
    if (!get_string(*bill, "assetName", out.billing.asset_name, seen, error)) return false;
    if (!get_string(*bill, "assetVersion", out.billing.asset_version, seen, error)) return false;
    if (!get_string(*bill, "payTo", out.billing.pay_to, seen, error)) return false;
    if (!get_int(*bill, "maxTimeoutSeconds", 10, 86400, out.billing.max_timeout_seconds, seen, error)) return false;
    std::int64_t val = 0;
    if (!get_i64(*bill, "amount", 1, 1000000000000000LL, val, seen, error)) return false;
    if (seen) out.billing.amount = static_cast<std::uint64_t>(val);
    if (!get_i64(*bill, "bytesPerUnit", 1, 1000000000000000LL, val, seen, error)) return false;
    if (seen) out.billing.bytes_per_unit = static_cast<std::uint64_t>(val);
    if (!get_i64(*bill, "overageAmount", 1, 1000000000000000LL, val, seen, error)) return false;
    if (seen) out.billing.overage_amount = static_cast<std::uint64_t>(val);
    if (!get_i64(*bill, "overageBytesPerUnit", 1, 1000000000000000LL, val, seen, error)) return false;
    if (seen) out.billing.overage_bytes_per_unit = static_cast<std::uint64_t>(val);
    if (!get_int(*bill, "trialDurationSeconds", 0, 86400, out.billing.trial_duration_seconds, seen, error)) return false;
    if (!get_i64(*bill, "trialBytes", 0, 1000000000000LL, out.billing.trial_bytes, seen, error)) return false;
    if (!get_bool(*bill, "trialMediaBlocked", out.billing.trial_media_blocked, seen, error)) return false;
    if (!get_string(*bill, "facilitatorUrl", out.billing.facilitator_url, seen, error)) return false;
    if (!get_string(*bill, "facilitatorAuthHeader", out.billing.facilitator_auth_header, seen, error)) return false;
    if (!get_bool(*bill, "devSignerEnabled", out.billing.dev_signer_enabled, seen, error)) return false;
    if (seen) out.billing_dev_signer_set = true;
    if (!get_bool(*bill, "devForceSettleFail", out.billing.dev_force_settle_fail, seen, error)) return false;
  }

  if (const Json* rc = root.find("remoteChromium"); rc != nullptr && rc->type != Json::Type::Null) {
    if (rc->type != Json::Type::Object) {
      error = "config field 'remoteChromium' must be an object";
      return false;
    }
    if (!get_bool(*rc, "enabled", out.remote_chromium.enabled, seen, error)) return false;
    if (!get_string(*rc, "binaryPath", out.remote_chromium.binary_path, seen, error)) return false;
    if (!get_string(*rc, "cdpUrl", out.remote_chromium.cdp_url, seen, error)) return false;
    if (!get_string_list(*rc, "origins", out.remote_chromium.origins, error, true)) return false;
    if (!get_string_list(*rc, "stayOrigins", out.remote_chromium.stay_origins, error, true)) return false;
    if (!get_int(*rc, "maxSessions", 0, 1024, out.remote_chromium.max_sessions, seen, error)) return false;
    if (!get_int(*rc, "idleSeconds", 1, 86400, out.remote_chromium.idle_seconds, seen, error)) return false;
    if (!get_int(*rc, "maxWidth", 1, 7680, out.remote_chromium.max_width, seen, error)) return false;
    if (!get_int(*rc, "maxHeight", 1, 7680, out.remote_chromium.max_height, seen, error)) return false;
    if (!get_int(*rc, "fps", 1, 120, out.remote_chromium.fps, seen, error)) return false;
    if (!get_int(*rc, "jpegQuality", 1, 100, out.remote_chromium.jpeg_quality, seen, error)) return false;
    if (!get_bool(*rc, "headless", out.remote_chromium.headless, seen, error)) return false;
    if (!get_string_list(*rc, "extraArgs", out.remote_chromium.extra_args, error, true)) return false;
  }

  return true;
}

bool load_server_config_file(const std::string& path, ServerConfig& out, std::string& error) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    error = "could not open config file: " + path;
    return false;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return load_server_config_json(ss.str(), out, error);
}

}  // namespace wormhole::http
