#pragma once

#include "egress.hpp"
#include "proxy/forwarded.hpp"
#include "x402/x402.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::http {

struct RemoteChromiumConfig {
  bool enabled = false;
  std::string binary_path;  // --remote-chromium-bin / WORMHOLE_REMOTE_CHROMIUM_BIN
  std::string cdp_url;      // --remote-chromium-cdp-url (for tests / pre-launched CDP)
  std::vector<std::string> origins = {"accounts.google.com"};
  std::vector<std::string> stay_origins = {
      "accounts.google.com", "myaccount.google.com", "mail.google.com",
      "drive.google.com",    "docs.google.com",      "calendar.google.com",
  };
  int max_sessions = 8;
  int idle_seconds = 120;
  int max_width = 1920;
  int max_height = 1080;
  int fps = 20;
  int jpeg_quality = 75;
  bool headless = true;
  std::vector<std::string> extra_args;
};

struct ServerConfig {
  std::string listen = "127.0.0.1:8080";
  std::string public_origin;
  std::string dashboard_origin;
  bool dashboard_origin_set = false;
  std::string db_path = "wormhole.sqlite";
  std::string web = "web";
  std::string fixture_upstream;
  proxy::TrustedProxyList trusted_proxies;

  std::vector<std::string> egress_ip_specs;
  std::vector<std::string> egress_peer_specs;
  std::string egress_peer_file;
  std::string egress_peer_feed_url;
  std::string egress_peer_feed_auth_header;
  int egress_peer_feed_interval_seconds = 60;
  bool egress_peer_feed_probe = true;
  EgressConfig egress_config;

  std::string tls_profile = "browser";  // "browser" or "default"
  bool http2_enabled = true;

  std::vector<std::string> allow;
  struct Seed {
    std::string token;
    std::string user;
    std::string embedder;
    std::int64_t user_remaining = 0;
    std::int64_t embedder_remaining = 0;
  };
  std::vector<Seed> sessions;

  std::int64_t max_body = 2 * 1024 * 1024;
  int inflight = 16;
  int drain_seconds = 10;
  bool demo = false;
  bool max_body_set = false;
  bool inflight_set = false;

  std::int64_t free_demo_bytes = 5 * 1024 * 1024;
  std::int64_t free_demo_requests = 60;
  int free_demo_rpm = 15;
  std::int64_t free_demo_max_body = 512 * 1024;
  int free_demo_ttl = 600;
  int free_demo_inflight = 2;

  std::string google_client_id;
  std::string google_client_secret;
  std::string oauth_issuer;
  std::string oauth_token_url = "https://oauth2.googleapis.com/token";
  std::string oauth_jwks_url = "https://www.googleapis.com/oauth2/v3/certs";
  std::string oauth_jwks_file;
  std::string verify_dns_file;
  std::string verify_http_origin;
  std::string tls_check_token;

  x402::BillingConfig billing;
  bool billing_enabled_set = false;
  bool billing_dev_signer_set = false;

  RemoteChromiumConfig remote_chromium;
};

bool load_server_config_json(std::string_view json_text, ServerConfig& out, std::string& error);
bool load_server_config_file(const std::string& path, ServerConfig& out, std::string& error);

}  // namespace wormhole::http
