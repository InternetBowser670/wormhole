#include "http/egress.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, const char* file, int line) {
  if (!cond) {
    std::cerr << file << ":" << line << " FAIL: " << expr << '\n';
    ++g_failures;
  }
}

#define CHECK(cond) check(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

using wormhole::http::EgressCandidate;
using wormhole::http::EgressConfig;
using wormhole::http::EgressEntryStats;
using wormhole::http::EgressKind;
using wormhole::http::EgressPeerProtocol;
using wormhole::http::EgressPolicy;
using wormhole::http::EgressPool;
using wormhole::http::kFamilyAny;
using wormhole::http::kFamilyV4;
using wormhole::http::kFamilyV6;
using wormhole::http::parse_egress_policy;

void write_text_file(const std::filesystem::path& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out << content;
  out.flush();
}

void test_policy_and_spec_parsing() {
  EgressPolicy pol = EgressPolicy::PerRequest;
  CHECK(parse_egress_policy("sticky", pol) && pol == EgressPolicy::PerSession);
  CHECK(parse_egress_policy("Per-Session", pol) && pol == EgressPolicy::PerSession);
  CHECK(parse_egress_policy("session", pol) && pol == EgressPolicy::PerSession);
  CHECK(parse_egress_policy("per-request", pol) && pol == EgressPolicy::PerRequest);
  CHECK(parse_egress_policy("round-robin", pol) && pol == EgressPolicy::PerRequest);
  CHECK(parse_egress_policy("per-host", pol) && pol == EgressPolicy::PerHost);
  CHECK(parse_egress_policy("sticky-host", pol) && pol == EgressPolicy::PerHost);
  CHECK(!parse_egress_policy("random", pol));
  CHECK(!parse_egress_policy("", pol));

  EgressPool pool;
  CHECK(pool.empty());
  CHECK(pool.add_ip_spec("203.0.113.10, 203.0.113.11"));
  CHECK(pool.add_ip_spec("2001:db8:1::1, 2001:db8:2::/64"));
  CHECK(pool.add_ip_spec("::ffff:203.0.113.10"));  // deduplicated against existing 203.0.113.10
  CHECK(pool.size() == 4);

  // Invalid specs fail atomically without mutating the pool.
  CHECK(!pool.add_ip_spec(""));
  CHECK(!pool.add_ip_spec("0.0.0.0"));
  CHECK(!pool.add_ip_spec("::"));
  CHECK(!pool.add_ip_spec("203.0.113.1/24"));  // IPv4 CIDRs are rejected; single IPs only
  CHECK(!pool.add_ip_spec("2001:db8::/0"));
  CHECK(!pool.add_ip_spec("203.0.113.12,not-an-ip"));
  CHECK(!pool.add_ip_spec("203.0.113.12,"));
  CHECK(pool.size() == 4);

  // Peers parse host/port and redact credentials from stats labels.
  CHECK(pool.add_peer_spec("http://alice:secret@proxy.example.net:3128, http://[2001:db8:9::2]:8080"));
  CHECK(pool.size() == 6);
  CHECK(!pool.add_peer_spec("ftp://proxy.example.net:3128"));
  CHECK(!pool.add_peer_spec("http://proxy.example.net/path"));
  CHECK(!pool.add_peer_spec("http://:3128"));
  CHECK(pool.size() == 6);

  const auto st = pool.stats();
  CHECK(st.size() == 6);
  CHECK(st[4].kind == EgressKind::Peer);
  CHECK(st[4].label == "http://proxy.example.net:3128");
  CHECK(st[4].label.find("secret") == std::string::npos);
  CHECK(st[5].label == "http://[2001:db8:9::2]:8080");
}

void test_multi_protocol_peer_parsing() {
  EgressConfig cfg;
  cfg.policy = EgressPolicy::PerRequest;
  EgressPool pool(cfg);

  CHECK(pool.add_peer_spec(
      "https://alice:secret@https-exit.example.net,"
      "socks5://bob%40corp:p%3Ass%21@198.51.100.7,"
      "socks5h://[2001:db8:9::2],"
      "socks5h://carol:hunter2@socks-exit.example.net:9050"));
  CHECK(pool.size() == 4);

  // Invalid specs fail atomically.
  CHECK(!pool.add_peer_spec("socks4://198.51.100.8:1080"));
  CHECK(!pool.add_peer_spec("https://[::]:443"));
  CHECK(!pool.add_peer_spec("socks5://:pass@198.51.100.8:1080"));
  CHECK(!pool.add_peer_spec("https://bad%0duser:pw@198.51.100.8:443"));
  CHECK(pool.size() == 4);

  const auto c0 = pool.select(kFamilyAny);
  CHECK(c0.size() == 4);
  CHECK(c0[0].peer_protocol == EgressPeerProtocol::Https);
  CHECK(c0[0].peer_host == "https-exit.example.net");
  CHECK(c0[0].peer_port == 443);
  CHECK(c0[0].peer_username == "alice");
  CHECK(c0[0].peer_password == "secret");
  CHECK(c0[0].peer_auth == "Basic YWxpY2U6c2VjcmV0");

  CHECK(c0[1].peer_protocol == EgressPeerProtocol::Socks5);
  CHECK(c0[1].peer_host == "198.51.100.7");
  CHECK(c0[1].peer_port == 1080);
  CHECK(c0[1].peer_username == "bob@corp");
  CHECK(c0[1].peer_password == "p:ss!");
  CHECK(c0[1].peer_auth.empty());

  CHECK(c0[2].peer_protocol == EgressPeerProtocol::Socks5h);
  CHECK(c0[2].peer_host == "2001:db8:9::2");
  CHECK(c0[2].peer_port == 1080);
  CHECK(c0[2].peer_username.empty());
  CHECK(c0[2].peer_password.empty());
  CHECK(c0[2].peer_auth.empty());

  CHECK(c0[3].peer_protocol == EgressPeerProtocol::Socks5h);
  CHECK(c0[3].peer_host == "socks-exit.example.net");
  CHECK(c0[3].peer_port == 9050);
  CHECK(c0[3].peer_username == "carol");
  CHECK(c0[3].peer_password == "hunter2");
  CHECK(c0[3].peer_auth.empty());

  const auto st = pool.stats();
  CHECK(st.size() == 4);
  CHECK(st[0].label == "https://https-exit.example.net:443");
  CHECK(st[0].label.find("secret") == std::string::npos);
  CHECK(st[1].label == "socks5://198.51.100.7:1080");
  CHECK(st[1].label.find("bob") == std::string::npos);
  CHECK(st[2].label == "socks5h://[2001:db8:9::2]:1080");
  CHECK(st[3].label == "socks5h://socks-exit.example.net:9050");
  CHECK(st[3].label.find("hunter2") == std::string::npos);
}

void test_family_matching() {
  EgressConfig cfg;
  cfg.policy = EgressPolicy::PerRequest;
  EgressPool pool(cfg);
  CHECK(pool.add_ip_spec("198.51.100.1, 198.51.100.2, 2001:db8:10::1"));

  const auto v4_only = pool.select(kFamilyV4);
  CHECK(v4_only.size() == 2);
  for (const auto& cand : v4_only) {
    CHECK(cand.family == 4);
    CHECK(cand.kind == EgressKind::LocalV4);
  }

  const auto v6_only = pool.select(kFamilyV6);
  CHECK(v6_only.size() == 1);
  CHECK(v6_only[0].family == 6);
  CHECK(v6_only[0].source_ip == "2001:db8:10::1");

  const auto both = pool.select(kFamilyAny);
  CHECK(both.size() == 3);

  CHECK(pool.select(0).empty());

  // IPv4-only pool returns empty for IPv6-only target so dialer can fall back to OS default route.
  EgressPool v4_pool(cfg);
  CHECK(v4_pool.add_ip_spec("198.51.100.5"));
  CHECK(v4_pool.select(kFamilyV6).empty());

  // Egress Peer matches both IPv4 and IPv6 targets.
  CHECK(v4_pool.add_peer_spec("http://user:pw@198.51.100.9:8888"));
  const auto v6_via_peer = v4_pool.select(kFamilyV6);
  CHECK(v6_via_peer.size() == 1);
  CHECK(v6_via_peer[0].kind == EgressKind::Peer);
  CHECK(v6_via_peer[0].peer_host == "198.51.100.9");
  CHECK(v6_via_peer[0].peer_port == 8888);
  CHECK(v6_via_peer[0].peer_auth == "Basic dXNlcjpwdw==");
}

void test_sticky_vs_per_request_rotation() {
  const auto t0 = EgressPool::TimePoint{} + std::chrono::seconds(1000);

  // Sticky per-session policy keeps the same source IP across requests for the same session.
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerSession;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("203.0.113.1, 203.0.113.2, 203.0.113.3"));

    const auto a1 = pool.select(kFamilyV4, "session-alpha", t0);
    const auto a2 = pool.select(kFamilyV4, "session-alpha", t0 + std::chrono::seconds(1));
    const auto a3 = pool.select(kFamilyV4, "session-alpha", t0 + std::chrono::seconds(2));
    CHECK(a1.size() == 3 && a2.size() == 3 && a3.size() == 3);
    CHECK(a1[0].source_ip == a2[0].source_ip);
    CHECK(a2[0].source_ip == a3[0].source_ip);

    // Distinct sessions spread across the pool.
    std::set<std::string> seen;
    for (int i = 0; i < 32; ++i) {
      const auto sel = pool.select(kFamilyV4, "sess-" + std::to_string(i), t0);
      seen.insert(sel[0].source_ip);
    }
    CHECK(seen.size() == 3);
  }

  // Per-request policy rotates round-robin across every call.
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerRequest;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("203.0.113.10, 203.0.113.20, 203.0.113.30"));

    std::vector<std::string> seq;
    for (int i = 0; i < 6; ++i) {
      const auto sel = pool.select(kFamilyV4, "same-session", t0);
      CHECK(sel.size() == 3);
      seq.push_back(sel[0].source_ip);
    }
    CHECK(seq[0] == "203.0.113.10");
    CHECK(seq[1] == "203.0.113.20");
    CHECK(seq[2] == "203.0.113.30");
    CHECK(seq[3] == "203.0.113.10");
    CHECK(seq[4] == "203.0.113.20");
    CHECK(seq[5] == "203.0.113.30");
  }

  // Routed IPv6 /64 subnet: deterministic per session when sticky, rotates per request otherwise.
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerSession;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("2001:db8:abcd:1234::/64"));

    const auto s1 = pool.select(kFamilyV6, "sticky-v6", t0);
    const auto s2 = pool.select(kFamilyV6, "sticky-v6", t0);
    CHECK(s1.size() == 1 && s2.size() == 1);
    CHECK(s1[0].kind == EgressKind::LocalV6Subnet);
    CHECK(s1[0].freebind);
    CHECK(s1[0].source_ip == s2[0].source_ip);
    CHECK(s1[0].source_ip.rfind("2001:db8:abcd:1234:", 0) == 0);
    CHECK(s1[0].source_ip != "2001:db8:abcd:1234::");

    // 429 rate-limit on that synthesized IP rotates the sticky session to a fresh /64 IP.
    pool.record_rate_limit(s1[0], "sticky-v6", 30, t0);
    const auto s3 = pool.select(kFamilyV6, "sticky-v6", t0 + std::chrono::seconds(1));
    CHECK(s3[0].source_ip != s1[0].source_ip);
    CHECK(s3[0].source_ip.rfind("2001:db8:abcd:1234:", 0) == 0);
  }
}

void test_per_host_policy_routing() {
  const auto t0 = EgressPool::TimePoint{} + std::chrono::seconds(2000);
  EgressConfig cfg;
  cfg.policy = EgressPolicy::PerHost;
  EgressPool pool(cfg);
  CHECK(pool.add_ip_spec(
      "203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4,"
      "203.0.113.5, 203.0.113.6, 203.0.113.7, 203.0.113.8"));

  // Same (session, host) is sticky and case-insensitive on host.
  const auto g1 = pool.select(kFamilyV4, "sess-1", t0, "www.google.com");
  const auto g2 = pool.select(kFamilyV4, "sess-1", t0 + std::chrono::seconds(1), "WWW.GOOGLE.COM");
  CHECK(!g1.empty() && !g2.empty());
  CHECK(g1[0].source_ip == g2[0].source_ip);

  // Same session across distinct target_hosts spreads across the pool.
  std::set<std::string> hosts_ips;
  const std::vector<std::string> domains = {
      "google.com",     "example.com",     "github.com",       "cloudflare.com",
      "wikipedia.org",  "mozilla.org",     "kernel.org",       "debian.org",
      "ubuntu.com",     "python.org",      "rust-lang.org",    "ietf.org",
  };
  for (const auto& domain : domains) {
    const auto sel1 = pool.select(kFamilyV4, "sess-1", domain, t0);
    const auto sel2 = pool.select(kFamilyV4, "sess-1", t0, domain);
    CHECK(sel1[0].source_ip == sel2[0].source_ip);
    hosts_ips.insert(sel1[0].source_ip);
  }
  CHECK(hosts_ips.size() >= 3);
}

void test_cooldown_and_failover() {
  const auto t0 = EgressPool::TimePoint{} + std::chrono::seconds(5000);
  EgressConfig cfg;
  cfg.policy = EgressPolicy::PerSession;
  cfg.cooldown_seconds = 30;
  cfg.max_failures = 2;
  EgressPool pool(cfg);
  CHECK(pool.add_ip_spec("198.51.100.1, 198.51.100.2"));

  const auto first = pool.select(kFamilyV4, "user-1", t0);
  CHECK(first.size() == 2);
  const std::string primary = first[0].source_ip;
  const std::string secondary = first[1].source_ip;
  CHECK(primary != secondary);

  // First connect error does not cool down because max_failures == 2.
  pool.record_connect_error(first[0], "user-1", t0);
  const auto after_one = pool.select(kFamilyV4, "user-1", t0 + std::chrono::seconds(1));
  CHECK(after_one[0].source_ip == primary);
  CHECK(!after_one[0].in_cooldown);

  // A success resets consecutive failures.
  pool.record_success(after_one[0]);
  pool.record_connect_error(after_one[0], "user-1", t0 + std::chrono::seconds(2));
  const auto after_reset = pool.select(kFamilyV4, "user-1", t0 + std::chrono::seconds(3));
  CHECK(after_reset[0].source_ip == primary);

  // Second consecutive failure puts primary into cooldown -> sticky session fails over to secondary.
  pool.record_connect_error(after_reset[0], "user-1", t0 + std::chrono::seconds(4));
  const auto failover = pool.select(kFamilyV4, "user-1", t0 + std::chrono::seconds(5));
  CHECK(failover.size() == 2);
  CHECK(failover[0].source_ip == secondary);
  CHECK(!failover[0].in_cooldown);
  CHECK(failover[1].source_ip == primary);
  CHECK(failover[1].in_cooldown);

  // Rate-limit (429) on secondary cools it down too -> both cooling, fallback picks earliest expiry (primary).
  pool.record_rate_limit(failover[0], "user-1", 60, t0 + std::chrono::seconds(10));
  const auto all_cooling = pool.select(kFamilyV4, "user-1", t0 + std::chrono::seconds(11));
  CHECK(all_cooling.size() == 2);
  CHECK(all_cooling[0].in_cooldown);
  CHECK(all_cooling[1].in_cooldown);
  CHECK(all_cooling[0].source_ip == primary);  // expires at t0+34 < secondary at t0+70

  // After t0+34, primary recovers while secondary remains in cooldown until t0+70.
  const auto recovered = pool.select(kFamilyV4, "user-1", t0 + std::chrono::seconds(35));
  CHECK(recovered[0].source_ip == primary);
  CHECK(!recovered[0].in_cooldown);
  CHECK(recovered[1].source_ip == secondary);
  CHECK(recovered[1].in_cooldown);
}

void test_host_scoped_rate_limit_cooldown() {
  const auto t0 = EgressPool::TimePoint{} + std::chrono::seconds(9000);
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerSession;
    cfg.cooldown_seconds = 30;
    cfg.max_failures = 1;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("198.51.100.1, 198.51.100.2"));

    const auto initial = pool.select(kFamilyV4, "sess-x", t0, "www.google.com");
    CHECK(initial.size() == 2);
    const std::string primary = initial[0].source_ip;
    const std::string secondary = initial[1].source_ip;

    // 429 on www.google.com cools primary only for www.google.com.
    pool.record_rate_limit(initial[0], "sess-x", 45, "WWW.Google.COM", t0);

    const auto google_after = pool.select(kFamilyV4, "sess-x", "www.google.com", t0 + std::chrono::seconds(1));
    CHECK(google_after[0].source_ip == secondary);
    CHECK(!google_after[0].in_cooldown);
    CHECK(google_after[1].source_ip == primary);
    CHECK(google_after[1].in_cooldown);

    // Other domains still use primary cleanly without penalty.
    const auto example_after = pool.select(kFamilyV4, "sess-x", t0 + std::chrono::seconds(1), "example.com");
    CHECK(example_after[0].source_ip == primary);
    CHECK(!example_after[0].in_cooldown);

    // Global stats() does not show primary as globally in cooldown.
    const auto st = pool.stats(t0 + std::chrono::seconds(1));
    for (const auto& entry : st) {
      CHECK(!entry.in_cooldown);
    }

    // After 45s, www.google.com recovers back to primary.
    const auto google_recovered = pool.select(kFamilyV4, "sess-x", t0 + std::chrono::seconds(46), "www.google.com");
    CHECK(google_recovered[0].source_ip == primary);
    CHECK(!google_recovered[0].in_cooldown);

    // Global connect error still cools down across all hosts.
    pool.record_connect_error(google_recovered[0], "sess-x", t0 + std::chrono::seconds(50));
    const auto google_err = pool.select(kFamilyV4, "sess-x", t0 + std::chrono::seconds(51), "www.google.com");
    const auto example_err = pool.select(kFamilyV4, "sess-x", t0 + std::chrono::seconds(51), "example.com");
    CHECK(google_err[0].source_ip == secondary);
    CHECK(example_err[0].source_ip == secondary);
  }

  // Host-scoped 429 on LocalV6Subnet rotates synthesized IP for that host only.
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerSession;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("2001:db8:abcd:5678::/64"));

    const auto g1 = pool.select(kFamilyV6, "sess-v6", t0, "www.google.com");
    const auto e1 = pool.select(kFamilyV6, "sess-v6", t0, "example.com");
    CHECK(g1[0].source_ip == e1[0].source_ip);

    pool.record_rate_limit(g1[0], "sess-v6", 60, t0, "www.google.com");
    const auto g2 = pool.select(kFamilyV6, "sess-v6", t0 + std::chrono::seconds(1), "www.google.com");
    const auto e2 = pool.select(kFamilyV6, "sess-v6", t0 + std::chrono::seconds(1), "example.com");
    CHECK(g2[0].source_ip != g1[0].source_ip);
    CHECK(e2[0].source_ip == e1[0].source_ip);
  }

  // Host-cooldown eviction keeps bounded memory when >256 distinct hosts get 429s.
  {
    EgressConfig cfg;
    cfg.policy = EgressPolicy::PerSession;
    EgressPool pool(cfg);
    CHECK(pool.add_ip_spec("198.51.100.1, 198.51.100.2"));
    const auto sel = pool.select(kFamilyV4, "sess-many", t0, "host-0.example");
    for (int i = 0; i < 300; ++i) {
      pool.record_rate_limit(sel[0], "sess-many", 60, t0, "host-" + std::to_string(i) + ".example");
    }
    // Latest host must definitely be cooled down.
    const auto latest = pool.select(kFamilyV4, "sess-many", t0 + std::chrono::seconds(1), "host-299.example");
    CHECK(latest[0].source_ip == sel[1].source_ip);
  }
}

void test_peer_file_hot_reload() {
  const auto tmp_dir = std::filesystem::temp_directory_path();
  const auto peer_path = tmp_dir / "wormhole_egress_test_peers.txt";
  const auto missing_path = tmp_dir / "wormhole_egress_missing_peers_does_not_exist.txt";
  std::error_code ec;
  std::filesystem::remove(peer_path, ec);
  std::filesystem::remove(missing_path, ec);

  EgressConfig cfg;
  cfg.policy = EgressPolicy::PerRequest;
  cfg.cooldown_seconds = 60;
  EgressPool pool(cfg);
  CHECK(pool.add_ip_spec("198.51.100.1"));
  CHECK(pool.add_peer_spec("http://cli-user:cli-pw@198.51.100.2:8080"));
  CHECK(pool.size() == 2);

  // Non-existent file returns false and leaves CLI entries untouched.
  CHECK(!pool.set_peer_file(missing_path.string()));
  CHECK(pool.peer_file() == missing_path.string());
  CHECK(pool.size() == 2);

  // Empty / comment-only peer file is valid.
  write_text_file(peer_path, "# Comment line\n   \n# Another comment\n");
  CHECK(pool.set_peer_file(peer_path.string()));
  CHECK(pool.peer_file() == peer_path.string());
  CHECK(pool.size() == 2);

  // Populate with comments, blank lines, inline comments, and comma-separated tokens.
  write_text_file(peer_path,
                  "# Egress peers\n"
                  "\n"
                  "socks5h://u1:p1@198.51.100.10:1080 # exit-1\n"
                  "https://198.51.100.11:8443, socks5://198.51.100.12\n");
  CHECK(pool.reload_peer_file(true));
  CHECK(pool.size() == 5);

  // Locate exit-1 candidate and apply a global 429 cooldown to it.
  const auto t0 = EgressPool::TimePoint{} + std::chrono::seconds(12000);
  EgressCandidate exit1_cand;
  bool found_exit1 = false;
  EgressCandidate exit2_cand;
  bool found_exit2 = false;
  for (const auto& c : pool.select(kFamilyV4, {}, t0)) {
    if (c.kind == EgressKind::Peer && c.peer_host == "198.51.100.10") {
      exit1_cand = c;
      found_exit1 = true;
    } else if (c.kind == EgressKind::Peer && c.peer_host == "198.51.100.11") {
      exit2_cand = c;
      found_exit2 = true;
    }
  }
  CHECK(found_exit1 && found_exit2);
  CHECK(exit1_cand.peer_protocol == EgressPeerProtocol::Socks5h);
  CHECK(exit1_cand.peer_password == "p1");
  pool.record_rate_limit(exit1_cand, {}, 120, t0);

  // Reload file: keep exit-1 (updating password to p2), remove 198.51.100.11, add 198.51.100.13.
  write_text_file(peer_path,
                  "socks5h://u1:p2@198.51.100.10:1080\n"
                  "socks5://198.51.100.12\n"
                  "http://198.51.100.13\n");
  // Ensure mtime advances so force=false also detects the update.
  std::filesystem::last_write_time(peer_path, std::filesystem::last_write_time(peer_path) + std::chrono::seconds(2));
  CHECK(pool.reload_peer_file(false));
  CHECK(pool.size() == 5);  // 2 CLI + 3 file peers

  const auto st = pool.stats(t0 + std::chrono::seconds(5));
  CHECK(st.size() == 5);
  // CLI entries stay first and untouched.
  CHECK(st[0].label == "198.51.100.1");
  CHECK(st[1].label == "http://198.51.100.2:8080");
  // exit-1 preserved its cooldown & rate limit counter across reload!
  CHECK(st[2].label == "socks5h://198.51.100.10:1080");
  CHECK(st[2].in_cooldown);
  CHECK(st[2].total_rate_limits == 1);
  CHECK(st[3].label == "socks5://198.51.100.12:1080");
  CHECK(st[4].label == "http://198.51.100.13:80");

  // Verify exit-1 picked up the updated password while preserving ID/cooldown.
  bool saw_updated_pw = false;
  for (const auto& c : pool.select(kFamilyV4, {}, t0 + std::chrono::seconds(5))) {
    if (c.kind == EgressKind::Peer && c.peer_host == "198.51.100.10") {
      CHECK(c.in_cooldown);
      CHECK(c.peer_password == "p2");
      saw_updated_pw = true;
    }
  }
  CHECK(saw_updated_pw);

  // Stale candidate from removed 198.51.100.11 must safely no-op.
  pool.record_connect_error(exit2_cand, {}, t0 + std::chrono::seconds(6), true);
  for (const auto& entry : pool.stats(t0 + std::chrono::seconds(6))) {
    CHECK(entry.total_failures == 0);
  }

  // Malformed file fails atomically without wiping existing entries.
  write_text_file(peer_path, "socks5h://198.51.100.10:1080\nftp://bad.example.net:21\n");
  CHECK(!pool.reload_peer_file(true));
  CHECK(pool.size() == 5);

  std::filesystem::remove(peer_path, ec);
}

}  // namespace

int main() {
  test_policy_and_spec_parsing();
  test_multi_protocol_peer_parsing();
  test_family_matching();
  test_sticky_vs_per_request_rotation();
  test_per_host_policy_routing();
  test_cooldown_and_failover();
  test_host_scoped_rate_limit_cooldown();
  test_peer_file_hot_reload();
  if (g_failures != 0) {
    std::cerr << "egress_test: " << g_failures << " failed\n";
    return 1;
  }
  std::cout << "egress_test: PASS\n";
  return 0;
}
