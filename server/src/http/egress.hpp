#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace wormhole::http {

enum class EgressPolicy {
  PerSession,  // sticky per browse session until cooldown/failure
  PerRequest,  // round-robin across healthy entries on every upstream fetch
  PerHost,     // sticky per (session_key, target_host) until cooldown/failure
};

enum class EgressKind {
  LocalV4,
  LocalV6,
  LocalV6Subnet,
  Peer,
};

enum class EgressPeerProtocol {
  Http,
  Https,
  Socks5,
  Socks5h,
};

constexpr int kFamilyV4 = 1 << 0;
constexpr int kFamilyV6 = 1 << 1;
constexpr int kFamilyAny = kFamilyV4 | kFamilyV6;

struct EgressCandidate {
  std::size_t entry_id = 0;
  EgressKind kind = EgressKind::LocalV4;
  int family = 0;          // 4 for LocalV4, 6 for LocalV6/LocalV6Subnet, 0 for Peer (any family)
  std::string source_ip;   // canonical IPv4 or IPv6 bind address (Local* kinds)
  bool freebind = false;   // request IP_FREEBIND / IPV6_FREEBIND on Linux when binding
  EgressPeerProtocol peer_protocol = EgressPeerProtocol::Http;
  std::string peer_host;   // configured upstream egress peer host
  int peer_port = 0;       // configured upstream egress peer port
  std::string peer_auth;   // optional "Basic <b64>" header value for HTTP/HTTPS Peer
  std::string peer_username;
  std::string peer_password;
  bool in_cooldown = false;  // true only when falling back to cooling entries
};

struct EgressEntryStats {
  std::size_t id = 0;
  EgressKind kind = EgressKind::LocalV4;
  std::string label;  // canonical IP, CIDR, or redacted <scheme>://host:port
  bool in_cooldown = false;
  int consecutive_failures = 0;
  std::uint64_t total_selected = 0;
  std::uint64_t total_failures = 0;
  std::uint64_t total_rate_limits = 0;
};

struct EgressConfig {
  EgressPolicy policy = EgressPolicy::PerSession;
  int cooldown_seconds = 60;
  int max_failures = 1;
  bool freebind = false;
};

bool parse_egress_policy(std::string_view text, EgressPolicy& out);

class EgressPool {
 public:
  using TimePoint = std::chrono::steady_clock::time_point;

  explicit EgressPool(EgressConfig config = {});

  // Adds one or more comma-separated local IPv4 addresses, IPv6 addresses, or routed IPv6 CIDR subnets
  // (for example "203.0.113.10,203.0.113.11" or "2001:db8:1::/64"). Atomic on error.
  bool add_ip_spec(std::string_view spec);

  // Adds one or more comma-separated upstream egress peer URLs
  // ("http[s]://[user:pass@]host[:port]", "socks5[h]://[user:pass@]host[:port]"). Atomic on error.
  bool add_peer_spec(std::string_view spec);

  // Configures a dynamic peer file and loads it immediately. Atomic on error; empty or
  // comment-only files are valid and clear any previously file-loaded peers.
  bool set_peer_file(std::string path);

  // Reloads the configured peer file if its mtime/size changed (or always when force == true).
  // Preserves all CLI-configured entries and existing cooldown/failure/stat counters on
  // matching (label, peer_protocol) entries. Atomic on error.
  bool reload_peer_file(bool force = false);

  // Atomically replaces dynamic peers (e.g. from C++ peerFeed sync) while preserving CLI/config
  // entries and matching cooldown/failure/stat counters.
  bool set_dynamic_peers(const std::vector<std::string>& specs);

  std::string peer_file() const;

  bool empty() const;
  std::size_t size() const;
  const EgressConfig& config() const { return config_; }

  // Returns an ordered list of egress candidates compatible with family_mask (kFamilyV4, kFamilyV6,
  // or kFamilyAny). Healthy candidates are ordered according to the configured rotation policy,
  // followed by cooling candidates ordered by earliest cooldown expiry as safe fallback.
  // Returns empty if no entry in the pool matches family_mask.
  std::vector<EgressCandidate> select(int family_mask, std::string_view session_key = {},
                                      TimePoint now = std::chrono::steady_clock::now(),
                                      std::string_view target_host = {});
  std::vector<EgressCandidate> select(int family_mask, std::string_view session_key,
                                      std::string_view target_host,
                                      TimePoint now = std::chrono::steady_clock::now());

  void record_success(const EgressCandidate& candidate);
  void record_connect_error(const EgressCandidate& candidate, std::string_view session_key = {},
                            TimePoint now = std::chrono::steady_clock::now(),
                            bool immediate_cooldown = false);
  void record_rate_limit(const EgressCandidate& candidate, std::string_view session_key = {},
                         int retry_after_seconds = 0,
                         TimePoint now = std::chrono::steady_clock::now(),
                         std::string_view target_host = {});
  void record_rate_limit(const EgressCandidate& candidate, std::string_view session_key,
                         int retry_after_seconds, std::string_view target_host,
                         TimePoint now = std::chrono::steady_clock::now());

  std::vector<EgressEntryStats> stats(TimePoint now = std::chrono::steady_clock::now()) const;

 private:
  struct CooldownIp {
    std::string ip;
    std::string host;  // empty = global cooldown on synthesized IP; non-empty = host-scoped
    TimePoint until;
  };

  struct HostCooldown {
    std::string host;
    TimePoint until;
  };

  struct Entry {
    std::size_t id = 0;
    EgressKind kind = EgressKind::LocalV4;
    bool from_peer_file = false;
    std::string label;
    std::uint32_t v4 = 0;
    std::array<std::uint8_t, 16> v6{};
    int prefix_len = 128;
    EgressPeerProtocol peer_protocol = EgressPeerProtocol::Http;
    std::string peer_host;
    int peer_port = 0;
    std::string peer_auth;
    std::string peer_username;
    std::string peer_password;
    int consecutive_failures = 0;
    TimePoint cooldown_until{};
    std::uint64_t total_selected = 0;
    std::uint64_t total_failures = 0;
    std::uint64_t total_rate_limits = 0;
    std::vector<CooldownIp> subnet_cooldowns;
    std::vector<HostCooldown> host_cooldowns;
  };

  static bool entry_matches(const Entry& entry, int family_mask) noexcept;
  static std::string synthesize_subnet_ip(const Entry& entry, std::uint64_t seed);
  static TimePoint effective_cooldown_until_locked(const Entry& entry, std::string_view norm_host,
                                                   TimePoint now);
  Entry* find_entry_locked(std::size_t entry_id);
  std::string pick_subnet_ip_locked(Entry& entry, std::string_view session_key,
                                    std::string_view norm_host, std::uint64_t epoch, TimePoint now);
  EgressCandidate make_candidate_locked(Entry& entry, std::string_view session_key,
                                        std::string_view norm_host, std::uint64_t epoch,
                                        bool in_cooldown, TimePoint now);
  std::uint64_t session_epoch_locked(std::string_view sticky_key) const;
  void bump_session_epoch_locked(std::string_view sticky_key);
  std::vector<EgressCandidate> select_impl(int family_mask, std::string_view session_key,
                                           std::string_view target_host, TimePoint now);
  void record_rate_limit_impl(const EgressCandidate& candidate, std::string_view session_key,
                              int retry_after_seconds, std::string_view target_host, TimePoint now);
  void replace_dynamic_peers_locked(std::vector<Entry> parsed);
  bool reload_peer_file_locked(bool force);

  EgressConfig config_;
  mutable std::mutex mu_;
  std::vector<Entry> entries_;
  std::size_t next_entry_id_ = 0;
  std::size_t rr_cursor_ = 0;
  std::uint64_t subnet_seq_ = 0;
  std::unordered_map<std::string, std::uint64_t> session_epochs_;
  std::string peer_file_path_;
  bool peer_file_loaded_ = false;
  std::filesystem::file_time_type peer_file_mtime_{};
  std::uintmax_t peer_file_size_ = 0;
};

}  // namespace wormhole::http
