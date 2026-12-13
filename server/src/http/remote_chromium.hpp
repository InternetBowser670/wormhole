#pragma once

#include "egress.hpp"
#include "guard/guard.hpp"
#include "proxy/proxy.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wormhole::http {

struct RemoteChromiumOptions {
  bool enabled = false;
  std::string binary_path;
  std::string cdp_url;
  std::vector<std::string> origins = {"accounts.google.com"};
  std::vector<std::string> stay_origins = {
      "accounts.google.com",
      "myaccount.google.com",
      "mail.google.com",
      "drive.google.com",
      "docs.google.com",
      "calendar.google.com",
  };
  int max_sessions = 8;
  int idle_seconds = 120;
  int max_width = 1920;
  int max_height = 1080;
  int fps = 20;
  int jpeg_quality = 75;
  bool headless = true;
  std::vector<std::string> extra_args;

  proxy::Service* service = nullptr;
  EgressPool* egress = nullptr;
  guard::Resolver resolver;
  std::vector<std::string> allow;
  std::string fixture_upstream;
};

// Lightweight JSON DOM used by Remote Chromium CDP + /r/<token>/ws protocol.
struct RemoteJson {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;  // raw number text or decoded string
  std::vector<RemoteJson> array;
  std::vector<std::pair<std::string, RemoteJson>> object;

  const RemoteJson* find(std::string_view key) const;
  std::string str(std::string_view key, std::string_view def = {}) const;
  bool as_bool(std::string_view key, bool def = false) const;
  std::int64_t as_i64(std::string_view key, std::int64_t def = 0) const;
  double as_double(std::string_view key, double def = 0.0) const;
};

bool parse_remote_json(std::string_view input, RemoteJson& out);
bool decode_base64_string(std::string_view input, std::string& out);

// Auto-discovers a local Chromium / Chrome / Edge binary when configured_path is empty or "auto".
std::string discover_chromium_binary(std::string_view configured_path);

// Resolves http:// or ws:// CDP URL (querying /json/list, /json/new, or /json/version for http://).
bool resolve_cdp_ws_url(std::string_view cdp_url, std::string& ws_url_out, std::string& error_out);

// Launches and supervises one isolated Chromium process with a unique temp --user-data-dir.
class ChromiumProcess {
 public:
  ChromiumProcess();
  ~ChromiumProcess();

  ChromiumProcess(const ChromiumProcess&) = delete;
  ChromiumProcess& operator=(const ChromiumProcess&) = delete;

  bool start(const RemoteChromiumOptions& opts, int egress_proxy_port, std::string& cdp_ws_url_out,
             std::string& error_out);
  void drain_logs();
  void stop();
  bool running() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// C++20 RFC 6455 non-blocking WebSocket client for loopback CDP communication.
class CdpWsClient {
 public:
  struct Message {
    bool is_binary = false;
    std::string payload;
  };

  CdpWsClient();
  ~CdpWsClient();

  CdpWsClient(const CdpWsClient&) = delete;
  CdpWsClient& operator=(const CdpWsClient&) = delete;

  bool connect(std::string_view ws_url, std::string& error_out);
  void close();

  std::intptr_t native_fd() const noexcept;
  bool connected() const noexcept;
  bool closed() const noexcept;
  bool want_write() const noexcept;

  bool send_text(std::string_view text);
  bool send_pong(std::string_view payload);
  bool send_close(std::uint16_t code = 1000, std::string_view reason = {});

  // Flushes pending outbound bytes. Returns false on fatal socket error.
  bool flush_writes();
  // Reads and decodes available frames into `out`. Returns false on fatal socket error / close.
  bool read_messages(std::vector<Message>& out);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Tracks active Remote Chromium sessions across the server, enforcing max_sessions and shutdown cleanup.
class RemoteChromiumManager {
 public:
  explicit RemoteChromiumManager(RemoteChromiumOptions opts = {});
  ~RemoteChromiumManager();

  RemoteChromiumManager(const RemoteChromiumManager&) = delete;
  RemoteChromiumManager& operator=(const RemoteChromiumManager&) = delete;

  const RemoteChromiumOptions& options() const noexcept { return opts_; }
  bool is_available() const noexcept { return available_; }

  std::uint64_t try_acquire_slot(std::function<void()> wake_fn);
  void release_slot(std::uint64_t id);

  int active_sessions() const;
  void request_shutdown();
  bool is_shutting_down() const noexcept { return shutting_down_.load(std::memory_order_acquire); }
  void wait_until_empty(int timeout_ms = 5000);

 private:
  RemoteChromiumOptions opts_;
  bool available_ = false;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::uint64_t, std::function<void()>> active_;
  std::uint64_t next_id_ = 1;
  std::atomic<bool> shutting_down_{false};
};

}  // namespace wormhole::http
