// Method: v2-tunnel-relay
// One sample moves 8 MiB of payload one way through serve_tunnel_connection
// and the production WebSocket frame codec on 127.0.0.1.
// A local TCP peer writes 8 MiB of 0xAB. The browser side reads until 8 MiB
// of WebSocket payload. MiB/s = 8 / seconds (steady_clock).
// Warmup: 1 uncounted sample. Counted samples: 7. Median is reported.

#include "tunnel_http.hpp"

#include "proxy/tunnel.hpp"
#include "store/db.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

constexpr std::size_t kPayload = 8u * 1024u * 1024u;
constexpr int kCountedSamples = 7;
constexpr char kWsKey[] = "dGhlIHNhbXBsZSBub25jZQ==";

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket kInvalid = INVALID_SOCKET;
constexpr int kSendFlags = 0;

void close_socket(Socket fd) {
  if (fd != kInvalid) closesocket(fd);
}

int last_sock_err() { return WSAGetLastError(); }

int poll_in(Socket fd, int timeout_ms) {
  WSAPOLLFD pfd{};
  pfd.fd = fd;
  pfd.events = POLLIN;
  const int rc = WSAPoll(&pfd, 1, timeout_ms);
  if (rc > 0 && (pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) return -1;
  return rc;
}
#else
using Socket = int;
constexpr Socket kInvalid = -1;
constexpr int kSendFlags = MSG_NOSIGNAL;

void close_socket(Socket fd) {
  if (fd != kInvalid) ::close(fd);
}

int last_sock_err() { return errno; }

int poll_in(Socket fd, int timeout_ms) {
  pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLIN;
  return ::poll(&pfd, 1, timeout_ms);
}
#endif

struct OwnedSocket {
  Socket fd = kInvalid;
  OwnedSocket() = default;
  explicit OwnedSocket(Socket s) : fd(s) {}
  ~OwnedSocket() { reset(); }
  OwnedSocket(const OwnedSocket&) = delete;
  OwnedSocket& operator=(const OwnedSocket&) = delete;
  OwnedSocket(OwnedSocket&& other) noexcept : fd(other.fd) { other.fd = kInvalid; }
  OwnedSocket& operator=(OwnedSocket&& other) noexcept {
    if (this != &other) {
      reset();
      fd = other.fd;
      other.fd = kInvalid;
    }
    return *this;
  }
  void reset() {
    close_socket(fd);
    fd = kInvalid;
  }
  Socket release() {
    const Socket s = fd;
    fd = kInvalid;
    return s;
  }
};

bool set_int_opt(Socket fd, int level, int name, int value) {
  return setsockopt(fd, level, name, reinterpret_cast<const char*>(&value), sizeof value) == 0;
}

bool set_recv_timeout_ms(Socket fd, int ms) {
#ifdef _WIN32
  const DWORD timeout = static_cast<DWORD>(ms);
  return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout) == 0;
#else
  timeval tv{};
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0;
#endif
}

bool set_send_timeout_ms(Socket fd, int ms) {
#ifdef _WIN32
  const DWORD timeout = static_cast<DWORD>(ms);
  return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout) == 0;
#else
  timeval tv{};
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
#endif
}

OwnedSocket listen_loopback(std::uint16_t& port_out) {
  OwnedSocket listener(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (listener.fd == kInvalid) return listener;
  set_int_opt(listener.fd, SOL_SOCKET, SO_REUSEADDR, 1);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(0);
  if (bind(listener.fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
    listener.reset();
    return listener;
  }
  if (listen(listener.fd, 128) != 0) {
    listener.reset();
    return listener;
  }
  sockaddr_in bound{};
#ifdef _WIN32
  int len = sizeof bound;
#else
  socklen_t len = sizeof bound;
#endif
  if (getsockname(listener.fd, reinterpret_cast<sockaddr*>(&bound), &len) != 0) {
    listener.reset();
    return listener;
  }
  port_out = ntohs(bound.sin_port);
  return listener;
}

OwnedSocket connect_loopback(std::uint16_t port) {
  OwnedSocket sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (sock.fd == kInvalid) return sock;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (connect(sock.fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
    sock.reset();
  }
  return sock;
}

OwnedSocket accept_one(Socket listener) {
  return OwnedSocket(::accept(listener, nullptr, nullptr));
}

class ServerFrameParser {
 public:
  explicit ServerFrameParser(std::size_t payload_cap) : payload_(payload_cap, '\0') { pending_.reserve(65536); }

  bool feed(const char* data, std::size_t n) {
    if (failed_) return false;
    wire_ += n;
    if (!pending_.empty()) {
      pending_.append(data, n);
      const char* p = pending_.data();
      const char* end = p + pending_.size();
      if (!parse_range(p, end)) return false;
      const std::size_t used = static_cast<std::size_t>(p - pending_.data());
      if (used >= pending_.size()) {
        pending_.clear();
      } else if (used > 0) {
        pending_.erase(0, used);
      }
      return true;
    }
    const char* p = data;
    const char* end = data + n;
    if (!parse_range(p, end)) return false;
    if (p != end) pending_.assign(p, static_cast<std::size_t>(end - p));
    return true;
  }

  std::size_t payload_got() const { return got_; }
  std::size_t wire_bytes() const { return wire_; }
  const std::string& payload() const { return payload_; }
  const std::string& error() const { return error_; }
  bool closed() const { return closed_; }

 private:
  bool parse_range(const char*& p, const char* end) {
    while (static_cast<std::size_t>(end - p) >= 2) {
      const auto b0 = static_cast<unsigned char>(p[0]);
      const auto b1 = static_cast<unsigned char>(p[1]);
      if ((b0 & 0x70u) != 0) {
        error_ = "reserved websocket bits set";
        failed_ = true;
        return false;
      }
      if ((b1 & 0x80u) != 0) {
        error_ = "server frame was masked";
        failed_ = true;
        return false;
      }
      const unsigned opcode = b0 & 0x0fu;
      std::uint64_t len = b1 & 0x7fu;
      std::size_t hdr = 2;
      if (len == 126) {
        if (static_cast<std::size_t>(end - p) < 4) break;
        len = (static_cast<std::uint64_t>(static_cast<unsigned char>(p[2])) << 8) |
              static_cast<unsigned char>(p[3]);
        hdr = 4;
      } else if (len == 127) {
        if (static_cast<std::size_t>(end - p) < 10) break;
        len = 0;
        for (int i = 0; i < 8; ++i) {
          len = (len << 8) | static_cast<unsigned char>(p[2 + i]);
        }
        if ((len & (1ull << 63)) != 0 || len > kPayload) {
          error_ = "invalid websocket frame length";
          failed_ = true;
          return false;
        }
        hdr = 10;
      }
      if (static_cast<std::size_t>(end - p) < hdr + static_cast<std::size_t>(len)) break;
      const char* body = p + hdr;
      const bool control = (opcode & 0x08u) != 0;
      if (control) {
        if (opcode == 0x8) {
          closed_ = true;
        } else if (opcode != 0x9 && opcode != 0xA) {
          error_ = "unsupported control opcode";
          failed_ = true;
          return false;
        }
      } else if (opcode == 0x2 || opcode == 0x0) {
        if (got_ + static_cast<std::size_t>(len) > payload_.size()) {
          error_ = "payload longer than 8 MiB";
          failed_ = true;
          return false;
        }
        if (len > 0) {
          std::memcpy(payload_.data() + got_, body, static_cast<std::size_t>(len));
          got_ += static_cast<std::size_t>(len);
        }
      } else {
        error_ = "unsupported data opcode";
        failed_ = true;
        return false;
      }
      p += hdr + static_cast<std::size_t>(len);
    }
    return true;
  }

  std::string payload_;
  std::string pending_;
  std::size_t got_ = 0;
  std::size_t wire_ = 0;
  bool closed_ = false;
  bool failed_ = false;
  std::string error_;
};

bool payload_is_ab(const std::string& payload) {
  const auto* bytes = reinterpret_cast<const unsigned char*>(payload.data());
  for (std::size_t i = 0; i < payload.size(); ++i) {
    if (bytes[i] != 0xABu) return false;
  }
  return true;
}

std::string read_http_headers(Socket fd) {
  std::string acc;
  acc.reserve(512);
  char buf[4096];
  while (acc.find("\r\n\r\n") == std::string::npos) {
    if (acc.size() > 65536) break;
    const int n = ::recv(fd, buf, static_cast<int>(sizeof buf), 0);
    if (n <= 0) break;
    acc.append(buf, static_cast<std::size_t>(n));
  }
  return acc;
}

struct SampleResult {
  bool ok = false;
  double seconds = 0;
  double mib_s = 0;
  std::size_t wire_bytes = 0;
  std::string error;
};

wormhole::http::Incoming make_incoming() {
  wormhole::http::Incoming incoming;
  incoming.method = "GET";
  incoming.target = "/t/bench-token/fixture.local:443";
  incoming.headers = {
      {"Host", "127.0.0.1:8080"},
      {"Upgrade", "websocket"},
      {"Connection", "Upgrade"},
      {"Sec-WebSocket-Version", "13"},
      {"Sec-WebSocket-Key", kWsKey},
      {"Sec-WebSocket-Protocol", "wormhole-tunnel-v2"},
  };
  return incoming;
}

SampleResult run_sample(wormhole::proxy::Service& service, Socket upstream_listen) {
  SampleResult result;
  std::uint16_t client_port = 0;
  OwnedSocket client_listen = listen_loopback(client_port);
  if (client_listen.fd == kInvalid || client_port == 0) {
    result.error = "client listen failed";
    return result;
  }
  OwnedSocket browser = connect_loopback(client_port);
  OwnedSocket relay_sock = accept_one(client_listen.fd);
  client_listen.reset();
  if (browser.fd == kInvalid || relay_sock.fd == kInvalid) {
    result.error = "client connect failed err=" + std::to_string(last_sock_err());
    return result;
  }
  set_int_opt(browser.fd, IPPROTO_TCP, TCP_NODELAY, 1);
  set_int_opt(browser.fd, SOL_SOCKET, SO_RCVBUF, 4 * 1024 * 1024);
  set_recv_timeout_ms(browser.fd, 180000);

  std::mutex mu;
  std::condition_variable cv;
  bool accepted = false;
  bool go = false;
  std::atomic<bool> stop{false};
  std::atomic<bool> relay_done{false};
  std::mutex err_mu;
  std::string relay_error;
  std::string write_error;
  std::atomic<int> active{0};
  std::atomic<bool> stop_tunnels{false};

  std::thread upstream([&] {
    Socket peer = kInvalid;
    while (!stop.load(std::memory_order_acquire)) {
      const int rc = poll_in(upstream_listen, 100);
      if (rc < 0) {
        std::lock_guard lock(err_mu);
        write_error = "upstream poll failed";
        break;
      }
      if (rc == 0) continue;
      peer = ::accept(upstream_listen, nullptr, nullptr);
      break;
    }
    if (peer == kInvalid) return;
    set_int_opt(peer, IPPROTO_TCP, TCP_NODELAY, 1);
    set_int_opt(peer, SOL_SOCKET, SO_SNDBUF, 4 * 1024 * 1024);
    set_send_timeout_ms(peer, 180000);
    {
      std::lock_guard lock(mu);
      accepted = true;
    }
    cv.notify_all();
    {
      std::unique_lock lock(mu);
      cv.wait_for(lock, std::chrono::seconds(60), [&] { return go || stop.load(std::memory_order_acquire); });
      if (!go) {
        close_socket(peer);
        return;
      }
    }
    std::vector<char> block(1024 * 1024, static_cast<char>(0xAB));
    std::size_t left = kPayload;
    bool write_ok = true;
    while (left > 0) {
      const int chunk = static_cast<int>(std::min<std::size_t>(left, block.size()));
      const int n = ::send(peer, block.data(), chunk, kSendFlags);
      if (n <= 0) {
        std::lock_guard lock(err_mu);
        write_error = "upstream write failed err=" + std::to_string(last_sock_err());
        write_ok = false;
        break;
      }
      left -= static_cast<std::size_t>(n);
    }
    if (write_ok) {
#ifdef _WIN32
      ::shutdown(peer, SD_SEND);
#else
      ::shutdown(peer, SHUT_WR);
#endif
      char drain[4096];
      for (;;) {
        const int n = ::recv(peer, drain, static_cast<int>(sizeof drain), 0);
        if (n <= 0) break;
      }
    }
    close_socket(peer);
  });

  std::thread relay([&] {
    try {
      active.fetch_add(1, std::memory_order_acq_rel);
      auto incoming = make_incoming();
      wormhole::http::serve_tunnel_connection(static_cast<std::intptr_t>(relay_sock.release()), std::move(incoming),
                                              std::string(), service, nullptr, nullptr, "http://127.0.0.1:8080",
                                              "127.0.0.1:8080", active, stop_tunnels);
    } catch (const std::exception& ex) {
      std::lock_guard lock(err_mu);
      relay_error = ex.what();
    }
    relay_done.store(true, std::memory_order_release);
    cv.notify_all();
  });

  {
    std::unique_lock lock(mu);
    const bool ready = cv.wait_for(lock, std::chrono::seconds(20), [&] {
      return accepted || relay_done.load(std::memory_order_acquire);
    });
    if (!ready || !accepted) {
      stop.store(true, std::memory_order_release);
      lock.unlock();
      cv.notify_all();
      browser.reset();
      relay.join();
      upstream.join();
      std::lock_guard err_lock(err_mu);
      result.error = !relay_error.empty() ? relay_error : "dial was not accepted";
      if (!write_error.empty()) result.error += "; " + write_error;
      return result;
    }
  }

  const std::string headers = read_http_headers(browser.fd);
  const auto split = headers.find("\r\n\r\n");
  const std::string expect_accept = wormhole::proxy::compute_websocket_accept(kWsKey);
  if (split == std::string::npos || headers.rfind("HTTP/1.1 101 ", 0) != 0 ||
      headers.find(expect_accept) == std::string::npos) {
    stop.store(true, std::memory_order_release);
    cv.notify_all();
    browser.reset();
    relay.join();
    upstream.join();
    std::lock_guard err_lock(err_mu);
    result.error = "expected 101 websocket upgrade, got: " + headers.substr(0, 300);
    if (!relay_error.empty()) result.error += "; relay: " + relay_error;
    return result;
  }
  if (split + 4 != headers.size()) {
    stop.store(true, std::memory_order_release);
    cv.notify_all();
    browser.reset();
    relay.join();
    upstream.join();
    result.error = "websocket payload arrived before the timed write";
    return result;
  }

  ServerFrameParser parser(kPayload);
  const auto t0 = std::chrono::steady_clock::now();
  {
    std::lock_guard lock(mu);
    go = true;
  }
  cv.notify_all();

  char buf[256 * 1024];
  std::string read_error;
  while (parser.payload_got() < kPayload && read_error.empty()) {
    const int n = ::recv(browser.fd, buf, static_cast<int>(sizeof buf), 0);
    if (n <= 0) {
      read_error = "short read at " + std::to_string(parser.payload_got()) + " bytes err=" +
                   std::to_string(last_sock_err());
      break;
    }
    if (!parser.feed(buf, static_cast<std::size_t>(n))) {
      read_error = parser.error().empty() ? "frame parse failed" : parser.error();
      break;
    }
  }
  const auto t1 = std::chrono::steady_clock::now();
  result.seconds = std::chrono::duration<double>(t1 - t0).count();
  result.wire_bytes = parser.wire_bytes();
  browser.reset();
  relay.join();
  upstream.join();

  if (!read_error.empty()) {
    std::lock_guard err_lock(err_mu);
    result.error = read_error;
    if (!relay_error.empty()) result.error += "; relay: " + relay_error;
    if (!write_error.empty()) result.error += "; write: " + write_error;
    return result;
  }
  if (parser.payload_got() != kPayload || parser.payload().size() != kPayload || !payload_is_ab(parser.payload())) {
    result.error = "payload mismatch bytes=" + std::to_string(parser.payload_got());
    return result;
  }
  if (parser.wire_bytes() <= kPayload) {
    result.error = "websocket frame overhead was counted as payload or was missing";
    return result;
  }
  if (!(result.seconds > 0.0)) {
    result.error = "non-positive sample duration";
    return result;
  }
  result.mib_s = 8.0 / result.seconds;
  result.ok = true;
  return result;
}

double median_of(std::vector<double> values) {
  std::sort(values.begin(), values.end());
  return values[values.size() / 2];
}

}  // namespace

namespace wormhole::http {

std::string js_quote(std::string_view text) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 2);
  out.push_back('"');
  for (unsigned char ch : text) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(ch));
    } else if (ch == '\b') {
      out += "\\b";
    } else if (ch == '\f') {
      out += "\\f";
    } else if (ch == '\n') {
      out += "\\n";
    } else if (ch == '\r') {
      out += "\\r";
    } else if (ch == '\t') {
      out += "\\t";
    } else if (ch < 0x20) {
      out += "\\u00";
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 0x0F]);
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  out.push_back('"');
  return out;
}

}  // namespace wormhole::http

int main() {
#ifdef _WIN32
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    std::cerr << "ISSUES\nmethod: v2-tunnel-relay\nerror: WSAStartup failed\n";
    return 1;
  }
#endif

  const std::filesystem::path db_path = "v2-tunnel-relay.sqlite";
  std::error_code ec;
  std::filesystem::remove(db_path, ec);
  std::filesystem::remove(std::filesystem::path(db_path.string() + "-wal"), ec);
  std::filesystem::remove(std::filesystem::path(db_path.string() + "-shm"), ec);

  std::uint16_t upstream_port = 0;
  OwnedSocket upstream_listen = listen_loopback(upstream_port);
  if (upstream_listen.fd == kInvalid || upstream_port == 0) {
    std::cerr << "ISSUES\nmethod: v2-tunnel-relay\nerror: upstream listen failed\n";
    return 1;
  }

  try {
    wormhole::store::Db db(db_path.string());
    constexpr std::int64_t kBalance = 1024LL * 1024LL * 1024LL;
    db.seed_embedder("emb", kBalance);
    db.seed_user("usr", "emb", kBalance);
    db.insert_session("bench-token", "emb", "usr", std::chrono::system_clock::now() + std::chrono::hours(24), true);

    wormhole::proxy::Settings settings;
    settings.public_origin = "http://127.0.0.1:8080";
    settings.allow.push_back("fixture.local:443");
    settings.fixture_upstream = "http://127.0.0.1:" + std::to_string(upstream_port);
    settings.inflight_cap = 16;
    wormhole::proxy::Service service(db, std::move(settings), {});

    std::vector<double> samples;
    samples.reserve(kCountedSamples);
    std::size_t wire_bytes = 0;
    for (int i = 0; i < kCountedSamples + 1; ++i) {
      const SampleResult sample = run_sample(service, upstream_listen.fd);
      if (!sample.ok) {
        std::cerr << "ISSUES\nmethod: v2-tunnel-relay\nerror: sample " << i << " failed: " << sample.error << "\n";
        return 1;
      }
      if (i == 0) {
        std::cerr << "warmup_mib_s: " << sample.mib_s << "\n";
        continue;
      }
      samples.push_back(sample.mib_s);
      wire_bytes = sample.wire_bytes;
      std::cerr << "sample " << i << " mib_s: " << sample.mib_s << " wire: " << sample.wire_bytes << "\n";
    }

    const double med = median_of(samples);
    std::cout << "method: v2-tunnel-relay\n";
    std::cout << "payload_check: PASS\n";
    std::cout << "payload_bytes: " << kPayload << "\n";
    std::cout << "payload_byte: 0xAB\n";
    std::cout << "wire_bytes: " << wire_bytes << "\n";
    std::cout << "frame_overhead_excluded: 1\n";
    std::cout << "samples_mib_s:";
    std::cout.setf(std::ios::fmtflags(0), std::ios::floatfield);
    std::cout.precision(10);
    for (double value : samples) std::cout << ' ' << value;
    std::cout << "\nmedian_mib_s: " << med << "\n";
  } catch (const std::exception& ex) {
    std::cerr << "ISSUES\nmethod: v2-tunnel-relay\nerror: " << ex.what() << "\n";
    return 1;
  }

#ifdef _WIN32
  WSACleanup();
#endif
  return 0;
}
