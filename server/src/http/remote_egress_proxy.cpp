#include "remote_egress_proxy.hpp"

#include "http_wire.hpp"
#include "proxy/custom_domain.hpp"
#include "proxy/tunnel.hpp"
#include "upstream.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace wormhole::http {
namespace {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket k_bad = INVALID_SOCKET;
void close_sock(Socket s) {
  if (s != k_bad) closesocket(s);
}
bool sock_would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
bool set_sock_nonblocking(Socket s) {
  u_long mode = 1;
  return ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
using Socket = int;
constexpr Socket k_bad = -1;
void close_sock(Socket s) {
  if (s != k_bad) ::close(s);
}
bool sock_would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
bool set_sock_nonblocking(Socket s) {
  const int flags = fcntl(s, F_GETFL, 0);
  if (flags < 0) return false;
  return fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

void set_tcp_nodelay(Socket s) {
  const int one = 1;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
}

#ifdef _WIN32
struct WakeSignal {
  Socket rx = k_bad;
  Socket tx = k_bad;
  std::atomic<bool> pending{false};

  bool init() {
    Socket listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == k_bad) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0 ||
        ::listen(listener, 1) != 0) {
      close_sock(listener);
      return false;
    }
    socklen_t len = sizeof addr;
    if (::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
      close_sock(listener);
      return false;
    }
    tx = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tx == k_bad || ::connect(tx, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0) {
      close_sock(tx);
      tx = k_bad;
      close_sock(listener);
      return false;
    }
    rx = ::accept(listener, nullptr, nullptr);
    close_sock(listener);
    if (rx == k_bad) {
      close_sock(tx);
      tx = k_bad;
      return false;
    }
    set_tcp_nodelay(tx);
    set_tcp_nodelay(rx);
    set_sock_nonblocking(tx);
    set_sock_nonblocking(rx);
    return true;
  }

  ~WakeSignal() {
    close_sock(rx);
    close_sock(tx);
  }

  Socket wait_fd() const { return rx; }

  void notify() {
    if (!pending.exchange(true, std::memory_order_acq_rel) && tx != k_bad) {
      const char byte = 1;
      ::send(tx, &byte, 1, 0);
    }
  }

  void drain() {
    char buf[128];
    while (rx != k_bad && ::recv(rx, buf, sizeof buf, 0) > 0) {
    }
    pending.store(false, std::memory_order_seq_cst);
  }
};
#else
struct WakeSignal {
  int fd = -1;
  std::atomic<bool> pending{false};

  bool init() {
    fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    return fd >= 0;
  }

  ~WakeSignal() {
    if (fd >= 0) ::close(fd);
  }

  Socket wait_fd() const { return fd; }

  void notify() {
    if (!pending.exchange(true, std::memory_order_acq_rel) && fd >= 0) {
      const std::uint64_t one = 1;
      if (::write(fd, &one, sizeof one) < 0) {
      }
    }
  }

  void drain() {
    std::uint64_t val = 0;
    while (fd >= 0 && ::read(fd, &val, sizeof val) > 0) {
    }
    pending.store(false, std::memory_order_seq_cst);
  }
};
#endif

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool ascii_istarts_with(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) return false;
  return ascii_iequal(text.substr(0, prefix.size()), prefix);
}

struct UrlParts {
  std::string scheme;
  std::string host;
  int port = 0;
  std::string path;
};

bool split_http_url(std::string_view url, UrlParts& out) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos || mark == 0) return false;
  out.scheme = lower_copy(url.substr(0, mark));
  if (out.scheme != "http" && out.scheme != "https") return false;
  std::string_view rest = url.substr(mark + 3);
  const auto delim = rest.find_first_of("/?#");
  const std::string_view hostport = delim == std::string_view::npos ? rest : rest.substr(0, delim);
  if (delim == std::string_view::npos || rest[delim] == '#') {
    out.path = "/";
  } else if (rest[delim] == '?') {
    out.path = "/" + std::string(rest.substr(delim));
  } else {
    out.path = std::string(rest.substr(delim));
  }
  const auto hash = out.path.find('#');
  if (hash != std::string::npos) out.path.resize(hash);
  if (hostport.empty() || hostport.find('@') != std::string_view::npos) return false;
  if (hostport.front() == '[') {
    const auto bracket = hostport.find(']');
    if (bracket == std::string_view::npos || bracket < 2) return false;
    out.host = lower_copy(hostport.substr(1, bracket - 1));
    if (bracket + 1 < hostport.size()) {
      if (hostport[bracket + 1] != ':') return false;
      const std::string_view port_sv = hostport.substr(bracket + 2);
      int p = 0;
      const auto fc = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p, 10);
      if (port_sv.empty() || fc.ec != std::errc{} || fc.ptr != port_sv.data() + port_sv.size()) return false;
      out.port = p;
    } else {
      out.port = out.scheme == "https" ? 443 : 80;
    }
  } else {
    const auto colon = hostport.rfind(':');
    if (colon != std::string_view::npos && hostport.find(':') == colon) {
      out.host = lower_copy(hostport.substr(0, colon));
      const std::string_view port_sv = hostport.substr(colon + 1);
      int p = 0;
      const auto fc = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p, 10);
      if (port_sv.empty() || fc.ec != std::errc{} || fc.ptr != port_sv.data() + port_sv.size()) return false;
      out.port = p;
    } else if (colon == std::string_view::npos) {
      out.host = lower_copy(hostport);
      out.port = out.scheme == "https" ? 443 : 80;
    } else {
      return false;
    }
  }
  return !out.host.empty() && out.port > 0 && out.port < 65536;
}

bool target_allowed(const std::vector<std::string>& allow, std::string_view host, int port) {
  for (const std::string& rule : allow) {
    if (rule.find("://") != std::string::npos) {
      UrlParts parts;
      if (split_http_url(rule, parts)) {
        if (ascii_iequal(parts.host, host) && parts.port == port) return true;
      }
    } else {
      std::string rhost;
      int rport = 0;
      if (proxy::parse_tunnel_host_port(rule, rhost, rport) && ascii_iequal(rhost, host) && rport == port) {
        return true;
      }
    }
  }
  return false;
}

bool parse_fixture_endpoint(std::string_view spec, std::string& host_out, int& port_out) {
  if (spec.find("://") != std::string_view::npos) {
    UrlParts parts;
    if (!split_http_url(spec, parts)) return false;
    host_out = std::move(parts.host);
    port_out = parts.port;
    return true;
  }
  return proxy::parse_tunnel_host_port(spec, host_out, port_out);
}

std::string format_host_port(std::string_view host, int port) {
  if (host.find(':') != std::string_view::npos) {
    return "[" + std::string(host) + "]:" + std::to_string(port);
  }
  return std::string(host) + ":" + std::to_string(port);
}

void compact_front(std::string& buf, std::size_t& off) {
  if (off == 0) return;
  if (off >= buf.size()) {
    buf.clear();
    off = 0;
    if (buf.capacity() > 131072) buf.shrink_to_fit();
    return;
  }
  if (off >= 32768) {
    buf.erase(0, off);
    off = 0;
  }
}

bool is_hop_or_proxy_header(std::string_view name) {
  return ascii_iequal(name, "proxy-connection") ||
         ascii_iequal(name, "proxy-authenticate") ||
         ascii_iequal(name, "proxy-authorization") ||
         ascii_iequal(name, "connection") ||
         ascii_iequal(name, "keep-alive") ||
         ascii_iequal(name, "te") ||
         ascii_iequal(name, "trailer") ||
         ascii_iequal(name, "upgrade");
}

}  // namespace

struct RemoteEgressProxy::Impl {
  struct Conn {
    enum class Phase { ReadingRequest, Dialing, Tunneling };

    std::uint64_t id = 0;
    Socket client_fd = k_bad;
    Phase phase = Phase::ReadingRequest;
    bool is_connect = false;
    std::string client_in;
    std::string pending_upstream_req;
    std::string to_up;
    std::size_t to_up_off = 0;
    std::string to_client;
    std::size_t to_client_off = 0;
    std::unique_ptr<RawTunnelStream> upstream;
    bool client_eof = false;
    bool upstream_eof = false;
    bool upstream_write_closed = false;
    bool closing = false;
    std::chrono::steady_clock::time_point last_activity = std::chrono::steady_clock::now();

    ~Conn() {
      if (upstream) upstream->close();
      close_sock(client_fd);
    }
  };

  struct DialOutcome {
    std::uint64_t conn_id = 0;
    TunnelDialResult result;
  };

  RemoteEgressProxyConfig cfg;
  std::atomic<bool>* budget_flag = nullptr;
  Socket listen_fd = k_bad;
  WakeSignal wake;
  std::atomic<bool> stop_flag{false};
  std::thread worker;

  std::mutex dial_mu;
  std::condition_variable dial_cv;
  std::vector<DialOutcome> dial_done;
  int active_dials = 0;

  std::unordered_map<std::uint64_t, std::unique_ptr<Conn>> conns;
  std::uint64_t next_id = 1;

  std::int64_t pending_up = 0;
  std::int64_t pending_down = 0;
  std::int64_t remaining_budget = 0;
  std::chrono::steady_clock::time_point last_flush = std::chrono::steady_clock::now();
  bool notified_exhausted = false;

  explicit Impl(RemoteEgressProxyConfig c, std::atomic<bool>* bf)
      : cfg(std::move(c)), budget_flag(bf), remaining_budget(cfg.grant.remaining_budget) {}

  void trigger_budget_exhausted() {
    if (budget_flag != nullptr) {
      budget_flag->store(true, std::memory_order_release);
    }
    if (!notified_exhausted) {
      notified_exhausted = true;
      if (cfg.on_budget_exhausted) {
        cfg.on_budget_exhausted();
      }
    }
  }

  bool flush_meter(bool force) {
    if (cfg.service == nullptr) return true;
    if (!force && pending_up == 0 && pending_down == 0) {
      if (cfg.grant.is_admin) return true;
      if (cfg.grant.using_trial && std::chrono::system_clock::now() >= cfg.grant.trial_expires_at) {
        trigger_budget_exhausted();
        return false;
      }
      return remaining_budget > 0;
    }
    std::int64_t remaining_after = remaining_budget;
    const bool ok = cfg.grant.is_free_demo
                        ? cfg.service->record_free_demo_tunnel_bytes(cfg.grant.embedder_id, pending_up, pending_down,
                                                                     0, cfg.grant.is_admin, remaining_after)
                        : cfg.service->record_tunnel_bytes(cfg.grant.user_id, cfg.grant.embedder_id, pending_up,
                                                           pending_down, cfg.grant.is_admin, remaining_after);
    pending_up = 0;
    pending_down = 0;
    last_flush = std::chrono::steady_clock::now();
    if (!cfg.grant.is_admin) {
      remaining_budget = remaining_after;
      if (!ok || remaining_budget <= 0 ||
          (cfg.grant.using_trial && std::chrono::system_clock::now() >= cfg.grant.trial_expires_at)) {
        trigger_budget_exhausted();
        return false;
      }
    }
    return true;
  }

  bool is_self_host(std::string_view dest_host) const {
    const std::string dest_bare = proxy::bare_hostname(dest_host);
    if (dest_bare.empty()) return false;
    auto matches = [&](std::string_view origin_or_host) {
      if (origin_or_host.empty()) return false;
      const std::string h = origin_or_host.find("://") == std::string_view::npos
                                ? proxy::bare_hostname(origin_or_host)
                                : proxy::bare_hostname(proxy::origin_host(origin_or_host));
      return !h.empty() && ascii_iequal(h, dest_bare);
    };
    return matches(cfg.grant.effective_origin) || matches(cfg.grant.dashboard_origin) ||
           matches(cfg.grant.expected_host);
  }

  void send_simple_error(Conn& c, int status, std::string_view reason) {
    c.to_client = "HTTP/1.1 " + std::to_string(status) + " " + std::string(reason) +
                  "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    c.to_client_off = 0;
    c.closing = true;
    c.phase = Conn::Phase::Tunneling;
  }

  void handle_request_header(Conn& c) {
    const auto hdr_end = c.client_in.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
      if (c.client_in.size() > 65536) {
        send_simple_error(c, 431, "Request Header Fields Too Large");
      }
      return;
    }

    if (!cfg.grant.is_admin) {
      if ((budget_flag != nullptr && budget_flag->load(std::memory_order_acquire)) ||
          (remaining_budget - (pending_up + pending_down)) <= 0 ||
          (cfg.grant.using_trial && std::chrono::system_clock::now() >= cfg.grant.trial_expires_at)) {
        flush_meter(true);
        send_simple_error(c, 403, "Forbidden");
        trigger_budget_exhausted();
        return;
      }
    }

    const std::string header_block_str = c.client_in.substr(0, hdr_end);
    const std::string_view header_block(header_block_str);
    const std::string leftover = c.client_in.substr(hdr_end + 4);
    c.client_in.clear();

    const auto line_end = header_block.find("\r\n");
    const std::string_view req_line =
        line_end == std::string_view::npos ? header_block : header_block.substr(0, line_end);
    const auto sp1 = req_line.find(' ');
    const auto sp2 = sp1 == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp1 + 1);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
      send_simple_error(c, 400, "Bad Request");
      return;
    }

    const std::string_view method = req_line.substr(0, sp1);
    const std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    const std::string_view version = req_line.substr(sp2 + 1);
    if (method.empty() || target.empty() || (version != "HTTP/1.1" && version != "HTTP/1.0")) {
      send_simple_error(c, 400, "Bad Request");
      return;
    }

    std::string target_host;
    int target_port = 0;

    if (ascii_iequal(method, "CONNECT")) {
      c.is_connect = true;
      if (!proxy::parse_tunnel_host_port(target, target_host, target_port)) {
        send_simple_error(c, 400, "Bad Request");
        return;
      }
      c.pending_upstream_req = leftover;
    } else {
      c.is_connect = false;
      if (!ascii_istarts_with(target, "http://")) {
        send_simple_error(c, 403, "Forbidden");
        return;
      }
      UrlParts url;
      if (!split_http_url(target, url) || url.scheme != "http") {
        send_simple_error(c, 400, "Bad Request");
        return;
      }
      target_host = std::move(url.host);
      target_port = url.port;

      std::string rebuilt;
      rebuilt.reserve(header_block.size() + 32 + leftover.size());
      rebuilt.append(method);
      rebuilt.push_back(' ');
      rebuilt.append(url.path);
      rebuilt.append(" HTTP/1.1\r\n");

      bool saw_host = false;
      std::size_t pos = line_end == std::string_view::npos ? header_block.size() : line_end + 2;
      while (pos < header_block.size()) {
        auto next = header_block.find("\r\n", pos);
        if (next == std::string_view::npos) next = header_block.size();
        const std::string_view line = header_block.substr(pos, next - pos);
        const auto colon = line.find(':');
        if (colon != std::string_view::npos) {
          const std::string_view hname = line.substr(0, colon);
          if (!is_hop_or_proxy_header(hname)) {
            if (ascii_iequal(hname, "host")) saw_host = true;
            rebuilt.append(line);
            rebuilt.append("\r\n");
          }
        }
        if (next == header_block.size()) break;
        pos = next + 2;
      }
      if (!saw_host) {
        rebuilt.append("Host: ");
        rebuilt.append(target_port == 80 ? target_host : format_host_port(target_host, target_port));
        rebuilt.append("\r\n");
      }
      rebuilt.append("Connection: close\r\n\r\n");
      rebuilt.append(leftover);
      c.pending_upstream_req = std::move(rebuilt);
    }

    if (is_self_host(target_host)) {
      send_simple_error(c, 403, "Forbidden");
      return;
    }

    const std::string host_port = format_host_port(target_host, target_port);
    const bool is_allowed = target_allowed(cfg.allow, target_host, target_port);
    const bool operator_upstream = is_allowed && !cfg.fixture_upstream.empty();

    TunnelDialRequest dial_req;
    dial_req.target_host = target_host;
    dial_req.target_port = target_port;
    dial_req.session_key = cfg.grant.session_key;
    dial_req.connect_timeout_ms = 5000;

    if (operator_upstream) {
      std::string up_host;
      int up_port = 0;
      if (!parse_fixture_endpoint(cfg.fixture_upstream, up_host, up_port)) {
        send_simple_error(c, 502, "Bad Gateway");
        return;
      }
      dial_req.connect_host = std::move(up_host);
      dial_req.connect_port = up_port;
    } else {
      const guard::HostPortCheckResult checked =
          guard::check_host_port_with_addresses(host_port, cfg.resolver);
      if (checked.verdict != guard::Verdict::allow) {
        send_simple_error(c, 403, "Forbidden");
        return;
      }
      if (!cfg.grant.unrestricted && !is_allowed) {
        send_simple_error(c, 403, "Forbidden");
        return;
      }
      dial_req.connect_host = checked.host;
      dial_req.connect_port = checked.port;
      dial_req.resolved_addresses = checked.addresses;
    }

    c.phase = Conn::Phase::Dialing;
    const std::uint64_t cid = c.id;
    {
      std::lock_guard<std::mutex> lock(dial_mu);
      ++active_dials;
    }
    EgressPool* egress = cfg.egress;
    std::thread([this, cid, dial_req = std::move(dial_req), egress]() mutable {
      TunnelDialResult res = dial_tunnel_upstream(dial_req, egress);
      {
        std::lock_guard<std::mutex> lock(dial_mu);
        if (!stop_flag.load(std::memory_order_acquire)) {
          dial_done.push_back(DialOutcome{cid, std::move(res)});
        }
        --active_dials;
      }
      dial_cv.notify_all();
      wake.notify();
    }).detach();
  }

  void process_dial_outcomes() {
    std::vector<DialOutcome> ready;
    {
      std::lock_guard<std::mutex> lock(dial_mu);
      ready.swap(dial_done);
    }
    for (DialOutcome& out : ready) {
      auto it = conns.find(out.conn_id);
      if (it == conns.end()) continue;
      Conn& c = *it->second;
      if (!out.result.stream) {
        send_simple_error(c, 502, "Bad Gateway");
        continue;
      }
      c.upstream = std::move(out.result.stream);
      c.phase = Conn::Phase::Tunneling;
      c.last_activity = std::chrono::steady_clock::now();
      if (c.is_connect) {
        c.to_client = "HTTP/1.1 200 Connection Established\r\n\r\n";
        c.to_client_off = 0;
      }
      if (!c.pending_upstream_req.empty()) {
        const std::int64_t sz = static_cast<std::int64_t>(c.pending_upstream_req.size());
        if (!cfg.grant.is_admin) {
          const std::int64_t local_rem = remaining_budget - (pending_up + pending_down);
          if (local_rem <= 0 || sz > local_rem) {
            pending_up += std::max<std::int64_t>(0, local_rem);
            flush_meter(true);
            trigger_budget_exhausted();
            return;
          }
        }
        pending_up += sz;
        c.to_up = std::move(c.pending_upstream_req);
        c.to_up_off = 0;
        c.pending_upstream_req.clear();
      }
    }
  }

  void accept_loop_clients() {
    for (int i = 0; i < 64; ++i) {
      const Socket accepted = ::accept(listen_fd, nullptr, nullptr);
      if (accepted == k_bad) break;
      if (budget_flag != nullptr && budget_flag->load(std::memory_order_acquire)) {
        close_sock(accepted);
        continue;
      }
      if (!set_sock_nonblocking(accepted)) {
        close_sock(accepted);
        continue;
      }
      set_tcp_nodelay(accepted);
      auto c = std::make_unique<Conn>();
      c->id = next_id++;
      c->client_fd = accepted;
      conns.emplace(c->id, std::move(c));
    }
  }

  void run() {
    constexpr std::size_t k_max_buf = 512 * 1024;
    constexpr std::int64_t k_flush_bytes = 64 * 1024;
    constexpr auto k_flush_interval = std::chrono::milliseconds(200);
    constexpr auto k_conn_idle = std::chrono::seconds(120);

    while (!stop_flag.load(std::memory_order_acquire)) {
      wake.drain();
      process_dial_outcomes();
      if (stop_flag.load(std::memory_order_acquire)) break;

      const auto now = std::chrono::steady_clock::now();
      std::vector<std::uint64_t> erase_ids;

      // 1. Drain buffered reads/writes across active connections.
      bool need_immediate_pass = false;
      for (auto& [cid, c_ptr] : conns) {
        Conn& c = *c_ptr;
        if (c.phase == Conn::Phase::Tunneling && c.upstream) {
          // Write to upstream.
          while (c.to_up_off < c.to_up.size()) {
            const std::size_t rem = c.to_up.size() - c.to_up_off;
            const int n = c.upstream->write_some(c.to_up.data() + c.to_up_off,
                                                 static_cast<int>(std::min<std::size_t>(rem, k_max_buf)));
            if (n > 0) {
              c.to_up_off += static_cast<std::size_t>(n);
              c.last_activity = now;
              continue;
            }
            if (n == -2) break;
            c.upstream_eof = true;
            c.to_up.clear();
            c.to_up_off = 0;
            c.closing = true;
            break;
          }
          compact_front(c.to_up, c.to_up_off);
          if (c.client_eof && c.to_up.empty() && !c.upstream_write_closed) {
            c.upstream->shutdown_write();
            c.upstream_write_closed = true;
          }

          // Pull from upstream while room remains.
          while (!c.closing && !c.upstream_eof && (c.to_client.size() - c.to_client_off) < k_max_buf) {
            std::size_t room = k_max_buf - (c.to_client.size() - c.to_client_off);
            if (!cfg.grant.is_admin) {
              const std::int64_t local_rem = remaining_budget - (pending_up + pending_down);
              if (local_rem <= 0) {
                flush_meter(true);
                trigger_budget_exhausted();
                break;
              }
              room = std::min<std::size_t>(room, static_cast<std::size_t>(local_rem));
            }
            if (room == 0) break;
            char buf[65536];
            const int n = c.upstream->read_some(buf, static_cast<int>(std::min(room, sizeof buf)));
            if (n > 0) {
              c.to_client.append(buf, static_cast<std::size_t>(n));
              pending_down += n;
              c.last_activity = now;
              if (!cfg.grant.is_admin && (remaining_budget - (pending_up + pending_down)) <= 0) {
                flush_meter(true);
                trigger_budget_exhausted();
                break;
              }
              continue;
            }
            if (n == -2) break;
            c.upstream_eof = true;
            c.closing = true;
            break;
          }
          if (notified_exhausted) break;
        }

        // Write to local Chromium client socket.
        while (c.to_client_off < c.to_client.size()) {
#ifdef _WIN32
          constexpr int k_flags = 0;
#else
          constexpr int k_flags = MSG_NOSIGNAL;
#endif
          const std::size_t rem = c.to_client.size() - c.to_client_off;
          const int n = ::send(c.client_fd, c.to_client.data() + c.to_client_off,
                               static_cast<int>(std::min<std::size_t>(rem, 65536)), k_flags);
          if (n > 0) {
            c.to_client_off += static_cast<std::size_t>(n);
            c.last_activity = now;
            continue;
          }
          if (n < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            if (sock_would_block()) break;
          }
          c.client_eof = true;
          c.closing = true;
          c.to_client.clear();
          c.to_client_off = 0;
          break;
        }
        compact_front(c.to_client, c.to_client_off);

        if ((c.closing && c.to_client.empty() && c.to_up.empty()) ||
            (c.client_eof && c.upstream_eof && c.to_client.empty() && c.to_up.empty()) ||
            (now - c.last_activity >= k_conn_idle)) {
          erase_ids.push_back(cid);
        } else if (c.phase == Conn::Phase::Tunneling && c.upstream && c.upstream->has_pending_read() &&
                   !c.closing && !c.upstream_eof && (c.to_client.size() - c.to_client_off) < k_max_buf) {
          need_immediate_pass = true;
        }
      }

      if (notified_exhausted) {
        conns.clear();
        erase_ids.clear();
      }
      for (std::uint64_t cid : erase_ids) {
        conns.erase(cid);
      }

      // 2. Flush byte metering.
      if (!notified_exhausted &&
          ((pending_up + pending_down >= k_flush_bytes) ||
           ((pending_up > 0 || pending_down > 0) && (now - last_flush >= k_flush_interval)))) {
        flush_meter(false);
      }

      if (notified_exhausted) {
        conns.clear();
        continue;
      }
      if (need_immediate_pass) continue;

      // 3. Poll sockets.
      struct PollTarget {
        std::uint64_t cid;
        bool is_upstream;
        bool want_read;
        bool want_write;
      };
      std::vector<PollTarget> targets;
      targets.reserve(conns.size() * 2);

#ifdef _WIN32
      std::vector<WSAPOLLFD> fds;
      fds.reserve(conns.size() * 2 + 2);
      auto push_fd = [&](Socket fd, bool want_r, bool want_w) {
        WSAPOLLFD p{};
        p.fd = fd;
        p.events = static_cast<SHORT>((want_r ? POLLIN : 0) | (want_w ? POLLOUT : 0));
        fds.push_back(p);
      };
#else
      std::vector<pollfd> fds;
      fds.reserve(conns.size() * 2 + 2);
      auto push_fd = [&](Socket fd, bool want_r, bool want_w) {
        pollfd p{};
        p.fd = fd;
        p.events = static_cast<short>((want_r ? POLLIN : 0) | (want_w ? POLLOUT : 0));
        fds.push_back(p);
      };
#endif

      push_fd(listen_fd, true, false);
      push_fd(wake.wait_fd(), true, false);

      for (const auto& [cid, c_ptr] : conns) {
        const Conn& c = *c_ptr;
        const bool want_c_read =
            !c.closing && !c.client_eof &&
            ((c.phase == Conn::Phase::ReadingRequest && c.client_in.size() < 65536) ||
             (c.phase == Conn::Phase::Tunneling && (c.to_up.size() - c.to_up_off) < k_max_buf));
        const bool want_c_write = c.to_client_off < c.to_client.size();
        if (want_c_read || want_c_write) {
          push_fd(c.client_fd, want_c_read, want_c_write);
          targets.push_back(PollTarget{cid, false, want_c_read, want_c_write});
        }
        if (c.phase == Conn::Phase::Tunneling && c.upstream) {
          const Socket ufd = static_cast<Socket>(c.upstream->native_fd());
          const bool want_u_read = !c.closing && !c.upstream_eof && (c.to_client.size() - c.to_client_off) < k_max_buf;
          const bool want_u_write = c.to_up_off < c.to_up.size();
          if (ufd != k_bad && (want_u_read || want_u_write)) {
            push_fd(ufd, want_u_read, want_u_write);
            targets.push_back(PollTarget{cid, true, want_u_read, want_u_write});
          }
        }
      }

#ifdef _WIN32
      const int ready = WSAPoll(fds.data(), static_cast<ULONG>(fds.size()), 150);
      if (ready < 0) break;
#else
      const int ready = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), 150);
      if (ready < 0) {
        if (errno == EINTR) continue;
        break;
      }
#endif
      if (ready == 0) continue;

      if (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
        accept_loop_clients();
      }
      for (std::size_t i = 0; i < targets.size(); ++i) {
        const auto rev = fds[i + 2].revents;
        if (rev == 0) continue;
        const auto& t = targets[i];
        auto it = conns.find(t.cid);
        if (it == conns.end()) continue;
        Conn& c = *it->second;

        if (!t.is_upstream && t.want_read && (rev & (POLLIN | POLLHUP | POLLERR))) {
          char buf[65536];
          for (;;) {
            if (c.phase == Conn::Phase::ReadingRequest) {
              const int n = ::recv(c.client_fd, buf, static_cast<int>(sizeof buf), 0);
              if (n > 0) {
                c.last_activity = std::chrono::steady_clock::now();
                c.client_in.append(buf, static_cast<std::size_t>(n));
                handle_request_header(c);
                break;
              }
              if (n == 0) {
                c.client_eof = true;
                c.closing = true;
                break;
              }
#ifndef _WIN32
              if (errno == EINTR) continue;
#endif
              if (sock_would_block()) break;
              c.client_eof = true;
              c.closing = true;
              break;
            } else if (c.phase == Conn::Phase::Tunneling) {
              if ((c.to_up.size() - c.to_up_off) >= k_max_buf) break;
              std::size_t room = k_max_buf - (c.to_up.size() - c.to_up_off);
              if (!cfg.grant.is_admin) {
                const std::int64_t local_rem = remaining_budget - (pending_up + pending_down);
                if (local_rem <= 0) {
                  flush_meter(true);
                  trigger_budget_exhausted();
                  break;
                }
                room = std::min<std::size_t>(room, static_cast<std::size_t>(local_rem));
              }
              if (room == 0) break;
              const int n = ::recv(c.client_fd, buf, static_cast<int>(std::min(room, sizeof buf)), 0);
              if (n > 0) {
                c.to_up.append(buf, static_cast<std::size_t>(n));
                pending_up += n;
                c.last_activity = std::chrono::steady_clock::now();
                if (!cfg.grant.is_admin && (remaining_budget - (pending_up + pending_down)) <= 0) {
                  flush_meter(true);
                  trigger_budget_exhausted();
                  break;
                }
                continue;
              }
              if (n == 0) {
                c.client_eof = true;
                break;
              }
#ifndef _WIN32
              if (errno == EINTR) continue;
#endif
              if (sock_would_block()) break;
              c.client_eof = true;
              c.closing = true;
              break;
            } else {
              break;
            }
          }
          if (notified_exhausted) {
            conns.clear();
            break;
          }
        }
      }
    }

    flush_meter(true);
    conns.clear();
  }
};

RemoteEgressProxy::RemoteEgressProxy() = default;
RemoteEgressProxy::~RemoteEgressProxy() { stop(); }

bool RemoteEgressProxy::start(RemoteEgressProxyConfig config, std::string& error_out) {
  stop();
  error_out.clear();
  budget_exhausted_.store(false, std::memory_order_release);

  auto impl = std::make_unique<Impl>(std::move(config), &budget_exhausted_);
  if (!impl->wake.init()) {
    error_out = "Could not initialize remote egress wakeup channel.";
    return false;
  }

  Socket sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == k_bad) {
    error_out = "Could not create remote egress proxy socket.";
    return false;
  }
  const int yes = 1;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof yes);

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0 ||
      ::listen(sock, 64) != 0) {
    close_sock(sock);
    error_out = "Could not bind loopback remote egress proxy.";
    return false;
  }

  socklen_t addr_len = sizeof addr;
  if (::getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &addr_len) != 0) {
    close_sock(sock);
    error_out = "Could not inspect loopback remote egress proxy port.";
    return false;
  }
  if (!set_sock_nonblocking(sock)) {
    close_sock(sock);
    error_out = "Could not configure loopback remote egress proxy socket.";
    return false;
  }

  port_ = ntohs(addr.sin_port);
  impl->listen_fd = sock;
  impl_ = std::move(impl);
  impl_->worker = std::thread([this]() { impl_->run(); });
  return true;
}

void RemoteEgressProxy::stop() {
  if (!impl_) return;
  impl_->stop_flag.store(true, std::memory_order_release);
  impl_->wake.notify();
  if (impl_->worker.joinable()) {
    impl_->worker.join();
  }
  {
    std::unique_lock<std::mutex> lock(impl_->dial_mu);
    impl_->dial_cv.wait(lock, [this]() { return impl_->active_dials == 0; });
    impl_->dial_done.clear();
  }
  close_sock(impl_->listen_fd);
  impl_->listen_fd = k_bad;
  impl_.reset();
  port_ = 0;
}

}  // namespace wormhole::http
