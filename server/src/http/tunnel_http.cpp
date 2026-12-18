#include "tunnel_http.hpp"
#include "upstream.hpp"

#include "proxy/custom_domain.hpp"
#include "proxy/tunnel.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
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

bool path_has_prefix_segment(std::string_view path, std::string_view prefix) {
  if (prefix.empty()) return false;
  if (path == prefix) return true;
  return path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 && path[prefix.size()] == '/';
}

const char* http_reason(int status) {
  switch (status) {
    case 101: return "Switching Protocols";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 426: return "Upgrade Required";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Error";
  }
}

bool send_all_blocking_timeout(Socket fd, std::string_view data, int timeout_ms = 5000) {
#ifdef _WIN32
  constexpr int k_flags = 0;
#else
  constexpr int k_flags = MSG_NOSIGNAL;
#endif
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!data.empty()) {
    const int n = ::send(fd, data.data(), static_cast<int>(std::min<std::size_t>(data.size(), 65536)), k_flags);
    if (n > 0) {
      data.remove_prefix(static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) return false;
#ifndef _WIN32
    if (errno == EINTR) continue;
#endif
    if (!sock_would_block()) return false;
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const int wait_ms = static_cast<int>(
        std::min<std::int64_t>(250, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
#ifdef _WIN32
    WSAPOLLFD pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (WSAPoll(&pfd, 1, wait_ms > 0 ? wait_ms : 1) < 0) return false;
#else
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int rc = ::poll(&pfd, 1, wait_ms > 0 ? wait_ms : 1);
    if (rc < 0 && errno != EINTR) return false;
#endif
  }
  return true;
}

void write_http_error(Socket fd, int status, std::string_view code, std::string_view message,
                      const proxy::Headers& extra = {}) {
  std::string body = "{\"error\":";
  body += js_quote(message);
  body += ",\"code\":";
  body += js_quote(code);
  body += ",\"status\":";
  body += std::to_string(status);
  body += "}\n";

  std::string wire;
  wire.reserve(256 + body.size());
  wire += "HTTP/1.1 ";
  wire += std::to_string(status);
  wire += ' ';
  wire += http_reason(status);
  wire += "\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ";
  wire += std::to_string(body.size());
  wire += "\r\nCache-Control: no-store\r\nConnection: close\r\n";
  for (const auto& h : extra) {
    wire += h.first;
    wire += ": ";
    wire += h.second;
    wire += "\r\n";
  }
  wire += "\r\n";
  wire += body;
  send_all_blocking_timeout(fd, wire);
}

void enlarge_socket_buffers(Socket fd) {
  const int bufsz = 4 * 1024 * 1024;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&bufsz), sizeof bufsz);
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&bufsz), sizeof bufsz);
}

struct ByteQueue {
  std::vector<char> buf;
  std::size_t begin = 0;
  std::size_t end = 0;

  explicit ByteQueue(std::size_t cap) : buf(cap) {}

  std::size_t size() const { return end - begin; }
  bool empty() const { return begin == end; }
  char* data() { return buf.data() + begin; }

  void clear() { begin = end = 0; }

  void consume(std::size_t n) {
    begin += n;
    if (begin >= end) begin = end = 0;
  }

  char* prepare_write(std::size_t n) {
    if (begin == end) {
      begin = end = 0;
    } else if (end + n > buf.size() && begin > 0) {
      std::memmove(buf.data(), buf.data() + begin, end - begin);
      end -= begin;
      begin = 0;
    }
    if (end + n > buf.size()) return nullptr;
    return buf.data() + end;
  }

  void commit_write(std::size_t n) { end += n; }

  void append(std::string_view bytes) {
    char* slot = prepare_write(bytes.size());
    if (slot == nullptr) {
      const std::size_t keep = size();
      std::vector<char> bigger(std::max(buf.size() * 2, keep + bytes.size()));
      if (keep > 0) std::memcpy(bigger.data(), data(), keep);
      buf.swap(bigger);
      begin = 0;
      end = keep;
      slot = buf.data() + end;
    }
    if (!bytes.empty()) std::memcpy(slot, bytes.data(), bytes.size());
    end += bytes.size();
  }
};

void compact_buffer(std::string& buf, std::size_t& off) {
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

}  // namespace

bool is_tunnel_path(std::string_view target, AuthContext* auth, std::string_view request_host,
                    std::string_view primary_host) {
  const auto q = target.find('?');
  const std::string_view path = q == std::string_view::npos ? target : target.substr(0, q);
  if (path.rfind("/t/", 0) == 0) return true;
  if (auth == nullptr || request_host.empty() || request_host == primary_host) return false;
  if (path.find("/t/") == std::string_view::npos) return false;
  const std::optional<store::EmbedderIdentity> owner = auth->lookup_custom_domain(request_host);
  if (owner && owner->custom_domain.active() && !owner->custom_domain.prefix.empty() &&
      path_has_prefix_segment(path, owner->custom_domain.prefix)) {
    const std::string_view stripped = path.substr(owner->custom_domain.prefix.size());
    if (stripped.rfind("/t/", 0) == 0) return true;
  }
  return false;
}

void serve_tunnel_connection(std::intptr_t client_fd_raw, Incoming incoming, std::string initial_client_bytes,
                             proxy::Service& service, AuthContext* auth, EgressPool* egress,
                             std::string public_origin, std::string primary_host,
                             std::atomic<int>& active_tunnels, std::atomic<bool>& stop_flag) {
  const Socket client_fd = static_cast<Socket>(client_fd_raw);
  struct TunnelCleanup {
    Socket fd;
    std::atomic<int>& counter;
    ~TunnelCleanup() {
      close_sock(fd);
      counter.fetch_sub(1, std::memory_order_acq_rel);
    }
  } cleanup{client_fd, active_tunnels};

  set_sock_nonblocking(client_fd);
  const int one = 1;
  setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
  enlarge_socket_buffers(client_fd);

  // Resolve custom domain prefix if this tunnel arrived on a verified embedder custom domain.
  bool matched_custom_domain = false;
  if (auth != nullptr && !incoming.request_host.empty() && incoming.request_host != primary_host) {
    const std::optional<store::EmbedderIdentity> custom_owner = auth->lookup_custom_domain(incoming.request_host);
    if (custom_owner) {
      matched_custom_domain = true;
      if (!custom_owner->custom_domain.active()) {
        write_http_error(client_fd, 403, "CUSTOM_DOMAIN_UNVERIFIED", "Custom domain is not verified.");
        return;
      }
      const auto q = incoming.target.find('?');
      const std::string_view path =
          q == std::string_view::npos ? std::string_view(incoming.target) : std::string_view(incoming.target).substr(0, q);
      const store::CustomDomain& cd = custom_owner->custom_domain;
      if (!cd.prefix.empty() && path_has_prefix_segment(path, cd.prefix)) {
        incoming.target.erase(0, cd.prefix.size());
        if (incoming.target.empty() || incoming.target.front() == '?') {
          incoming.target.insert(incoming.target.begin(), '/');
        }
      }
    }
  }

  proxy::Request auth_req;
  auth_req.method = std::move(incoming.method);
  auth_req.target = std::move(incoming.target);
  auth_req.headers = std::move(incoming.headers);
  auth_req.public_origin = incoming.effective_origin.empty() ? public_origin : incoming.effective_origin;
  auth_req.client_ip = std::move(incoming.client_ip);
  auth_req.request_host = std::move(incoming.request_host);
  auth_req.primary_host =
      matched_custom_domain ? primary_host : (incoming.has_forwarded_host ? incoming.effective_host : primary_host);

  {
    std::string mux_token;
    if (proxy::parse_mux_request_target(auth_req.target, mux_token)) {
      serve_mux_connection(client_fd_raw, std::move(auth_req), std::move(initial_client_bytes), service, egress,
                           stop_flag);
      return;
    }
  }

  proxy::TunnelGrant grant = service.authorize_tunnel(auth_req);
  if (!grant.ok) {
    proxy::Headers extra;
    if (grant.error_status == 426) {
      extra.emplace_back("Upgrade", "websocket");
      extra.emplace_back("Connection", "Upgrade");
    } else if (grant.error_status == 405) {
      extra.emplace_back("Allow", "GET");
    }
    write_http_error(client_fd, grant.error_status, grant.error_code, grant.error_message, extra);
    return;
  }

  // Dial the upstream raw TCP stream (pinned validated public IPs + Milestone 3 egress pool).
  TunnelDialRequest dial_req;
  dial_req.target_host = grant.target_host;
  dial_req.target_port = grant.target_port;
  dial_req.connect_host = grant.connect_host;
  dial_req.connect_port = grant.connect_port;
  dial_req.resolved_addresses = grant.resolved_addresses;
  dial_req.session_key = grant.session_key;

  TunnelDialResult dialed = dial_tunnel_upstream(dial_req, egress);
  if (!dialed.stream) {
    write_http_error(client_fd, 502, "UPSTREAM_CONNECT_FAILED",
                     dialed.error.empty() ? "The upstream tunnel connection failed." : dialed.error);
    return;
  }

  std::string handshake =
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\n"
      "Connection: Upgrade\r\n"
      "Sec-WebSocket-Accept: " +
      grant.ws_accept + "\r\n";
  if (!grant.ws_protocol.empty()) {
    handshake += "Sec-WebSocket-Protocol: " + grant.ws_protocol + "\r\n";
  }
  handshake += "\r\n";
  if (!send_all_blocking_timeout(client_fd, handshake)) {
    return;
  }

  // Full-duplex raw ciphertext relay with live byte metering and budget enforcement.
  constexpr std::size_t k_max_buf = 1024 * 1024;
  constexpr std::int64_t k_flush_bytes = 8 * 1024 * 1024;
  constexpr auto k_flush_interval = std::chrono::milliseconds(250);
  constexpr auto k_idle_timeout = std::chrono::seconds(120);

  proxy::WsFrameDecoder decoder(1024 * 1024);
  std::string to_upstream;
  to_upstream.reserve(k_max_buf + 64);
  std::size_t to_upstream_off = 0;
  ByteQueue to_client(k_max_buf + 256);

  std::int64_t pending_up = 0;
  std::int64_t pending_down = 0;
  std::int64_t remaining_budget = grant.remaining_budget;
  bool client_eof = false;
  bool upstream_eof = false;
  bool upstream_write_closed = false;
  bool closing = false;
  auto last_flush = std::chrono::steady_clock::now();
  auto last_activity = last_flush;

  bool first_flush = true;
  auto flush_meter = [&](bool force) -> bool {
    if (!force && pending_up == 0 && pending_down == 0) {
      return grant.is_admin || remaining_budget > 0;
    }
    std::int64_t remaining_after = remaining_budget;
    const bool ok = grant.is_free_demo
        ? service.record_free_demo_tunnel_bytes(grant.embedder_id, pending_up, pending_down,
                                                first_flush ? 1 : 0, grant.is_admin, remaining_after)
        : service.record_tunnel_bytes(grant.user_id, grant.embedder_id, pending_up, pending_down,
                                      grant.is_admin, remaining_after);
    first_flush = false;
    pending_up = 0;
    pending_down = 0;
    last_flush = std::chrono::steady_clock::now();
    if (!grant.is_admin) remaining_budget = remaining_after;
    return ok;
  };

  auto begin_close = [&](std::uint16_t code, std::string_view reason) {
    if (closing) return;
    closing = true;
    to_client.append(proxy::encode_ws_close(code, reason));
  };

  std::vector<proxy::WsEvent> events;
  events.reserve(8);
  auto process_client_bytes = [&](std::string_view chunk) {
    if (chunk.empty() || closing) return;
    events.clear();
    decoder.feed(chunk, events);
    for (auto& ev : events) {
      if (closing) break;
      switch (ev.kind) {
        case proxy::WsEvent::Kind::Data: {
          if (ev.payload.empty()) break;
          if (!grant.is_admin) {
            const std::int64_t local_rem = remaining_budget - (pending_up + pending_down);
            if (local_rem <= 0) {
              flush_meter(true);
              begin_close(1008, "byte limit");
              break;
            }
            const std::int64_t pay_len = static_cast<std::int64_t>(ev.payload.size());
            if (pay_len >= local_rem) {
              to_upstream.append(ev.payload.data(), static_cast<std::size_t>(local_rem));
              pending_up += local_rem;
              flush_meter(true);
              begin_close(1008, "byte limit");
              break;
            }
          }
          to_upstream.append(ev.payload);
          pending_up += static_cast<std::int64_t>(ev.payload.size());
          break;
        }
        case proxy::WsEvent::Kind::Ping:
          to_client.append(proxy::encode_ws_frame(proxy::WsOpcode::Pong, ev.payload));
          break;
        case proxy::WsEvent::Kind::Pong:
          break;
        case proxy::WsEvent::Kind::Close:
          client_eof = true;
          begin_close(1000, "");
          break;
        case proxy::WsEvent::Kind::Error:
          client_eof = true;
          begin_close(ev.close_code, ev.payload);
          break;
      }
    }
  };

  if (!initial_client_bytes.empty()) {
    process_client_bytes(initial_client_bytes);
    initial_client_bytes.clear();
  }

  const Socket upstream_fd = static_cast<Socket>(dialed.stream->native_fd());

  enum class Pull { Data, Block, Done };
  auto pull_upstream = [&]() -> Pull {
    if (closing || upstream_eof || to_client.size() >= k_max_buf) return Pull::Done;
    const std::size_t room = k_max_buf - to_client.size();
    if (room <= 2) return Pull::Block;
    int budget_cap = -1;
    if (!grant.is_admin) {
      const std::int64_t local_rem = remaining_budget - (pending_up + pending_down);
      if (local_rem <= 0) {
        flush_meter(true);
        begin_close(1008, "byte limit");
        return Pull::Done;
      }
      budget_cap = static_cast<int>(std::min<std::int64_t>(local_rem, static_cast<std::int64_t>(k_max_buf)));
    }
    std::size_t max_payload = room - 2;
    if (max_payload > 125) {
      if (room < 4) {
        max_payload = 125;
      } else {
        max_payload = room - 4;
      }
    }
    if (max_payload > 65535) {
      if (room < 10) {
        max_payload = 65535;
      } else {
        max_payload = room - 10;
      }
    }
    if (budget_cap >= 0) {
      max_payload = std::min<std::size_t>(max_payload, static_cast<std::size_t>(budget_cap));
    }
    if (max_payload == 0) return Pull::Block;
    const std::size_t hdr = max_payload <= 125 ? 2 : (max_payload <= 65535 ? 4 : 10);
    char* slot = to_client.prepare_write(hdr + max_payload);
    if (slot == nullptr) return Pull::Block;
    const int n = dialed.stream->read_some(slot + hdr, static_cast<int>(max_payload));
    if (n > 0) {
      const std::size_t use_hdr =
          static_cast<std::size_t>(n) <= 125 ? 2 : (static_cast<std::size_t>(n) <= 65535 ? 4 : 10);
      if (use_hdr != hdr) {
        std::memmove(slot + use_hdr, slot + hdr, static_cast<std::size_t>(n));
      }
      const std::size_t wrote =
          proxy::write_unmasked_ws_header(slot, proxy::WsOpcode::Binary, static_cast<std::size_t>(n), true);
      to_client.commit_write(wrote + static_cast<std::size_t>(n));
      pending_down += n;
      last_activity = std::chrono::steady_clock::now();
      if (!grant.is_admin && (remaining_budget - (pending_up + pending_down)) <= 0) {
        flush_meter(true);
        begin_close(1008, "byte limit");
        return Pull::Done;
      }
      return Pull::Data;
    }
    if (n == -2) return Pull::Block;
    if (n == 0) {
      upstream_eof = true;
      begin_close(1000, "");
      return Pull::Done;
    }
    upstream_eof = true;
    begin_close(1011, "upstream error");
    return Pull::Done;
  };

  while (true) {
    // 1. Drain outbound writes to upstream TCP socket.
    while (to_upstream_off < to_upstream.size()) {
      const std::size_t rem = to_upstream.size() - to_upstream_off;
      const int n = dialed.stream->write_some(to_upstream.data() + to_upstream_off,
                                              static_cast<int>(std::min<std::size_t>(rem, k_max_buf)));
      if (n > 0) {
        to_upstream_off += static_cast<std::size_t>(n);
        last_activity = std::chrono::steady_clock::now();
        continue;
      }
      if (n == -2) break;
      upstream_eof = true;
      to_upstream.clear();
      to_upstream_off = 0;
      begin_close(1011, "upstream write error");
      break;
    }
    compact_buffer(to_upstream, to_upstream_off);
    if (client_eof && to_upstream.empty() && !upstream_write_closed) {
      dialed.stream->shutdown_write();
      upstream_write_closed = true;
    }

    // 2. Drain outbound WebSocket frames to client.
    while (!to_client.empty()) {
#ifdef _WIN32
      constexpr int k_flags = 0;
#else
      constexpr int k_flags = MSG_NOSIGNAL;
#endif
      const int n = ::send(client_fd, to_client.data(), static_cast<int>(to_client.size()), k_flags);
      if (n > 0) {
        to_client.consume(static_cast<std::size_t>(n));
        last_activity = std::chrono::steady_clock::now();
        continue;
      }
      if (n < 0) {
#ifndef _WIN32
        if (errno == EINTR) continue;
#endif
        if (sock_would_block()) break;
      }
      client_eof = true;
      closing = true;
      to_client.clear();
      break;
    }

    // 3. Periodic ledger flush and live budget check.
    const auto now = std::chrono::steady_clock::now();
    if (!closing && ((pending_up + pending_down >= k_flush_bytes) ||
                     ((pending_up > 0 || pending_down > 0) && (now - last_flush >= k_flush_interval)))) {
      if (!flush_meter(false)) {
        begin_close(1008, "byte limit");
      }
    }

    if (!closing && grant.using_trial && std::chrono::system_clock::now() >= grant.trial_expires_at) {
      flush_meter(true);
      begin_close(1008, "trial expired");
    }

    if (stop_flag.load(std::memory_order_acquire) && !closing) {
      begin_close(1001, "server shutting down");
    }

    if (closing && to_client.empty() && to_upstream.empty()) {
      break;
    }
    if (!closing && (now - last_activity >= k_idle_timeout)) {
      begin_close(1000, "idle timeout");
      continue;
    }

    // 4. Pull upstream bytes that are already buffered (kernel or an https peer) before polling.
    if (!closing && !upstream_eof && to_client.size() < k_max_buf) {
      const std::size_t before = to_client.size();
      for (;;) {
        if (closing || upstream_eof || to_client.size() >= k_max_buf) break;
        if (pull_upstream() != Pull::Data) break;
      }
      if (to_client.size() > before) continue;
    }

    // 5. Wait for socket readiness with poll()/WSAPoll().
    const bool want_client_read = !closing && !client_eof && (to_upstream.size() - to_upstream_off) < k_max_buf;
    const bool want_client_write = !to_client.empty();
    const bool want_up_read = !closing && !upstream_eof && to_client.size() < k_max_buf;
    const bool want_up_write = to_upstream_off < to_upstream.size();

    if (!want_client_read && !want_client_write && !want_up_read && !want_up_write) {
      break;
    }

#ifdef _WIN32
    WSAPOLLFD fds[2]{};
    fds[0].fd = client_fd;
    fds[0].events = static_cast<SHORT>((want_client_read ? POLLIN : 0) | (want_client_write ? POLLOUT : 0));
    fds[1].fd = upstream_fd;
    fds[1].events = static_cast<SHORT>((want_up_read ? POLLIN : 0) | (want_up_write ? POLLOUT : 0));
    const int ready = WSAPoll(fds, 2, 200);
    if (ready < 0) break;
    if (ready == 0) continue;
    const bool client_readable = (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    const bool up_readable = (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
#else
    pollfd fds[2]{};
    fds[0].fd = client_fd;
    fds[0].events = static_cast<short>((want_client_read ? POLLIN : 0) | (want_client_write ? POLLOUT : 0));
    fds[1].fd = upstream_fd;
    fds[1].events = static_cast<short>((want_up_read ? POLLIN : 0) | (want_up_write ? POLLOUT : 0));
    const int ready = ::poll(fds, 2, 200);
    if (ready < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (ready == 0) continue;
    const bool client_readable = (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    const bool up_readable = (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
#endif

    if (want_client_read && client_readable) {
      char buf[65536];
      for (;;) {
        if (closing || (to_upstream.size() - to_upstream_off) >= k_max_buf) break;
        const int n = ::recv(client_fd, buf, static_cast<int>(sizeof buf), 0);
        if (n > 0) {
          last_activity = std::chrono::steady_clock::now();
          process_client_bytes(std::string_view(buf, static_cast<std::size_t>(n)));
          continue;
        }
        if (n == 0) {
          client_eof = true;
          closing = true;
          break;
        }
#ifndef _WIN32
        if (errno == EINTR) continue;
#endif
        if (sock_would_block()) break;
        client_eof = true;
        closing = true;
        break;
      }
    }

    if (want_up_read && up_readable && !closing) {
      for (;;) {
        if (closing || upstream_eof || to_client.size() >= k_max_buf) break;
        if (pull_upstream() != Pull::Data) break;
      }
    }
  }

  // Final atomic debit of any remaining un-flushed ciphertext bytes before releasing the slot.
  flush_meter(true);
  dialed.stream->close();
}

}  // namespace wormhole::http
