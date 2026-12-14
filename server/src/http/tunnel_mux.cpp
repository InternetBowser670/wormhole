#include "tunnel_http.hpp"
#include "upstream.hpp"

#include "proxy/tunnel.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <semaphore>
#include <thread>
#include <string>
#include <string_view>
#include <utility>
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
#include <sys/eventfd.h>
#include <unistd.h>
#endif

namespace wormhole::http {
namespace {

#ifdef _WIN32
using Socket = SOCKET;
bool sock_would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
bool set_sock_nonblocking(Socket s) {
  u_long mode = 1;
  return ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
using Socket = int;
bool sock_would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
bool set_sock_nonblocking(Socket s) {
  const int flags = fcntl(s, F_GETFL, 0);
  if (flags < 0) return false;
  return fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

const char* http_reason(int status) {
  switch (status) {
    case 101: return "Switching Protocols";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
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
  void append(std::string_view bytes) {
    if (begin == end) begin = end = 0;
    if (end + bytes.size() > buf.size()) {
      const std::size_t keep = size();
      std::vector<char> bigger(std::max(buf.size() * 2, keep + bytes.size() + 64));
      if (keep > 0) std::memcpy(bigger.data(), data(), keep);
      buf.swap(bigger);
      begin = 0;
      end = keep;
    }
    if (!bytes.empty()) std::memcpy(buf.data() + end, bytes.data(), bytes.size());
    end += bytes.size();
  }
};

// Wake the relay when a connect finishes. WSAPoll only accepts sockets.
// The notification carries no state. The relay checks each job's ready flag.
class DialWake {
 public:
#ifdef _WIN32
  Socket fd = INVALID_SOCKET;
  DialWake() {
    fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == INVALID_SOCKET) return;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof addr;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0 ||
        ::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 || !set_sock_nonblocking(fd)) {
      closesocket(fd);
      fd = INVALID_SOCKET;
    }
  }
  ~DialWake() { if (valid()) closesocket(fd); }
  bool valid() const { return fd != INVALID_SOCKET; }
  void notify() const { ::send(fd, "x", 1, 0); }
  void drain() const {
    char byte;
    while (::recv(fd, &byte, 1, 0) > 0) {}
  }
#else
  int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  ~DialWake() { if (valid()) ::close(fd); }
  bool valid() const { return fd >= 0; }
  void notify() const {
    const std::uint64_t one = 1;
    while (::write(fd, &one, sizeof one) < 0 && errno == EINTR) {}
  }
  void drain() const {
    std::uint64_t count;
    while (::read(fd, &count, sizeof count) < 0 && errno == EINTR) {}
  }
#endif
};

// Bound concurrent connect threads across all mux sessions. A job owns its
// in-flight grant until completion, even if the client resets it mid-connect.
std::counting_semaphore<128> dial_slots(128);
struct PendingDial {
  std::uint32_t id;
  proxy::TunnelGrant grant;
  bool cancelled = false;
  bool client_closed = false;
  std::string early_data;
  TunnelDialResult result;
  std::atomic<bool> ready{false};
  std::jthread worker;  // Destroy first so the result and grant outlive the worker.
};

struct MuxUp {
  std::uint32_t id = 0;
  proxy::TunnelGrant grant;
  std::unique_ptr<RawTunnelStream> upstream;
  std::string to_up;
  std::size_t to_up_off = 0;
  std::string from_up;
  std::int64_t send_credit = proxy::k_mux_initial_window;
  std::int64_t recv_credit = proxy::k_mux_initial_window;
  std::int64_t pending_up = 0;
  std::int64_t pending_down = 0;
  bool up_eof = false;
  bool client_closed = false;
  bool reset = false;
  bool write_shutdown = false;
  bool request_counted = false;
  ~MuxUp() {
    if (upstream) upstream->close();
  }
};

void compact_front(std::string& buf, std::size_t& off) {
  if (off == 0) return;
  if (off >= buf.size()) {
    buf.clear();
    off = 0;
    return;
  }
  if (off >= 4096) {
    buf.erase(0, off);
    off = 0;
  }
}

}  // namespace

void serve_mux_connection(std::intptr_t client_fd_raw, proxy::Request request, std::string initial_client_bytes,
                          proxy::Service& service, EgressPool* egress, std::atomic<bool>& stop_flag) {
  const Socket client_fd = static_cast<Socket>(client_fd_raw);
  proxy::TunnelGrant session = service.authorize_mux(request);
  if (!session.ok) {
    proxy::Headers extra;
    if (session.error_status == 426) {
      extra.emplace_back("Upgrade", "websocket");
      extra.emplace_back("Connection", "Upgrade");
    } else if (session.error_status == 405) {
      extra.emplace_back("Allow", "GET");
    }
    write_http_error(client_fd, session.error_status, session.error_code, session.error_message, extra);
    return;
  }

  std::string handshake =
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ";
  handshake += session.ws_accept;
  handshake += "\r\n";
  if (!session.ws_protocol.empty()) {
    handshake += "Sec-WebSocket-Protocol: " + session.ws_protocol + "\r\n";
  }
  handshake += "\r\n";
  if (!send_all_blocking_timeout(client_fd, handshake)) return;

  constexpr std::size_t k_max_buf = 1024 * 1024;
  constexpr std::int64_t k_flush_bytes = 8 * 1024 * 1024;
  constexpr auto k_flush_interval = std::chrono::milliseconds(250);
  constexpr int k_max_streams = 64;

  DialWake wake;
  std::vector<std::unique_ptr<PendingDial>> dialing;
  std::vector<std::unique_ptr<MuxUp>> streams;
  std::size_t rr = 0;
  ByteQueue to_client(65536);
  proxy::WsFrameDecoder decoder(1024 * 1024);
  std::vector<proxy::WsEvent> events;
  bool client_eof = false;
  bool closing = false;
  bool budget_dead = false;
  bool socket_error = false;
  std::int64_t remaining_budget = session.remaining_budget;
  auto last_flush = std::chrono::steady_clock::now();
  auto last_activity = last_flush;
  auto idle_since = last_flush;
  auto queue_record = [&](proxy::MuxType type, std::uint32_t id, std::string_view payload) {
    to_client.append(proxy::encode_ws_frame(proxy::WsOpcode::Binary, proxy::encode_mux_record(type, id, payload)));
  };
  auto queue_open_err = [&](std::uint32_t id, int status, std::string_view reason) {
    std::string payload;
    payload.push_back(static_cast<char>((status >> 8) & 0xff));
    payload.push_back(static_cast<char>(status & 0xff));
    payload.append(reason.substr(0, std::min<std::size_t>(reason.size(), 180)));
    queue_record(proxy::MuxType::OpenErr, id, payload);
  };
  auto queue_reset = [&](MuxUp& s, std::uint16_t code, std::string_view reason) {
    if (s.reset) return;
    s.reset = true;
    s.to_up.clear();
    s.to_up_off = 0;
    s.from_up.clear();
    std::string payload;
    payload.push_back(static_cast<char>((code >> 8) & 0xff));
    payload.push_back(static_cast<char>(code & 0xff));
    payload.append(reason.substr(0, std::min<std::size_t>(reason.size(), 180)));
    queue_record(proxy::MuxType::Reset, s.id, payload);
  };

  std::int64_t orphan_up = 0;
  std::int64_t orphan_down = 0;
  std::int64_t orphan_reqs = 0;
  auto flush_meter = [&](bool force) -> bool {
    std::int64_t up = orphan_up;
    std::int64_t down = orphan_down;
    std::int64_t reqs = orphan_reqs;
    orphan_up = 0;
    orphan_down = 0;
    orphan_reqs = 0;
    for (auto& s : streams) {
      if (!s) continue;
      up += s->pending_up;
      down += s->pending_down;
      s->pending_up = 0;
      s->pending_down = 0;
      if (!s->request_counted) {
        s->request_counted = true;
        reqs += 1;
      }
    }
    if (!force && up == 0 && down == 0 && reqs == 0) return session.is_admin || remaining_budget > 0;
    std::int64_t remaining_after = remaining_budget;
    const bool ok = session.is_free_demo
                        ? service.record_free_demo_tunnel_bytes(session.embedder_id, up, down, reqs, session.is_admin,
                                                                remaining_after)
                        : service.record_tunnel_bytes(session.user_id, session.embedder_id, up, down, session.is_admin,
                                                      remaining_after);
    last_flush = std::chrono::steady_clock::now();
    if (!session.is_admin) remaining_budget = remaining_after;
    return ok;
  };

  auto kill_budget = [&]() {
    if (budget_dead) return;
    budget_dead = true;
    flush_meter(true);
    for (auto& s : streams) {
      if (s) queue_reset(*s, 1008, "byte limit");
    }
  };

  auto find_stream = [&](std::uint32_t id) -> MuxUp* {
    for (auto& s : streams) {
      if (s && s->id == id) return s.get();
    }
    return nullptr;
  };

  auto find_dial = [&](std::uint32_t id) -> PendingDial* {
    for (auto& job : dialing) {
      if (job->id == id) return job.get();
    }
    return nullptr;
  };

  auto open_stream = [&](std::uint32_t id, std::string_view payload) {
    if (id == 0 || socket_error) return;
    std::string host;
    int port = 0;
    if (!proxy::parse_mux_open_payload(payload, host, port)) {
      queue_open_err(id, 400, "bad target");
      return;
    }
    if (budget_dead) {
      queue_open_err(id, 403, "byte limit");
      return;
    }
    if (find_stream(id) || find_dial(id)) {
      queue_open_err(id, 409, "duplicate stream");
      return;
    }
    if (streams.size() + dialing.size() >= k_max_streams) {
      queue_open_err(id, 503, "busy");
      return;
    }
    proxy::TunnelGrant grant = service.authorize_mux_stream(session, std::move(host), port);
    if (!grant.ok) {
      queue_open_err(id, grant.error_status, grant.error_message);
      if (grant.error_code == "BYTE_LIMIT") budget_dead = true;
      return;
    }
    TunnelDialRequest dial_req;
    dial_req.target_host = grant.target_host;
    dial_req.target_port = grant.target_port;
    dial_req.connect_host = grant.connect_host;
    dial_req.connect_port = grant.connect_port;
    dial_req.resolved_addresses = grant.resolved_addresses;
    dial_req.session_key = grant.session_key;
    auto job = std::make_unique<PendingDial>();
    job->id = id;
    job->grant = std::move(grant);
    if (!wake.valid() || !dial_slots.try_acquire()) {
      queue_open_err(id, 503, "busy");
      return;
    }
    try {
      job->worker = std::jthread([ptr = job.get(), req = std::move(dial_req), egress, &wake] {
        try {
          ptr->result = dial_tunnel_upstream(req, egress);
        } catch (...) {
          // An empty result becomes a stream-local 502.
        }
        dial_slots.release();
        ptr->ready.store(true, std::memory_order_release);
        wake.notify();
      });
    } catch (const std::system_error&) {
      dial_slots.release();
      queue_open_err(id, 503, "busy");
      return;
    }
    dialing.push_back(std::move(job));
  };

  auto accept_data = [&](MuxUp* s, std::string_view payload) {
    if (!session.is_admin) {
      const std::int64_t local = remaining_budget - (s->pending_up + s->pending_down);
      if (local <= 0) {
        kill_budget();
        return;
      }
      if (static_cast<std::int64_t>(payload.size()) >= local) {
        s->to_up.append(payload.data(), static_cast<std::size_t>(local));
        s->pending_up += local;
        s->recv_credit -= local;
        kill_budget();
        return;
      }
    }
    s->to_up.append(payload);
    s->pending_up += static_cast<std::int64_t>(payload.size());
    s->recv_credit -= static_cast<std::int64_t>(payload.size());
  };

  auto finish_dial = [&](PendingDial& job) {
    if (closing || job.cancelled) {
      if (job.result.stream) ++orphan_reqs;
      return;
    }
    const auto id = job.id;
    if (budget_dead) {
      queue_open_err(id, 403, "byte limit");
      return;
    }
    auto& dialed = job.result;
    if (!dialed.stream) {
      queue_open_err(id, 502, dialed.error.empty() ? "upstream connect failed" : dialed.error);
      return;
    }
    set_sock_nonblocking(static_cast<Socket>(dialed.stream->native_fd()));
    const int one = 1;
    setsockopt(static_cast<Socket>(dialed.stream->native_fd()), IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&one), sizeof one);
    auto up = std::make_unique<MuxUp>();
    up->id = id;
    up->client_closed = job.client_closed;
    up->grant = std::move(job.grant);
    up->upstream = std::move(dialed.stream);
    streams.push_back(std::move(up));
    queue_record(proxy::MuxType::OpenOk, id, {});
    if (!job.early_data.empty()) accept_data(streams.back().get(), job.early_data);
    last_activity = std::chrono::steady_clock::now();
  };

  auto on_record = [&](proxy::MuxRecord rec) {
    if (socket_error || closing) return;
    if (rec.stream_id == 0 || rec.type == proxy::MuxType::OpenOk) {
      socket_error = true;
      return;
    }
    if (rec.type == proxy::MuxType::Open) {
      open_stream(rec.stream_id, rec.payload);
      return;
    }
    MuxUp* s = find_stream(rec.stream_id);
    if (!s) {
      if (auto* job = find_dial(rec.stream_id); job && !job->cancelled) {
        // Preserve pipelined writes and half-close, but never bill a failed dial.
        if (rec.type == proxy::MuxType::Reset) {
          job->cancelled = true;
        } else if (rec.type == proxy::MuxType::Close) {
          job->client_closed = true;
        } else if (rec.type == proxy::MuxType::Data && !job->client_closed) {
          if (rec.payload.size() > proxy::k_mux_max_data ||
              job->early_data.size() + rec.payload.size() > proxy::k_mux_initial_window) {
            job->cancelled = true;
            queue_open_err(rec.stream_id, 400, "credit");
          } else {
            job->early_data.append(rec.payload);
          }
        }
      }
      return;
    }
    if (s->reset) return;
    switch (rec.type) {
      case proxy::MuxType::Data: {
        if (s->client_closed) break;
        if (rec.payload.size() > proxy::k_mux_max_data ||
            static_cast<std::int64_t>(rec.payload.size()) > s->recv_credit) {
          queue_reset(*s, 1002, "credit");
          break;
        }
        accept_data(s, rec.payload);
        break;
      }
      case proxy::MuxType::Window: {
        std::uint32_t credit = 0;
        if (!proxy::parse_mux_window(rec.payload, credit)) {
          socket_error = true;
          break;
        }
        const std::int64_t room = static_cast<std::int64_t>(proxy::k_mux_initial_window) - s->send_credit;
        if (room <= 0) break;
        s->send_credit += std::min<std::int64_t>(room, credit);
        break;
      }
      case proxy::MuxType::Close:
        s->client_closed = true;
        break;
      case proxy::MuxType::Reset:
        s->reset = true;
        s->to_up.clear();
        s->to_up_off = 0;
        s->from_up.clear();
        break;
      default:
        socket_error = true;
        break;
    }
  };

  auto process_client = [&](std::string_view chunk) {
    if (chunk.empty() || closing || socket_error) return;
    events.clear();
    decoder.feed(chunk, events);
    for (auto& ev : events) {
      if (socket_error || closing) break;
      if (ev.kind == proxy::WsEvent::Kind::Data) {
        proxy::MuxRecord rec;
        if (!proxy::decode_mux_record(ev.payload, rec)) {
          socket_error = true;
          break;
        }
        on_record(std::move(rec));
      } else if (ev.kind == proxy::WsEvent::Kind::Ping) {
        to_client.append(proxy::encode_ws_frame(proxy::WsOpcode::Pong, ev.payload));
      } else if (ev.kind == proxy::WsEvent::Kind::Close) {
        client_eof = true;
        closing = true;
      } else if (ev.kind == proxy::WsEvent::Kind::Error) {
        client_eof = true;
        socket_error = true;
        to_client.append(proxy::encode_ws_close(ev.close_code, ev.payload));
        closing = true;
      }
    }
  };

  if (!initial_client_bytes.empty()) process_client(initial_client_bytes);

  auto begin_socket_close = [&](std::uint16_t code, std::string_view reason) {
    if (closing) return;
    closing = true;
    to_client.append(proxy::encode_ws_close(code, reason));
  };

  while (true) {
    std::erase_if(dialing, [&](auto& job) {
      if (!job->ready.load(std::memory_order_acquire)) return false;
      finish_dial(*job);
      return true;
    });
    for (auto& s : streams) {
      if (!s || s->reset || s->up_eof) continue;
      while (s->to_up_off < s->to_up.size()) {
        const std::size_t rem = s->to_up.size() - s->to_up_off;
        const int n = s->upstream->write_some(s->to_up.data() + s->to_up_off,
                                              static_cast<int>(std::min<std::size_t>(rem, 65536)));
        if (n > 0) {
          s->to_up_off += static_cast<std::size_t>(n);
          std::string payload;
          payload.push_back(static_cast<char>((static_cast<unsigned>(n) >> 24) & 0xff));
          payload.push_back(static_cast<char>((static_cast<unsigned>(n) >> 16) & 0xff));
          payload.push_back(static_cast<char>((static_cast<unsigned>(n) >> 8) & 0xff));
          payload.push_back(static_cast<char>(static_cast<unsigned>(n) & 0xff));
          queue_record(proxy::MuxType::Window, s->id, payload);
          s->recv_credit += n;
          if (s->recv_credit > proxy::k_mux_initial_window) s->recv_credit = proxy::k_mux_initial_window;
          last_activity = std::chrono::steady_clock::now();
          continue;
        }
        if (n == -2) break;
        queue_reset(*s, 1011, "upstream write error");
        break;
      }
      compact_front(s->to_up, s->to_up_off);
      if (s->client_closed && s->to_up_off >= s->to_up.size() && !s->write_shutdown) {
        s->upstream->shutdown_write();
        s->write_shutdown = true;
      }
    }

    if (!streams.empty()) {
      const std::size_t nstreams = streams.size();
      for (int sweep = 0; sweep < 8 && to_client.size() < k_max_buf; ++sweep) {
        bool sent = false;
        for (std::size_t i = 0; i < nstreams; ++i) {
          MuxUp* s = streams[(rr + i) % nstreams].get();
          if (s == nullptr || s->reset || s->from_up.empty() || s->send_credit <= 0) continue;
          const std::size_t n = std::min<std::size_t>(
              s->from_up.size(), std::min<std::size_t>(proxy::k_mux_max_data, static_cast<std::size_t>(s->send_credit)));
          if (n == 0) continue;
          queue_record(proxy::MuxType::Data, s->id, std::string_view(s->from_up.data(), n));
          s->from_up.erase(0, n);
          s->send_credit -= static_cast<std::int64_t>(n);
          sent = true;
        }
        rr = nstreams == 0 ? 0 : (rr + 1) % nstreams;
        if (!sent) break;
      }
    }

    for (auto& s : streams) {
      if (!s) continue;
      if (!s->reset && s->up_eof && s->from_up.empty() && s->to_up_off >= s->to_up.size()) {
        queue_record(proxy::MuxType::Close, s->id, {});
        s->reset = true;
      }
      if (!s->reset) continue;
      orphan_up += s->pending_up;
      orphan_down += s->pending_down;
      s->pending_up = 0;
      s->pending_down = 0;
      if (!s->request_counted) {
        s->request_counted = true;
        orphan_reqs += 1;
      }
    }
    streams.erase(std::remove_if(streams.begin(), streams.end(),
                                 [](const std::unique_ptr<MuxUp>& s) { return !s || s->reset; }),
                  streams.end());
    if (streams.empty() && dialing.empty()) {
      if (idle_since.time_since_epoch().count() == 0) idle_since = std::chrono::steady_clock::now();
    } else {
      idle_since = std::chrono::steady_clock::time_point{};
    }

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
#ifndef _WIN32
      if (n < 0 && errno == EINTR) continue;
#endif
      if (n < 0 && sock_would_block()) break;
      client_eof = true;
      closing = true;
      to_client.clear();
      break;
    }

    const auto now = std::chrono::steady_clock::now();
    std::int64_t pending = 0;
    for (const auto& s : streams) {
      if (s) pending += s->pending_up + s->pending_down;
    }
    const std::int64_t owed = pending + orphan_up + orphan_down;
    if (!closing && (owed >= k_flush_bytes || ((owed > 0 || orphan_reqs > 0) && now - last_flush >= k_flush_interval))) {
      if (!flush_meter(false)) kill_budget();
    }
    if (!closing && session.using_trial && std::chrono::system_clock::now() >= session.trial_expires_at) {
      flush_meter(true);
      kill_budget();
    }
    if (stop_flag.load(std::memory_order_acquire) && !closing) begin_socket_close(1001, "server shutting down");
    if (socket_error && !closing) begin_socket_close(1002, "protocol error");
    if (streams.empty() && idle_since.time_since_epoch().count() != 0 &&
        now - idle_since >= std::chrono::seconds(proxy::k_mux_idle_seconds) && !closing) {
      begin_socket_close(1000, "idle");
    }
    if (!closing && now - last_activity >= std::chrono::seconds(120)) begin_socket_close(1000, "idle timeout");
    if (closing && to_client.empty()) break;

    std::vector<Socket> fds_raw;
    std::vector<short> events_raw;
    fds_raw.push_back(client_fd);
    const bool want_client_read = !closing && !client_eof;
    const bool want_client_write = !to_client.empty();
    events_raw.push_back(static_cast<short>((want_client_read ? POLLIN : 0) | (want_client_write ? POLLOUT : 0)));
    std::vector<MuxUp*> polled;
    for (auto& s : streams) {
      if (!s || s->reset || !s->upstream) continue;
      short ev = 0;
      const bool want_read = !s->up_eof && s->from_up.size() < static_cast<std::size_t>(std::max<std::int64_t>(s->send_credit, 0));
      const bool want_write = s->to_up_off < s->to_up.size();
      if (want_read) ev = static_cast<short>(ev | POLLIN);
      if (want_write) ev = static_cast<short>(ev | POLLOUT);
      if (ev == 0) continue;
      fds_raw.push_back(static_cast<Socket>(s->upstream->native_fd()));
      events_raw.push_back(ev);
      polled.push_back(s.get());
    }
    const auto wake_index = fds_raw.size();
    if (!dialing.empty()) {
      fds_raw.push_back(wake.fd);
      events_raw.push_back(POLLIN);
    }
    if (!want_client_read && !want_client_write && polled.empty()) {
      if (closing) break;
    }

#ifdef _WIN32
    std::vector<WSAPOLLFD> pfds(fds_raw.size());
    for (std::size_t i = 0; i < fds_raw.size(); ++i) {
      pfds[i].fd = fds_raw[i];
      pfds[i].events = events_raw[i];
      pfds[i].revents = 0;
    }
    const int ready = WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), 200);
    if (ready < 0) break;
    if (ready == 0) continue;
    const auto revents_at = [&](std::size_t i) { return pfds[i].revents; };
#else
    std::vector<pollfd> pfds(fds_raw.size());
    for (std::size_t i = 0; i < fds_raw.size(); ++i) {
      pfds[i].fd = fds_raw[i];
      pfds[i].events = events_raw[i];
      pfds[i].revents = 0;
    }
    const int ready = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 200);
    if (ready < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (ready == 0) continue;
    const auto revents_at = [&](std::size_t i) { return pfds[i].revents; };
#endif

    if (wake_index < pfds.size() && (revents_at(wake_index) & POLLIN)) wake.drain();
    if (want_client_read && (revents_at(0) & (POLLIN | POLLHUP | POLLERR)) != 0) {
      char buf[65536];
      for (;;) {
        const int n = ::recv(client_fd, buf, static_cast<int>(sizeof buf), 0);
        if (n > 0) {
          last_activity = std::chrono::steady_clock::now();
          process_client(std::string_view(buf, static_cast<std::size_t>(n)));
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

    for (std::size_t i = 0; i < polled.size(); ++i) {
      MuxUp* s = polled[i];
      if ((revents_at(i + 1) & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
      if (s->up_eof || s->reset) continue;
      const std::int64_t room_credit = s->send_credit - static_cast<std::int64_t>(s->from_up.size());
      if (room_credit <= 0) continue;
      int cap = static_cast<int>(std::min<std::int64_t>(room_credit, proxy::k_mux_max_data));
      if (!session.is_admin) {
        const std::int64_t local = remaining_budget;
        if (local <= 0) {
          kill_budget();
          break;
        }
        cap = static_cast<int>(std::min<std::int64_t>(cap, local));
      }
      if (cap <= 0) continue;
      std::string chunk(static_cast<std::size_t>(cap), '\0');
      const int n = s->upstream->read_some(chunk.data(), cap);
      if (n > 0) {
        chunk.resize(static_cast<std::size_t>(n));
        s->from_up.append(chunk);
        s->pending_down += n;
        last_activity = std::chrono::steady_clock::now();
        if (!session.is_admin && remaining_budget - s->pending_down <= 0) kill_budget();
      } else if (n == 0) {
        s->up_eof = true;
      } else if (n != -2) {
        queue_reset(*s, 1011, "upstream read error");
      }
    }
  }

  flush_meter(true);
  streams.clear();
  // Successful opens still consume a free-demo request if the socket went
  // away during the handshake. Never publish a late result to the client.
  for (auto& job : dialing) {
    job->worker.join();
    if (job->result.stream) ++orphan_reqs;
  }
  if (session.is_free_demo && orphan_reqs > 0) flush_meter(true);
}

}  // namespace wormhole::http
