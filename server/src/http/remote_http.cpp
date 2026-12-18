#include "remote_http.hpp"

#include "proxy/custom_domain.hpp"
#include "proxy/remote_browser.hpp"
#include "proxy/tunnel.hpp"
#include "remote_egress_proxy.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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

// Client->server RFC 6455 frame decoder supporting both Text (JSON commands) and Binary frames.
struct ClientWsEvent {
  enum class Kind { Text, Binary, Ping, Pong, Close, Error };
  Kind kind = Kind::Text;
  std::string payload;
  std::uint16_t close_code = 1000;
};

class ClientWsDecoder {
 public:
  explicit ClientWsDecoder(std::size_t max_msg_bytes = 2 * 1024 * 1024) : max_msg_bytes_(max_msg_bytes) {}

  void feed(std::string_view chunk, std::vector<ClientWsEvent>& out) {
    if (failed_) return;
    if (!chunk.empty()) {
      if (buf_off_ >= buf_.size()) {
        buf_.clear();
        buf_off_ = 0;
      }
      buf_.append(chunk);
    }

    std::size_t consumed = buf_off_;
    while (buf_.size() - consumed >= 2) {
      const unsigned char b0 = static_cast<unsigned char>(buf_[consumed]);
      const unsigned char b1 = static_cast<unsigned char>(buf_[consumed + 1]);
      const bool fin = (b0 & 0x80u) != 0;
      const unsigned char rsv = b0 & 0x70u;
      const unsigned char opcode = b0 & 0x0fu;
      const bool masked = (b1 & 0x80u) != 0;
      std::uint64_t plen = b1 & 0x7fu;

      if (rsv != 0 || !masked) {
        failed_ = true;
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "protocol error", 1002});
        break;
      }

      std::size_t hdr_len = 2;
      if (plen == 126) {
        if (buf_.size() - consumed < 4) break;
        plen = (static_cast<std::uint64_t>(static_cast<unsigned char>(buf_[consumed + 2])) << 8) |
               static_cast<std::uint64_t>(static_cast<unsigned char>(buf_[consumed + 3]));
        hdr_len = 4;
      } else if (plen == 127) {
        if (buf_.size() - consumed < 10) break;
        plen = 0;
        for (int i = 0; i < 8; ++i) {
          plen = (plen << 8) | static_cast<unsigned char>(buf_[consumed + 2 + i]);
        }
        if ((plen & (1ull << 63)) != 0) {
          failed_ = true;
          out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "invalid frame length", 1002});
          break;
        }
        hdr_len = 10;
      }

      const bool is_control = (opcode & 0x08u) != 0;
      if (is_control && (!fin || plen > 125)) {
        failed_ = true;
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "invalid control frame", 1002});
        break;
      }
      if (plen > max_msg_bytes_) {
        failed_ = true;
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "frame too large", 1009});
        break;
      }
      const std::size_t total = hdr_len + 4 + static_cast<std::size_t>(plen);
      if (buf_.size() - consumed < total) break;

      const unsigned char* mask = reinterpret_cast<const unsigned char*>(buf_.data() + consumed + hdr_len);
      const std::size_t data_off = consumed + hdr_len + 4;
      std::string payload(static_cast<std::size_t>(plen), '\0');
      for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(static_cast<unsigned char>(buf_[data_off + i]) ^ mask[i & 3u]);
      }
      consumed += total;

      if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Text) ||
          opcode == static_cast<unsigned char>(proxy::WsOpcode::Binary)) {
        if (in_msg_) {
          failed_ = true;
          out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "unexpected opcode", 1002});
          break;
        }
        msg_binary_ = (opcode == static_cast<unsigned char>(proxy::WsOpcode::Binary));
        msg_buf_ = std::move(payload);
        if (fin) {
          out.push_back(ClientWsEvent{msg_binary_ ? ClientWsEvent::Kind::Binary : ClientWsEvent::Kind::Text,
                                      std::move(msg_buf_), 0});
          msg_buf_.clear();
        } else {
          in_msg_ = true;
        }
      } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Continuation)) {
        if (!in_msg_ || msg_buf_.size() + payload.size() > max_msg_bytes_) {
          failed_ = true;
          out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "invalid continuation", 1002});
          break;
        }
        msg_buf_.append(payload);
        if (fin) {
          in_msg_ = false;
          out.push_back(ClientWsEvent{msg_binary_ ? ClientWsEvent::Kind::Binary : ClientWsEvent::Kind::Text,
                                      std::move(msg_buf_), 0});
          msg_buf_.clear();
        }
      } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Ping)) {
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Ping, std::move(payload), 0});
      } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Pong)) {
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Pong, std::move(payload), 0});
      } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Close)) {
        std::uint16_t code = 1000;
        std::string reason;
        if (payload.size() == 1) {
          failed_ = true;
          out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "invalid close", 1002});
          break;
        }
        if (payload.size() >= 2) {
          code = static_cast<std::uint16_t>((static_cast<unsigned char>(payload[0]) << 8) |
                                            static_cast<unsigned char>(payload[1]));
          reason = payload.substr(2);
        }
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Close, std::move(reason), code});
      } else {
        failed_ = true;
        out.push_back(ClientWsEvent{ClientWsEvent::Kind::Error, "unsupported opcode", 1002});
        break;
      }
    }

    buf_off_ = consumed;
    if (buf_off_ >= buf_.size()) {
      buf_.clear();
      buf_off_ = 0;
    } else if (buf_off_ >= 32768) {
      buf_.erase(0, buf_off_);
      buf_off_ = 0;
    }
  }

 private:
  std::size_t max_msg_bytes_;
  std::string buf_;
  std::size_t buf_off_ = 0;
  bool in_msg_ = false;
  bool msg_binary_ = false;
  std::string msg_buf_;
  bool failed_ = false;
};

bool is_http_or_https_url(std::string_view url) {
  if (url.size() > 8192) return false;
  auto starts_ci = [&](std::string_view p) {
    return url.size() >= p.size() && ascii_iequal(url.substr(0, p.size()), p);
  };
  return starts_ci("http://") || starts_ci("https://");
}

std::string serialize_string_array(const std::vector<std::string>& items) {
  std::string out = "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) out.push_back(',');
    out += js_quote(items[i]);
  }
  out.push_back(']');
  return out;
}

std::string serialize_remote_cookies(const std::vector<proxy::RemoteCookie>& cookies) {
  std::string out = "[";
  for (std::size_t i = 0; i < cookies.size(); ++i) {
    if (i > 0) out.push_back(',');
    const auto& c = cookies[i];
    out += "{\"name\":";
    out += js_quote(c.name);
    out += ",\"value\":";
    out += js_quote(c.value);
    out += ",\"domain\":";
    out += js_quote(c.domain);
    out += ",\"path\":";
    out += js_quote(c.path.empty() ? "/" : c.path);
    out += ",\"secure\":";
    out += (c.secure ? "true" : "false");
    out += ",\"httpOnly\":";
    out += (c.http_only ? "true" : "false");
    out += ",\"sameSite\":";
    out += js_quote(c.same_site);
    out += ",\"expires\":";
    out += std::to_string(c.expires_epoch_s);
    out.push_back('}');
  }
  out.push_back(']');
  return out;
}

std::string serialize_cdp_cookie_params(const std::vector<proxy::RemoteCookie>& cookies) {
  std::string out = "[";
  bool first = true;
  for (const auto& c : cookies) {
    if (c.name.empty() || c.domain.empty()) continue;
    if (!first) out.push_back(',');
    first = false;
    out += "{\"name\":";
    out += js_quote(c.name);
    out += ",\"value\":";
    out += js_quote(c.value);
    out += ",\"domain\":";
    out += js_quote(c.domain);
    out += ",\"path\":";
    out += js_quote(c.path.empty() ? "/" : c.path);
    out += ",\"secure\":";
    out += (c.secure ? "true" : "false");
    out += ",\"httpOnly\":";
    out += (c.http_only ? "true" : "false");
    if (c.same_site == "Strict" || c.same_site == "Lax" || c.same_site == "None") {
      out += ",\"sameSite\":";
      out += js_quote(c.same_site);
    }
    if (c.expires_epoch_s > 0) {
      out += ",\"expires\":";
      out += std::to_string(c.expires_epoch_s);
    }
    out.push_back('}');
  }
  out.push_back(']');
  return out;
}

std::vector<proxy::RemoteCookie> parse_cookies_from_json(const RemoteJson* arr_node) {
  std::vector<proxy::RemoteCookie> raw;
  if (arr_node == nullptr || arr_node->type != RemoteJson::Type::Array) return raw;
  for (const RemoteJson& item : arr_node->array) {
    if (item.type != RemoteJson::Type::Object) continue;
    proxy::RemoteCookie c;
    c.name = item.str("name");
    c.value = item.str("value");
    c.domain = item.str("domain");
    c.path = item.str("path", "/");
    c.secure = item.as_bool("secure", false);
    c.http_only = item.as_bool("httpOnly", false);
    c.same_site = item.str("sameSite");
    c.expires_epoch_s = item.as_i64("expires", 0);
    if (!c.name.empty()) raw.push_back(std::move(c));
  }
  return raw;
}

std::int64_t current_epoch_seconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string build_cdp_request(std::int64_t id, std::string_view method, std::string_view params_json,
                              std::string_view session_id) {
  std::string out = "{\"id\":";
  out += std::to_string(id);
  out += ",\"method\":";
  out += js_quote(method);
  out += ",\"params\":";
  out += params_json.empty() ? "{}" : params_json;
  if (!session_id.empty()) {
    out += ",\"sessionId\":";
    out += js_quote(session_id);
  }
  out.push_back('}');
  return out;
}

}  // namespace

bool is_remote_ws_path(std::string_view target, AuthContext* auth, std::string_view request_host,
                       std::string_view primary_host) {
  const auto q = target.find('?');
  const std::string_view path = q == std::string_view::npos ? target : target.substr(0, q);
  std::string token;
  if (proxy::parse_remote_ws_target(path, token)) return true;
  if (auth == nullptr || request_host.empty() || request_host == primary_host) return false;
  if (path.find("/r/") == std::string_view::npos) return false;
  const std::optional<store::EmbedderIdentity> owner = auth->lookup_custom_domain(request_host);
  if (owner && owner->custom_domain.active() && !owner->custom_domain.prefix.empty() &&
      path_has_prefix_segment(path, owner->custom_domain.prefix)) {
    const std::string_view stripped = path.substr(owner->custom_domain.prefix.size());
    if (proxy::parse_remote_ws_target(stripped, token)) return true;
  }
  return false;
}

HttpResponse handle_remote_capabilities(const Incoming& incoming, proxy::Service& service,
                                        const RemoteChromiumManager& manager, std::string_view custom_prefix,
                                        std::string_view primary_host, bool head) {
  HttpResponse res;
  res.content_type = "application/json; charset=utf-8";
  res.headers.emplace_back("Cache-Control", "no-store");
  res.head_only = head;

  if (!head && incoming.method != "GET") {
    res.status = 405;
    res.headers.emplace_back("Allow", "GET, HEAD");
    res.body = "{\"error\":\"method not allowed\",\"code\":\"METHOD_NOT_ALLOWED\",\"status\":405}\n";
    res.head_only = false;
    return res;
  }

  std::string token;
  if (!proxy::parse_remote_capabilities_target(incoming.target, token)) {
    res.status = 400;
    res.body = "{\"error\":\"bad target\",\"code\":\"BAD_TARGET\",\"status\":400}\n";
    return res;
  }

  proxy::Request auth_req;
  auth_req.method = head ? "GET" : incoming.method;
  auth_req.target = incoming.target;
  auth_req.headers = incoming.headers;
  auth_req.public_origin = incoming.effective_origin;
  auth_req.client_ip = incoming.client_ip;
  auth_req.request_host = incoming.request_host;
  auth_req.primary_host = primary_host.empty() ? incoming.effective_host : std::string(primary_host);

  proxy::TunnelGrant grant;
  if (!service.authorize_remote_browser(auth_req, token, false, grant)) {
    res.status = grant.error_status > 0 ? grant.error_status : 403;
    res.body = "{\"error\":" + js_quote(grant.error_message) + ",\"code\":" + js_quote(grant.error_code) +
               ",\"status\":" + std::to_string(res.status) + "}\n";
    return res;
  }

  const RemoteChromiumOptions& opts = manager.options();
  const bool enabled = opts.enabled && manager.is_available();

  const auto q = incoming.target.find('?');
  const std::string_view path_only =
      q == std::string_view::npos ? std::string_view(incoming.target) : std::string_view(incoming.target).substr(0, q);
  constexpr std::string_view k_cap_suffix = "/capabilities";
  std::string ws_path = std::string(custom_prefix);
  if (path_only.size() > k_cap_suffix.size()) {
    ws_path.append(path_only.substr(0, path_only.size() - k_cap_suffix.size()));
    ws_path.append("/ws");
  } else {
    ws_path.append("/r/");
    ws_path.append(token);
    ws_path.append("/ws");
  }

  res.status = 200;
  std::string body = "{\"enabled\":";
  body += (enabled ? "true" : "false");
  body += ",\"origins\":";
  body += serialize_string_array(enabled ? opts.origins : std::vector<std::string>{});
  body += ",\"stayOrigins\":";
  body += serialize_string_array(enabled ? opts.stay_origins : std::vector<std::string>{});
  body += ",\"wsPath\":";
  body += js_quote(ws_path);
  body += ",\"maxWidth\":";
  body += std::to_string(opts.max_width);
  body += ",\"maxHeight\":";
  body += std::to_string(opts.max_height);
  body += "}\n";
  res.body = std::move(body);
  return res;
}

void serve_remote_ws_connection(std::intptr_t client_fd_raw, Incoming incoming, std::string initial_client_bytes,
                                proxy::Service& service, AuthContext* auth, RemoteChromiumManager& manager,
                                std::string public_origin, std::string primary_host,
                                std::atomic<int>& active_tunnels, std::atomic<bool>& stop_flag) {
  const Socket client_fd = static_cast<Socket>(client_fd_raw);
  std::uint64_t slot_id = 0;
  ChromiumProcess chromium;
  RemoteEgressProxy egress_proxy;

  struct Cleanup {
    Socket fd;
    std::atomic<int>& counter;
    RemoteChromiumManager& mgr;
    std::uint64_t& slot;
    ChromiumProcess& proc;
    RemoteEgressProxy& egress;
    ~Cleanup() {
      proc.stop();
      egress.stop();
      mgr.release_slot(slot);
      close_sock(fd);
      counter.fetch_sub(1, std::memory_order_acq_rel);
    }
  } cleanup{client_fd, active_tunnels, manager, slot_id, chromium, egress_proxy};

  set_sock_nonblocking(client_fd);
  set_tcp_nodelay(client_fd);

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

  std::string token;
  if (!proxy::parse_remote_ws_target(incoming.target, token)) {
    write_http_error(client_fd, 400, "BAD_TARGET", "The remote browser URL must be /r/<token>/ws.");
    return;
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

  proxy::TunnelGrant grant;
  if (!service.authorize_remote_browser(auth_req, token, true, grant)) {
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

  const RemoteChromiumOptions& opts = manager.options();
  if (!opts.enabled || !manager.is_available()) {
    write_http_error(client_fd, 503, "REMOTE_DISABLED", "Remote Chromium is not enabled on this server.");
    return;
  }

  WakeSignal wake;
  if (!wake.init()) {
    write_http_error(client_fd, 503, "WAKE_ERROR", "Could not initialize session wakeup.");
    return;
  }

  slot_id = manager.try_acquire_slot([&wake]() { wake.notify(); });
  if (slot_id == 0) {
    write_http_error(client_fd, 503, "MAX_SESSIONS", "Remote Chromium session capacity reached.");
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

  std::atomic<bool> egress_budget_exhausted{false};
  RemoteEgressProxyConfig egress_cfg;
  egress_cfg.service = &service;
  egress_cfg.grant.embedder_id = grant.embedder_id;
  egress_cfg.grant.user_id = grant.user_id;
  egress_cfg.grant.session_key = grant.session_key;
  egress_cfg.grant.is_admin = grant.is_admin;
  egress_cfg.grant.is_free_demo = grant.is_free_demo;
  egress_cfg.grant.unrestricted = grant.unrestricted;
  egress_cfg.grant.using_trial = grant.using_trial;
  egress_cfg.grant.trial_expires_at = grant.trial_expires_at;
  egress_cfg.grant.remaining_budget = grant.remaining_budget;
  egress_cfg.grant.effective_origin = grant.effective_origin;
  egress_cfg.grant.dashboard_origin = grant.dashboard_origin;
  egress_cfg.grant.expected_host = grant.expected_host;
  egress_cfg.egress = opts.egress;
  egress_cfg.resolver = opts.resolver;
  egress_cfg.allow = opts.allow;
  egress_cfg.fixture_upstream = opts.fixture_upstream;
  egress_cfg.on_budget_exhausted = [&]() {
    egress_budget_exhausted.store(true, std::memory_order_release);
    wake.notify();
  };
  std::string egress_err;
  if (!egress_proxy.start(std::move(egress_cfg), egress_err)) {
    const std::string err_json = "{\"type\":\"error\",\"code\":\"EGRESS_FAILED\",\"message\":" +
                                 js_quote(egress_err) + "}";
    std::string out = proxy::encode_ws_frame(proxy::WsOpcode::Text, err_json);
    out += proxy::encode_ws_close(1011, "egress failed");
    send_all_blocking_timeout(client_fd, out);
    return;
  }

  CdpWsClient cdp;
  ClientWsDecoder decoder(2 * 1024 * 1024);
  std::vector<ClientWsEvent> client_events;
  std::vector<CdpWsClient::Message> cdp_messages;

  std::string to_client;
  std::size_t to_client_off = 0;
  bool client_eof = false;
  bool closing = false;
  bool initialized = false;
  bool cdp_ready = false;
  bool awaiting_target_create = false;
  bool awaiting_target_attach = false;
  std::string cdp_session_id;

  int vp_width = std::clamp(1280, 320, std::max(320, opts.max_width));
  int vp_height = std::clamp(720, 240, std::max(240, opts.max_height));
  double vp_dpr = 1.0;
  std::string return_mode = "auto";
  std::string init_url;
  std::vector<proxy::RemoteCookie> init_cookies;
  std::string current_url;
  std::string current_title;
  bool can_go_back = false;
  bool can_go_forward = false;
  bool pending_nav_emit = false;
  int pending_nav_step = 0;  // -1 back, +1 forward
  bool handoff_emitted = false;
  bool handoff_pending = false;
  std::string handoff_url;

  std::int64_t next_rpc_id = 1;
  std::unordered_map<std::int64_t, std::string> rpc_methods;
  const int target_fps = std::clamp(opts.fps, 1, 60);
  const auto frame_interval = std::chrono::microseconds(1000000 / target_fps);
  constexpr std::uint32_t k_max_unacked_client_frames = 6;
  constexpr std::size_t k_max_client_write_queue_bytes = 512 * 1024;
  std::uint32_t next_frame_id = 1;
  std::uint32_t last_sent_frame_id = 0;
  std::uint32_t last_acked_frame_id = 0;
  struct PendingScreencastFrame {
    bool active = false;
    std::string b64_data;
    std::int64_t cdp_sid = 0;
    std::uint16_t width = 0;
    std::uint16_t height = 0;
  };
  PendingScreencastFrame pending_frame;
  std::chrono::steady_clock::time_point next_frame_at{};
  bool pending_init_navigate = false;

  std::int64_t pending_ws_bytes = 0;
  std::int64_t remaining_budget = grant.remaining_budget;
  auto last_flush = std::chrono::steady_clock::now();
  auto last_activity = last_flush;
  const auto idle_timeout = std::chrono::seconds(std::max(10, opts.idle_seconds));

  auto begin_close = [&](std::uint16_t code, std::string_view reason) {
    if (closing) return;
    closing = true;
    proxy::append_ws_frame(to_client, proxy::WsOpcode::Close, [&]() {
      std::string p;
      std::string_view r = reason.size() > 123 ? reason.substr(0, 123) : reason;
      p.push_back(static_cast<char>((code >> 8) & 0xffu));
      p.push_back(static_cast<char>(code & 0xffu));
      p.append(r);
      return p;
    }());
  };

  auto flush_ws_meter = [&](bool force) -> bool {
    if (!force && pending_ws_bytes == 0) {
      if (grant.is_admin) return true;
      if (egress_budget_exhausted.load(std::memory_order_acquire)) return false;
      return remaining_budget > 0;
    }
    std::int64_t rem_after = remaining_budget;
    const bool ok = service.record_remote_bytes(grant, pending_ws_bytes, &rem_after);
    pending_ws_bytes = 0;
    last_flush = std::chrono::steady_clock::now();
    if (!grant.is_admin) {
      remaining_budget = rem_after;
      if (!ok || remaining_budget <= 0) {
        begin_close(1008, "byte limit");
        return false;
      }
    }
    return true;
  };

  auto check_and_charge_ws = [&](std::size_t bytes) -> bool {
    if (closing) return false;
    const std::int64_t sz = static_cast<std::int64_t>(bytes);
    if (!grant.is_admin) {
      if (egress_budget_exhausted.load(std::memory_order_acquire) ||
          (grant.using_trial && std::chrono::system_clock::now() >= grant.trial_expires_at)) {
        flush_ws_meter(true);
        begin_close(1008, "byte limit");
        return false;
      }
      const std::int64_t local_rem = remaining_budget - pending_ws_bytes;
      if (local_rem <= 0 || sz > local_rem) {
        pending_ws_bytes += std::max<std::int64_t>(0, local_rem);
        flush_ws_meter(true);
        begin_close(1008, "byte limit");
        return false;
      }
    }
    pending_ws_bytes += sz;
    return true;
  };

  auto queue_ws_text = [&](std::string_view json) {
    if (!check_and_charge_ws(json.size())) return;
    proxy::append_ws_frame(to_client, proxy::WsOpcode::Text, json, true);
  };

  auto queue_ws_binary = [&](std::string_view bin) {
    if (!check_and_charge_ws(bin.size())) return;
    proxy::append_ws_frame(to_client, proxy::WsOpcode::Binary, bin, true);
  };

  auto send_cdp = [&](std::string_view method, std::string_view params_json, bool track_reply = false) -> std::int64_t {
    const std::int64_t id = next_rpc_id++;
    if (track_reply) {
      if (rpc_methods.size() > 256) rpc_methods.clear();
      rpc_methods.emplace(id, std::string(method));
    }
    const std::string msg = build_cdp_request(id, method, params_json, cdp_session_id);
    cdp.send_text(msg);
    return id;
  };

  auto send_cdp_frame_ack = [&](std::int64_t cdp_sid) {
    send_cdp("Page.screencastFrameAck", "{\"sessionId\":" + std::to_string(cdp_sid) + "}");
  };

  auto client_backed_up = [&]() -> bool {
    const std::uint32_t unacked = last_sent_frame_id - last_acked_frame_id;
    const std::size_t queued = to_client.size() - to_client_off;
    return unacked >= k_max_unacked_client_frames || queued >= k_max_client_write_queue_bytes;
  };

  auto dispatch_screencast_frame = [&](std::string_view b64, std::int64_t cdp_sid,
                                       std::uint16_t fw, std::uint16_t fh,
                                       std::chrono::steady_clock::time_point now) {
    std::string jpeg_bytes;
    if (!b64.empty() && decode_base64_string(b64, jpeg_bytes) && !jpeg_bytes.empty()) {
      const std::uint32_t fid = next_frame_id++;
      last_sent_frame_id = fid;
      const std::string packet =
          proxy::encode_remote_frame(proxy::RemoteFrameFormat::Jpeg, fid, fw, fh, jpeg_bytes);
      queue_ws_binary(packet);
      if (next_frame_at == std::chrono::steady_clock::time_point{} ||
          next_frame_at + frame_interval <= now) {
        next_frame_at = now + frame_interval;
      } else {
        next_frame_at += frame_interval;
      }
    }
    if (!closing) {
      send_cdp_frame_ack(cdp_sid);
    }
  };

  auto flush_pending_frame = [&](std::chrono::steady_clock::time_point now) -> bool {
    if (closing || !pending_frame.active || client_backed_up()) return false;
    if (next_frame_at != std::chrono::steady_clock::time_point{} && now < next_frame_at) return false;
    PendingScreencastFrame frame = std::move(pending_frame);
    pending_frame = PendingScreencastFrame{};
    dispatch_screencast_frame(frame.b64_data, frame.cdp_sid, frame.width, frame.height, now);
    return true;
  };

  auto start_screencast = [&]() {
    const std::string params = "{\"format\":\"jpeg\",\"quality\":" + std::to_string(std::clamp(opts.jpeg_quality, 10, 100)) +
                               ",\"maxWidth\":" + std::to_string(vp_width) +
                               ",\"maxHeight\":" + std::to_string(vp_height) +
                               ",\"everyNthFrame\":1}";
    send_cdp("Page.startScreencast", params);
  };

  auto set_device_metrics = [&]() {
    const int screen_w = std::max(vp_width, 1920);
    const int screen_h = std::max(vp_height, 1080);
    const std::string params = "{\"width\":" + std::to_string(vp_width) +
                               ",\"height\":" + std::to_string(vp_height) +
                               ",\"deviceScaleFactor\":" + std::to_string(vp_dpr) +
                               ",\"mobile\":false,\"screenWidth\":" + std::to_string(screen_w) +
                               ",\"screenHeight\":" + std::to_string(screen_h) + "}";
    send_cdp("Emulation.setDeviceMetricsOverride", params);
  };

  auto begin_cdp_session = [&]() {
    cdp_ready = true;
    send_cdp("Network.enable", "{}");
    send_cdp("Page.enable", "{}");
    if (!init_cookies.empty()) {
      const std::string cjson = serialize_cdp_cookie_params(init_cookies);
      if (cjson != "[]") {
        send_cdp("Network.setCookies", "{\"cookies\":" + cjson + "}");
      }
      init_cookies.clear();
    }
    set_device_metrics();
    start_screencast();
    if (opts.headless) {
      pending_init_navigate = true;
      send_cdp("Browser.getVersion", "{}", true);
    } else {
      send_cdp("Page.navigate", "{\"url\":" + js_quote(init_url) + "}");
    }
    queue_ws_text("{\"type\":\"ready\",\"url\":" + js_quote(init_url) +
                  ",\"width\":" + std::to_string(vp_width) +
                  ",\"height\":" + std::to_string(vp_height) + "}");
  };

  auto handle_client_json = [&](std::string_view text) {
    if (!check_and_charge_ws(text.size())) return;
    RemoteJson msg;
    if (!parse_remote_json(text, msg) || msg.type != RemoteJson::Type::Object) {
      queue_ws_text("{\"type\":\"error\",\"code\":\"BAD_JSON\",\"message\":\"Invalid command JSON.\"}");
      return;
    }
    const std::string type = msg.str("type");
    if (type == "init") {
      if (initialized) return;
      init_url = msg.str("url");
      if (!is_http_or_https_url(init_url)) {
        queue_ws_text("{\"type\":\"error\",\"code\":\"BAD_URL\",\"message\":\"Target URL must be http or https.\"}");
        begin_close(1008, "invalid url");
        return;
      }
      const int max_w = std::max(320, opts.max_width);
      const int max_h = std::max(240, opts.max_height);
      vp_width = static_cast<int>(std::clamp<std::int64_t>(msg.as_i64("width", 1280), 320, max_w));
      vp_height = static_cast<int>(std::clamp<std::int64_t>(msg.as_i64("height", 720), 240, max_h));
      vp_dpr = std::clamp(msg.as_double("dpr", 1.0), 1.0, 3.0);
      return_mode = msg.str("returnMode", "auto");
      init_cookies = proxy::sanitize_cookies_for_hydration(parse_cookies_from_json(msg.find("cookies")),
                                                           current_epoch_seconds());
      current_url = init_url;

      std::string cdp_ws_url;
      std::string launch_err;
      if (!chromium.start(opts, egress_proxy.port(), cdp_ws_url, launch_err)) {
        queue_ws_text("{\"type\":\"error\",\"code\":\"BROWSER_START_FAILED\",\"message\":" + js_quote(launch_err) + "}");
        begin_close(1011, "browser start failed");
        return;
      }
      if (!cdp.connect(cdp_ws_url, launch_err)) {
        queue_ws_text("{\"type\":\"error\",\"code\":\"CDP_CONNECT_FAILED\",\"message\":" + js_quote(launch_err) + "}");
        begin_close(1011, "cdp connect failed");
        return;
      }
      initialized = true;
      if (cdp_ws_url.find("/devtools/browser/") != std::string::npos) {
        awaiting_target_create = true;
        send_cdp("Target.createTarget", "{\"url\":\"about:blank\"}", true);
      } else {
        begin_cdp_session();
      }
      return;
    }

    if (!initialized || !cdp_ready) return;

    if (type == "ack") {
      const std::int64_t raw_fid = msg.as_i64("frameId", 0);
      if (raw_fid > 0 && raw_fid <= static_cast<std::int64_t>(last_sent_frame_id)) {
        const std::uint32_t fid = static_cast<std::uint32_t>(raw_fid);
        if (fid > last_acked_frame_id) {
          last_acked_frame_id = fid;
        }
      }
    } else if (type == "mouse") {
      const std::string action = msg.str("action", "move");
      std::string cdp_type = "mouseMoved";
      if (action == "down") cdp_type = "mousePressed";
      else if (action == "up") cdp_type = "mouseReleased";
      const double x = msg.as_double("x", 0.0);
      const double y = msg.as_double("y", 0.0);
      const std::string button = msg.str("button", action == "move" ? "none" : "left");
      const std::int64_t buttons = msg.as_i64("buttons", 0);
      const std::int64_t click_count = msg.as_i64("clickCount", action == "move" ? 0 : 1);
      const std::int64_t modifiers = msg.as_i64("modifiers", 0);
      const std::string params = "{\"type\":" + js_quote(cdp_type) +
                                 ",\"x\":" + std::to_string(x) +
                                 ",\"y\":" + std::to_string(y) +
                                 ",\"button\":" + js_quote(button) +
                                 ",\"buttons\":" + std::to_string(buttons) +
                                 ",\"clickCount\":" + std::to_string(click_count) +
                                 ",\"modifiers\":" + std::to_string(modifiers) + "}";
      send_cdp("Input.dispatchMouseEvent", params);
    } else if (type == "wheel") {
      const double x = msg.as_double("x", 0.0);
      const double y = msg.as_double("y", 0.0);
      const double dx = msg.as_double("deltaX", 0.0);
      const double dy = msg.as_double("deltaY", 0.0);
      const std::int64_t modifiers = msg.as_i64("modifiers", 0);
      const std::string params = "{\"type\":\"mouseWheel\",\"x\":" + std::to_string(x) +
                                 ",\"y\":" + std::to_string(y) +
                                 ",\"deltaX\":" + std::to_string(dx) +
                                 ",\"deltaY\":" + std::to_string(dy) +
                                 ",\"modifiers\":" + std::to_string(modifiers) + "}";
      send_cdp("Input.dispatchMouseEvent", params);
    } else if (type == "key") {
      const std::string action = msg.str("action", "down");
      const std::string key = msg.str("key");
      const std::string code = msg.str("code");
      const std::string ktext = msg.str("text");
      const std::int64_t vk = msg.as_i64("keyCode", 0);
      const std::int64_t modifiers = msg.as_i64("modifiers", 0);
      const bool repeat = msg.as_bool("repeat", false);
      std::string cdp_type = "keyDown";
      if (action == "up") cdp_type = "keyUp";
      else if (action == "char") cdp_type = "char";
      else if (ktext.empty()) cdp_type = "rawKeyDown";

      std::string params = "{\"type\":" + js_quote(cdp_type) +
                           ",\"modifiers\":" + std::to_string(modifiers) +
                           ",\"autoRepeat\":" + (repeat ? "true" : "false");
      if (!key.empty()) params += ",\"key\":" + js_quote(key);
      if (!code.empty()) params += ",\"code\":" + js_quote(code);
      if (!ktext.empty()) {
        params += ",\"text\":" + js_quote(ktext);
        params += ",\"unmodifiedText\":" + js_quote(ktext);
      }
      if (vk > 0) {
        params += ",\"windowsVirtualKeyCode\":" + std::to_string(vk);
        params += ",\"nativeVirtualKeyCode\":" + std::to_string(vk);
      }
      params.push_back('}');
      send_cdp("Input.dispatchKeyEvent", params);
    } else if (type == "text") {
      const std::string t = msg.str("text");
      if (!t.empty()) {
        send_cdp("Input.insertText", "{\"text\":" + js_quote(t) + "}");
      }
    } else if (type == "resize") {
      const int max_w = std::max(320, opts.max_width);
      const int max_h = std::max(240, opts.max_height);
      const int new_w = static_cast<int>(std::clamp<std::int64_t>(msg.as_i64("width", vp_width), 320, max_w));
      const int new_h = static_cast<int>(std::clamp<std::int64_t>(msg.as_i64("height", vp_height), 240, max_h));
      const double new_dpr = std::clamp(msg.as_double("dpr", vp_dpr), 1.0, 3.0);
      if (new_w != vp_width || new_h != vp_height || new_dpr != vp_dpr) {
        vp_width = new_w;
        vp_height = new_h;
        vp_dpr = new_dpr;
        if (pending_frame.active) {
          send_cdp_frame_ack(pending_frame.cdp_sid);
          pending_frame = PendingScreencastFrame{};
        }
        set_device_metrics();
        send_cdp("Page.stopScreencast", "{}");
        start_screencast();
      }
    } else if (type == "navigate") {
      const std::string nav_url = msg.str("url");
      if (is_http_or_https_url(nav_url)) {
        send_cdp("Page.navigate", "{\"url\":" + js_quote(nav_url) + "}");
      } else {
        queue_ws_text("{\"type\":\"error\",\"code\":\"BAD_URL\",\"message\":\"Target URL must be http or https.\"}");
      }
    } else if (type == "back") {
      pending_nav_step = -1;
      send_cdp("Page.getNavigationHistory", "{}", true);
    } else if (type == "forward") {
      pending_nav_step = 1;
      send_cdp("Page.getNavigationHistory", "{}", true);
    } else if (type == "reload") {
      send_cdp("Page.reload", "{}");
    } else if (type == "handoff_request") {
      if (!handoff_pending) {
        handoff_pending = true;
        handoff_url = current_url;
        send_cdp("Page.getNavigationHistory", "{}", true);
        send_cdp("Network.getAllCookies", "{}", true);
      }
    }
  };

  auto emit_nav_event = [&]() {
    const std::string json = "{\"type\":\"nav\",\"url\":" + js_quote(current_url) +
                             ",\"title\":" + js_quote(current_title) +
                             ",\"canGoBack\":" + (can_go_back ? "true" : "false") +
                             ",\"canGoForward\":" + (can_go_forward ? "true" : "false") + "}";
    queue_ws_text(json);
  };

  auto handle_cdp_message = [&](std::string_view raw) {
    RemoteJson msg;
    if (!parse_remote_json(raw, msg) || msg.type != RemoteJson::Type::Object) return;

    const RemoteJson* id_node = msg.find("id");
    if (id_node != nullptr && id_node->type == RemoteJson::Type::Number) {
      const std::int64_t rpc_id = msg.as_i64("id", 0);
      std::string method;
      if (auto it = rpc_methods.find(rpc_id); it != rpc_methods.end()) {
        method = std::move(it->second);
        rpc_methods.erase(it);
      }
      const RemoteJson* result = msg.find("result");
      if (method == "Browser.getVersion") {
        if (result != nullptr && result->type == RemoteJson::Type::Object) {
          std::string ua = result->str("userAgent");
          const std::size_t pos = ua.find("HeadlessChrome/");
          if (pos != std::string::npos) {
            ua.replace(pos, 15, "Chrome/");
            std::string major = "159";
            const std::size_t ver_start = pos + 7;
            const std::size_t ver_dot = ua.find('.', ver_start);
            if (ver_dot != std::string::npos && ver_dot > ver_start) {
              major = ua.substr(ver_start, ver_dot - ver_start);
            }
            std::string full_ver = major + ".0.0.0";
            const std::size_t ver_end = ua.find(' ', ver_start);
            if (ver_end != std::string::npos && ver_end > ver_start) {
              full_ver = ua.substr(ver_start, ver_end - ver_start);
            }
            std::string platform = "Linux";
            std::string platform_ver = "6.8.0";
            if (ua.find("Windows") != std::string::npos) {
              platform = "Windows";
              platform_ver = "10.0.0";
            } else if (ua.find("Macintosh") != std::string::npos || ua.find("Mac OS X") != std::string::npos) {
              platform = "macOS";
              platform_ver = "14.0.0";
            }
            const std::string ua_params =
                "{\"userAgent\":" + js_quote(ua) +
                ",\"acceptLanguage\":\"en-US,en;q=0.9\",\"userAgentMetadata\":{\"brands\":["
                "{\"brand\":\"Chromium\",\"version\":" + js_quote(major) + "},"
                "{\"brand\":\"Google Chrome\",\"version\":" + js_quote(major) + "},"
                "{\"brand\":\"Not=A?Brand\",\"version\":\"24\"}],"
                "\"fullVersionList\":["
                "{\"brand\":\"Chromium\",\"version\":" + js_quote(full_ver) + "},"
                "{\"brand\":\"Google Chrome\",\"version\":" + js_quote(full_ver) + "},"
                "{\"brand\":\"Not=A?Brand\",\"version\":\"24.0.0.0\"}],"
                "\"platform\":" + js_quote(platform) + ",\"platformVersion\":" + js_quote(platform_ver) +
                ",\"architecture\":\"x86\",\"model\":\"\",\"mobile\":false,\"bitness\":\"64\",\"wow64\":false}}";
            send_cdp("Emulation.setUserAgentOverride", ua_params);
          }
        }
        if (pending_init_navigate) {
          pending_init_navigate = false;
          send_cdp("Page.navigate", "{\"url\":" + js_quote(init_url) + "}");
        }
        return;
      }
      if (result == nullptr || result->type != RemoteJson::Type::Object) return;

      if (awaiting_target_create && method == "Target.createTarget") {
        awaiting_target_create = false;
        const std::string tid = result->str("targetId");
        if (!tid.empty()) {
          awaiting_target_attach = true;
          send_cdp("Target.attachToTarget", "{\"targetId\":" + js_quote(tid) + ",\"flatten\":true}", true);
        }
        return;
      }
      if (awaiting_target_attach && method == "Target.attachToTarget") {
        awaiting_target_attach = false;
        cdp_session_id = result->str("sessionId");
        begin_cdp_session();
        return;
      }
      if (method == "Page.getNavigationHistory") {
        const std::int64_t idx = result->as_i64("currentIndex", -1);
        const RemoteJson* entries = result->find("entries");
        if (entries != nullptr && entries->type == RemoteJson::Type::Array && idx >= 0 &&
            static_cast<std::size_t>(idx) < entries->array.size()) {
          const auto sz = static_cast<std::int64_t>(entries->array.size());
          const RemoteJson& cur = entries->array[static_cast<std::size_t>(idx)];
          const std::string u = cur.str("url");
          const std::string t = cur.str("title");
          if (!u.empty()) current_url = u;
          if (!t.empty() || current_title.empty()) current_title = t;
          can_go_back = idx > 0;
          can_go_forward = (idx + 1) < sz;

          if (pending_nav_step != 0) {
            const std::int64_t target_idx = idx + pending_nav_step;
            pending_nav_step = 0;
            if (target_idx >= 0 && target_idx < sz) {
              const std::int64_t entry_id = entries->array[static_cast<std::size_t>(target_idx)].as_i64("id", -1);
              if (entry_id >= 0) {
                send_cdp("Page.navigateToHistoryEntry", "{\"entryId\":" + std::to_string(entry_id) + "}");
              }
            }
          } else if (pending_nav_emit) {
            pending_nav_emit = false;
            emit_nav_event();
          }
        }
        return;
      }
      if (method == "Network.getAllCookies" && handoff_pending && !handoff_emitted) {
        handoff_pending = false;
        handoff_emitted = true;
        const std::string target_u = handoff_url.empty() ? current_url : handoff_url;
        const std::vector<proxy::RemoteCookie> filtered = proxy::sanitize_cookies_for_export_for_target(
            parse_cookies_from_json(result->find("cookies")), target_u, current_epoch_seconds());
        const std::string json = "{\"type\":\"handoff\",\"url\":" + js_quote(target_u) +
                                 ",\"title\":" + js_quote(current_title) +
                                 ",\"cookies\":" + serialize_remote_cookies(filtered) + "}";
        queue_ws_text(json);
        return;
      }
      return;
    }

    const std::string method = msg.str("method");
    if (method.empty()) return;
    if (!cdp_session_id.empty()) {
      const std::string ev_sid = msg.str("sessionId");
      if (!ev_sid.empty() && ev_sid != cdp_session_id) return;
    }
    const RemoteJson* params = msg.find("params");
    if (params == nullptr || params->type != RemoteJson::Type::Object) return;

    if (method == "Page.screencastFrame") {
      std::string b64 = params->str("data");
      const std::int64_t cdp_sid = params->as_i64("sessionId", 0);
      std::uint16_t fw = static_cast<std::uint16_t>(std::clamp(vp_width, 1, 65535));
      std::uint16_t fh = static_cast<std::uint16_t>(std::clamp(vp_height, 1, 65535));
      if (const RemoteJson* meta = params->find("metadata"); meta != nullptr && meta->type == RemoteJson::Type::Object) {
        const std::int64_t mw = meta->as_i64("deviceWidth", 0);
        const std::int64_t mh = meta->as_i64("deviceHeight", 0);
        if (mw > 0 && mw <= 65535) fw = static_cast<std::uint16_t>(mw);
        if (mh > 0 && mh <= 65535) fh = static_cast<std::uint16_t>(mh);
      }
      if (b64.empty()) {
        send_cdp_frame_ack(cdp_sid);
        return;
      }
      const auto now = std::chrono::steady_clock::now();
      if (!pending_frame.active && !client_backed_up() &&
          (next_frame_at == std::chrono::steady_clock::time_point{} || now >= next_frame_at)) {
        dispatch_screencast_frame(b64, cdp_sid, fw, fh, now);
      } else {
        if (pending_frame.active) {
          send_cdp_frame_ack(pending_frame.cdp_sid);
        }
        pending_frame.active = true;
        pending_frame.b64_data = std::move(b64);
        pending_frame.cdp_sid = cdp_sid;
        pending_frame.width = fw;
        pending_frame.height = fh;
      }
    } else if (method == "Page.frameNavigated") {
      const RemoteJson* frame = params->find("frame");
      if (frame == nullptr || frame->type != RemoteJson::Type::Object) return;
      if (!frame->str("parentId").empty()) return;  // Ignore subframes.
      const std::string url = frame->str("url");
      if (url.empty()) return;
      current_url = url;
      if (!handoff_emitted && return_mode != "stay" && proxy::should_handoff_to_v2(url, opts.stay_origins)) {
        handoff_pending = true;
        handoff_url = url;
        send_cdp("Page.getNavigationHistory", "{}", true);
        send_cdp("Network.getAllCookies", "{}", true);
      } else {
        pending_nav_emit = true;
        send_cdp("Page.getNavigationHistory", "{}", true);
      }
    } else if (method == "Page.navigatedWithinDocument") {
      const std::string url = params->str("url");
      if (url.empty()) return;
      current_url = url;
      if (!handoff_emitted && return_mode != "stay" && proxy::should_handoff_to_v2(url, opts.stay_origins)) {
        handoff_pending = true;
        handoff_url = url;
        send_cdp("Page.getNavigationHistory", "{}", true);
        send_cdp("Network.getAllCookies", "{}", true);
      } else {
        pending_nav_emit = true;
        send_cdp("Page.getNavigationHistory", "{}", true);
      }
    } else if (method == "Page.loadEventFired") {
      if (!handoff_pending && !handoff_emitted) {
        pending_nav_emit = true;
        send_cdp("Page.getNavigationHistory", "{}", true);
      }
    }
  };

  auto process_client_bytes = [&](std::string_view chunk) {
    if (chunk.empty() || closing) return;
    client_events.clear();
    decoder.feed(chunk, client_events);
    for (const auto& ev : client_events) {
      if (closing) break;
      switch (ev.kind) {
        case ClientWsEvent::Kind::Text:
          handle_client_json(ev.payload);
          break;
        case ClientWsEvent::Kind::Binary:
          check_and_charge_ws(ev.payload.size());
          break;
        case ClientWsEvent::Kind::Ping:
          proxy::append_ws_frame(to_client, proxy::WsOpcode::Pong, ev.payload, true);
          break;
        case ClientWsEvent::Kind::Pong:
          break;
        case ClientWsEvent::Kind::Close:
          client_eof = true;
          begin_close(1000, "");
          break;
        case ClientWsEvent::Kind::Error:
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

  constexpr std::int64_t k_flush_bytes = 32 * 1024;
  constexpr auto k_flush_interval = std::chrono::milliseconds(200);
  const auto init_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);

  auto drain_to_client = [&]() {
    while (to_client_off < to_client.size()) {
#ifdef _WIN32
      constexpr int k_flags = 0;
#else
      constexpr int k_flags = MSG_NOSIGNAL;
#endif
      const std::size_t rem = to_client.size() - to_client_off;
      const int n = ::send(client_fd, to_client.data() + to_client_off,
                           static_cast<int>(std::min<std::size_t>(rem, 65536)), k_flags);
      if (n > 0) {
        to_client_off += static_cast<std::size_t>(n);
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
      to_client_off = 0;
      break;
    }
    if (to_client_off >= to_client.size()) {
      to_client.clear();
      to_client_off = 0;
    } else if (to_client_off >= 32768) {
      to_client.erase(0, to_client_off);
      to_client_off = 0;
    }
  };

  while (true) {
    wake.drain();
    chromium.drain_logs();

    if (initialized && opts.cdp_url.empty() && !chromium.running() && !closing) {
      queue_ws_text("{\"type\":\"error\",\"code\":\"BROWSER_EXITED\",\"message\":\"Remote browser exited.\"}");
      begin_close(1011, "browser exited");
    }

    if (egress_budget_exhausted.load(std::memory_order_acquire) && !closing) {
      flush_ws_meter(true);
      begin_close(1008, "byte limit");
    }

    // Drain outbound WebSocket frames to the browser client first to clear socket backpressure.
    drain_to_client();

    // Dispatch any coalesced pending frame once pacing interval & backpressure allow.
    if (flush_pending_frame(std::chrono::steady_clock::now())) {
      drain_to_client();
    }

    if (initialized && cdp.connected()) {
      if (!cdp.flush_writes() && !closing) {
        queue_ws_text("{\"type\":\"error\",\"code\":\"CDP_CLOSED\",\"message\":\"CDP connection closed.\"}");
        begin_close(1011, "cdp closed");
        drain_to_client();
      }
    }

    const auto now = std::chrono::steady_clock::now();
    if (!closing && ((pending_ws_bytes >= k_flush_bytes) ||
                     (pending_ws_bytes > 0 && (now - last_flush >= k_flush_interval)))) {
      flush_ws_meter(false);
    }

    if (!closing && !grant.is_admin && grant.using_trial &&
        std::chrono::system_clock::now() >= grant.trial_expires_at) {
      flush_ws_meter(true);
      begin_close(1008, "trial expired");
    }

    if ((stop_flag.load(std::memory_order_acquire) || manager.is_shutting_down()) && !closing) {
      begin_close(1001, "server shutting down");
    }

    if (!initialized && !closing && now >= init_deadline) {
      begin_close(1008, "init timeout");
    }

    if (closing && to_client_off >= to_client.size()) {
      break;
    }

    if (!closing && (now - last_activity >= idle_timeout)) {
      begin_close(1000, "idle timeout");
      continue;
    }

    const bool want_client_read = !closing && !client_eof && (to_client.size() - to_client_off) < (4 * 1024 * 1024);
    const bool want_client_write = to_client_off < to_client.size();
    const Socket cdp_fd = initialized ? static_cast<Socket>(cdp.native_fd()) : k_bad;
    const bool want_cdp = initialized && cdp.connected() && cdp_fd != k_bad && !closing;

    int poll_timeout_ms = 150;
    if (!closing && pending_frame.active && !client_backed_up()) {
      if (next_frame_at == std::chrono::steady_clock::time_point{} || now >= next_frame_at) {
        poll_timeout_ms = 0;
      } else {
        const auto wait_us = std::chrono::duration_cast<std::chrono::microseconds>(next_frame_at - now).count();
        const int wait_ms = static_cast<int>((wait_us + 999) / 1000);
        poll_timeout_ms = std::clamp(wait_ms, 1, 150);
      }
    }

#ifdef _WIN32
    WSAPOLLFD fds[3]{};
    ULONG nfds = 0;
    const int idx_client = static_cast<int>(nfds);
    fds[nfds].fd = client_fd;
    fds[nfds].events = static_cast<SHORT>((want_client_read ? POLLIN : 0) | (want_client_write ? POLLOUT : 0));
    ++nfds;
    fds[nfds].fd = wake.wait_fd();
    fds[nfds].events = POLLIN;
    ++nfds;
    int idx_cdp = -1;
    if (want_cdp) {
      idx_cdp = static_cast<int>(nfds);
      fds[nfds].fd = cdp_fd;
      fds[nfds].events = static_cast<SHORT>(POLLIN | (cdp.want_write() ? POLLOUT : 0));
      ++nfds;
    }
    const int ready = WSAPoll(fds, nfds, poll_timeout_ms);
    if (ready < 0) break;
    if (ready == 0) continue;
    const bool client_readable = (fds[idx_client].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    const bool cdp_readable = (idx_cdp >= 0) && ((fds[idx_cdp].revents & (POLLIN | POLLHUP | POLLERR)) != 0);
#else
    pollfd fds[3]{};
    nfds_t nfds = 0;
    const int idx_client = static_cast<int>(nfds);
    fds[nfds].fd = client_fd;
    fds[nfds].events = static_cast<short>((want_client_read ? POLLIN : 0) | (want_client_write ? POLLOUT : 0));
    ++nfds;
    fds[nfds].fd = wake.wait_fd();
    fds[nfds].events = POLLIN;
    ++nfds;
    int idx_cdp = -1;
    if (want_cdp) {
      idx_cdp = static_cast<int>(nfds);
      fds[nfds].fd = cdp_fd;
      fds[nfds].events = static_cast<short>(POLLIN | (cdp.want_write() ? POLLOUT : 0));
      ++nfds;
    }
    const int ready = ::poll(fds, nfds, poll_timeout_ms);
    if (ready < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (ready == 0) continue;
    const bool client_readable = (fds[idx_client].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    const bool cdp_readable = (idx_cdp >= 0) && ((fds[idx_cdp].revents & (POLLIN | POLLHUP | POLLERR)) != 0);
#endif

    if (want_client_read && client_readable) {
      char buf[65536];
      for (;;) {
        if (closing) break;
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

    if (want_cdp && cdp_readable && !closing) {
      cdp_messages.clear();
      const bool ok = cdp.read_messages(cdp_messages);
      for (const auto& m : cdp_messages) {
        if (closing) break;
        last_activity = std::chrono::steady_clock::now();
        if (!m.is_binary) {
          handle_cdp_message(m.payload);
        }
      }
      if (!ok && !closing) {
        queue_ws_text("{\"type\":\"error\",\"code\":\"CDP_CLOSED\",\"message\":\"CDP connection closed.\"}");
        begin_close(1011, "cdp closed");
      }
    }
  }

  flush_ws_meter(true);
}

}  // namespace wormhole::http
