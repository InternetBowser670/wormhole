#include "upstream.hpp"
#include "version.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace wormhole::http {
namespace {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket k_bad = INVALID_SOCKET;
void close_socket(Socket socket) {
  if (socket != k_bad) closesocket(socket);
}
int last_error() { return WSAGetLastError(); }
bool connect_in_progress(int err) { return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS; }
#else
using Socket = int;
constexpr Socket k_bad = -1;
void close_socket(Socket socket) {
  if (socket != k_bad) ::close(socket);
}
int last_error() { return errno; }
bool connect_in_progress(int err) { return err == EINPROGRESS || err == EINTR; }
#endif

struct OwnedSocket {
  Socket socket = k_bad;
  ~OwnedSocket() { close_socket(socket); }
  OwnedSocket() = default;
  OwnedSocket(const OwnedSocket&) = delete;
  OwnedSocket& operator=(const OwnedSocket&) = delete;
};

struct AddrInfo {
  addrinfo* info = nullptr;
  ~AddrInfo() {
    if (info != nullptr) freeaddrinfo(info);
  }
  AddrInfo() = default;
  AddrInfo(const AddrInfo&) = delete;
  AddrInfo& operator=(const AddrInfo&) = delete;
};

struct SslCtxFree {
  void operator()(SSL_CTX* ctx) const { SSL_CTX_free(ctx); }
};
struct SslFree {
  void operator()(SSL* ssl) const { SSL_free(ssl); }
};

constexpr std::size_t k_max_headers = 1024 * 1024;
constexpr std::size_t k_max_chunk_line = 64 * 1024;

void set_socket_opts(Socket socket) {
  const int one = 1;
  setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
#ifdef _WIN32
  DWORD ms = 10000;
  setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
  setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
#else
  timeval tv{};
  tv.tv_sec = 10;
  setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
}

bool set_blocking(Socket socket, bool blocking) {
#ifdef _WIN32
  u_long mode = blocking ? 0u : 1u;
  return ioctlsocket(socket, FIONBIO, &mode) == 0;
#else
  const int flags = fcntl(socket, F_GETFL, 0);
  if (flags < 0) return false;
  const int next = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
  return fcntl(socket, F_SETFL, next) == 0;
#endif
}

bool wait_writable(Socket socket, std::chrono::steady_clock::time_point deadline) {
  while (true) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const auto left_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int timeout_ms = left_ms <= 0 ? 1 : (left_ms > 60000 ? 60000 : static_cast<int>(left_ms));
#ifdef _WIN32
    WSAPOLLFD pfd{};
    pfd.fd = socket;
    pfd.events = POLLOUT;
    const int polled = WSAPoll(&pfd, 1, timeout_ms);
    if (polled > 0) return (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) != 0;
    return false;
#else
    pollfd pfd{};
    pfd.fd = socket;
    pfd.events = POLLOUT;
    const int polled = ::poll(&pfd, 1, timeout_ms);
    if (polled > 0) return (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) != 0;
    if (polled == 0) return false;
    if (errno == EINTR) continue;
    return false;
#endif
  }
}

bool connect_timeout(Socket socket, const sockaddr* addr, int addrlen) {
  if (!set_blocking(socket, false)) return false;
  const int rc = ::connect(socket, addr, addrlen);
  if (rc != 0) {
    const int err = last_error();
    if (!connect_in_progress(err)) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    if (!wait_writable(socket, deadline)) return false;
    int so_error = 0;
    socklen_t length = sizeof so_error;
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &length) != 0) return false;
    if (so_error != 0) return false;
  }
  if (!set_blocking(socket, true)) return false;
  set_socket_opts(socket);
  return true;
}

bool ascii_iequal(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::string trim_ows(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
  return std::string(text);
}

bool parse_port(std::string_view text, int& port) {
  if (text.empty() || text.size() > 5) return false;
  int value = 0;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    value = value * 10 + (ch - '0');
  }
  if (value <= 0 || value > 65535) return false;
  port = value;
  return true;
}

struct ConnectTarget {
  bool https = false;
  std::string host;
  int port = 0;
};

bool parse_connect(std::string_view url, ConnectTarget& out) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos) return false;
  const std::string_view scheme = url.substr(0, mark);
  if (ascii_iequal(scheme, "https")) {
    out.https = true;
    out.port = 443;
  } else if (ascii_iequal(scheme, "http")) {
    out.https = false;
    out.port = 80;
  } else {
    return false;
  }
  std::string_view rest = url.substr(mark + 3);
  const auto hash = rest.find('#');
  if (hash != std::string_view::npos) rest = rest.substr(0, hash);
  std::size_t auth_end = rest.size();
  const auto slash = rest.find('/');
  const auto question = rest.find('?');
  if (slash != std::string_view::npos && slash < auth_end) auth_end = slash;
  if (question != std::string_view::npos && question < auth_end) auth_end = question;
  const std::string_view authority = rest.substr(0, auth_end);
  if (authority.empty() || authority.find('@') != std::string_view::npos) return false;
  if (authority.front() == '[') {
    const auto bracket = authority.find(']');
    if (bracket == std::string_view::npos || bracket < 2) return false;
    out.host = std::string(authority.substr(1, bracket - 1));
    if (bracket + 1 < authority.size()) {
      if (authority[bracket + 1] != ':') return false;
      if (!parse_port(authority.substr(bracket + 2), out.port)) return false;
    }
  } else {
    const auto colon = authority.rfind(':');
    if (colon == std::string_view::npos) {
      out.host = std::string(authority);
    } else {
      if (authority.find(':') != colon) return false;
      out.host = std::string(authority.substr(0, colon));
      if (!parse_port(authority.substr(colon + 1), out.port)) return false;
    }
  }
  return !out.host.empty() && out.port > 0 && out.port < 65536;
}

class Stream {
 public:
  virtual ~Stream() = default;
  virtual int read_some(char* dest, int cap) = 0;
  virtual bool write_all(std::string_view data) = 0;
};

class TcpStream : public Stream {
 public:
  explicit TcpStream(Socket socket) : socket_(socket) {}

  int read_some(char* dest, int cap) override {
    const int n = ::recv(socket_, dest, cap, 0);
    if (n < 0) return -1;
    return n;
  }

  bool write_all(std::string_view data) override {
#ifdef _WIN32
    constexpr int k_flags = 0;
#else
    constexpr int k_flags = MSG_NOSIGNAL;
#endif
    while (!data.empty()) {
      const std::size_t chunk = data.size() > 1048576 ? 1048576 : data.size();
      const int n = ::send(socket_, data.data(), static_cast<int>(chunk), k_flags);
      if (n <= 0) return false;
      data.remove_prefix(static_cast<std::size_t>(n));
    }
    return true;
  }

 private:
  Socket socket_;
};

class TlsStream : public Stream {
 public:
  explicit TlsStream(SSL* ssl) : ssl_(ssl) {}

  int read_some(char* dest, int cap) override {
    const int n = SSL_read(ssl_, dest, cap);
    if (n > 0) return n;
    const int err = SSL_get_error(ssl_, n);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    return -1;
  }

  bool write_all(std::string_view data) override {
    while (!data.empty()) {
      const int chunk = data.size() > 16384 ? 16384 : static_cast<int>(data.size());
      const int n = SSL_write(ssl_, data.data(), chunk);
      if (n <= 0) return false;
      data.remove_prefix(static_cast<std::size_t>(n));
    }
    return true;
  }

 private:
  SSL* ssl_;
};

struct Reader {
  Stream* stream = nullptr;
  std::string pending;
  bool eof = false;
  bool failed = false;

  bool fill() {
    if (failed || eof) return false;
    char buf[16384];
    const int n = stream->read_some(buf, static_cast<int>(sizeof buf));
    if (n < 0) {
      failed = true;
      return false;
    }
    if (n == 0) {
      eof = true;
      return false;
    }
    pending.append(buf, static_cast<std::size_t>(n));
    return true;
  }

  bool take(std::size_t n, std::string& out) {
    while (pending.size() < n) {
      if (!fill()) return false;
    }
    out.append(pending, 0, n);
    pending.erase(0, n);
    return true;
  }

  bool read_line(std::string& line, bool& too_long) {
    line.clear();
    too_long = false;
    while (true) {
      const auto nl = pending.find('\n');
      if (nl != std::string::npos) {
        if (line.size() + nl > k_max_chunk_line) {
          too_long = true;
          return false;
        }
        line.append(pending, 0, nl + 1);
        pending.erase(0, nl + 1);
        if (!line.empty() && line.back() == '\n') line.pop_back();
        if (!line.empty() && line.back() == '\r') line.pop_back();
        return true;
      }
      if (!pending.empty()) {
        if (line.size() + pending.size() > k_max_chunk_line) {
          too_long = true;
          return false;
        }
        line.append(pending);
        pending.clear();
      }
      if (!fill()) return false;
    }
  }
};

int hex_value(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool parse_chunk_size(std::string_view line, std::uint64_t& size) {
  const auto semi = line.find(';');
  if (semi != std::string_view::npos) line = line.substr(0, semi);
  while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
  if (line.empty()) return false;
  std::uint64_t value = 0;
  for (char ch : line) {
    const int nibble = hex_value(ch);
    if (nibble < 0) return false;
    if (value > (std::numeric_limits<std::uint64_t>::max() >> 4)) {
      size = std::numeric_limits<std::uint64_t>::max();
      return true;
    }
    value = (value << 4) | static_cast<std::uint64_t>(nibble);
  }
  size = value;
  return true;
}

bool read_chunked(Reader& reader, std::int64_t cap, proxy::UpstreamReply& reply) {
  std::string body;
  while (true) {
    std::string line;
    bool line_too_long = false;
    if (!reader.read_line(line, line_too_long)) {
      reply.error = line_too_long ? "A chunk header was too large." : "The chunked response ended early.";
      return false;
    }
    std::uint64_t size = 0;
    if (!parse_chunk_size(line, size)) {
      reply.error = "A chunk size was unreadable.";
      return false;
    }
    if (size == 0) {
      std::size_t trailer_bytes = 0;
      while (true) {
        std::string trailer;
        bool trailer_too_long = false;
        if (!reader.read_line(trailer, trailer_too_long)) {
          reply.error = trailer_too_long ? "The chunk trailers were too large." : "The chunked response ended early.";
          return false;
        }
        if (trailer.empty()) {
          reply.body = std::move(body);
          reply.bytes_read = static_cast<std::int64_t>(reply.body.size());
          return true;
        }
        trailer_bytes += trailer.size() + 2;
        if (trailer_bytes > k_max_headers) {
          reply.error = "The chunk trailers were too large.";
          return false;
        }
      }
    }
    const std::int64_t current = static_cast<std::int64_t>(body.size());
    if (cap >= 0 && (size > static_cast<std::uint64_t>(cap) || static_cast<std::int64_t>(size) > cap - current)) {
      const std::int64_t buffered = static_cast<std::int64_t>(body.size() + reader.pending.size());
      reply.too_big = true;
      reply.bytes_read = std::max<std::int64_t>(buffered, cap + 1);
      reply.body.clear();
      return true;
    }
    if (!reader.take(static_cast<std::size_t>(size), body)) {
      reply.error = "The chunked response ended early.";
      return false;
    }
    std::string crlf;
    if (!reader.take(2, crlf) || crlf != "\r\n") {
      reply.error = "A chunk was not terminated.";
      return false;
    }
  }
}

void read_response(Stream& stream, std::string_view method, std::int64_t cap, proxy::UpstreamReply& reply) {
  Reader reader;
  reader.stream = &stream;
  std::string raw;
  raw.reserve(4096);
  std::size_t scan_from = 0;
  std::size_t header_end = std::string::npos;
  while (header_end == std::string::npos) {
    if (!reader.fill()) break;
    raw.append(reader.pending);
    reader.pending.clear();
    header_end = raw.find("\r\n\r\n", scan_from);
    if (header_end == std::string::npos) {
      scan_from = raw.size() >= 3 ? raw.size() - 3 : 0;
      if (raw.size() > k_max_headers) {
        reply.error = "The upstream headers were too large.";
        return;
      }
    }
  }
  if (header_end == std::string::npos) {
    reply.error = "The upstream response had no header.";
    return;
  }

  const std::string_view header_block(raw.data(), header_end);
  reader.pending = raw.substr(header_end + 4);

  std::string_view status_line;
  bool chunked = false;
  bool saw_length = false;
  std::int64_t content_length = -1;
  std::size_t line_start = 0;
  bool first = true;
  while (line_start < header_block.size()) {
    auto line_end = header_block.find("\r\n", line_start);
    if (line_end == std::string_view::npos) line_end = header_block.size();
    const std::string_view line = header_block.substr(line_start, line_end - line_start);
    if (first) {
      status_line = line;
      first = false;
    } else if (!line.empty()) {
      const auto colon = line.find(':');
      if (colon != std::string_view::npos) {
        const std::string_view name = line.substr(0, colon);
        std::string_view value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
        if (ascii_iequal(name, "transfer-encoding")) {
          if (lower_copy(value).find("chunked") != std::string::npos) {
            chunked = true;
          }
        } else if (ascii_iequal(name, "content-length")) {
          const std::string trimmed = trim_ows(value);
          try {
            std::size_t used = 0;
            const long long parsed = std::stoll(trimmed, &used, 10);
            if (trimmed.empty() || used != trimmed.size() || parsed < 0) {
              reply.error = "The upstream Content-Length was unreadable.";
              return;
            }
            if (saw_length && content_length != parsed) {
              reply.error = "The upstream Content-Length was unreadable.";
              return;
            }
            content_length = parsed;
            saw_length = true;
          } catch (...) {
            reply.error = "The upstream Content-Length was unreadable.";
            return;
          }
        }
        reply.headers.emplace_back(std::string(name), std::string(value));
      }
    }
    if (line_end == header_block.size()) break;
    line_start = line_end + 2;
  }

  const auto code_start = status_line.find(' ');
  if (code_start == std::string_view::npos) {
    reply.error = "The upstream status line was unreadable.";
    return;
  }
  try {
    std::size_t used = 0;
    const int code = std::stoi(std::string(status_line.substr(code_start + 1)), &used, 10);
    if (used != 3 || code < 100 || code > 599) {
      reply.error = "The upstream status line was unreadable.";
      return;
    }
    reply.status = code;
  } catch (...) {
    reply.error = "The upstream status line was unreadable.";
    return;
  }

  if (ascii_iequal(method, "HEAD") || (reply.status >= 100 && reply.status < 200) || reply.status == 204 ||
      reply.status == 304) {
    reply.bytes_read = 0;
    reply.body.clear();
    return;
  }

  if (chunked) {
    if (!read_chunked(reader, cap, reply)) {
      reply.status = 0;
      reply.body.clear();
    }
    return;
  }

  if (saw_length) {
    if (cap >= 0 && content_length > cap) {
      const std::int64_t buffered = static_cast<std::int64_t>(reader.pending.size());
      reply.too_big = true;
      reply.bytes_read = std::max<std::int64_t>(buffered, cap + 1);
      reply.body.clear();
      return;
    }
    std::string body;
    if (content_length > 0 && (cap < 0 ? content_length <= 64 * 1024 * 1024 : true)) {
      body.reserve(static_cast<std::size_t>(content_length));
    }
    if (!reader.take(static_cast<std::size_t>(content_length), body)) {
      reply.error = "The upstream response body was incomplete.";
      reply.status = 0;
      reply.body.clear();
      return;
    }
    reply.body = std::move(body);
    reply.bytes_read = static_cast<std::int64_t>(reply.body.size());
    return;
  }

  std::string body = std::move(reader.pending);
  reader.pending.clear();
  if (cap >= 0 && static_cast<std::int64_t>(body.size()) > cap) {
    reply.too_big = true;
    reply.bytes_read = static_cast<std::int64_t>(body.size());
    reply.body.clear();
    return;
  }
  char buffer[16384];
  while (true) {
    const int got = stream.read_some(buffer, static_cast<int>(sizeof buffer));
    if (got < 0) {
      reply.error = "The upstream response body was incomplete.";
      reply.status = 0;
      reply.body.clear();
      return;
    }
    if (got == 0) break;
    body.append(buffer, static_cast<std::size_t>(got));
    if (cap >= 0 && static_cast<std::int64_t>(body.size()) > cap) {
      reply.too_big = true;
      reply.bytes_read = static_cast<std::int64_t>(body.size());
      reply.body.clear();
      return;
    }
  }
  reply.body = std::move(body);
  reply.bytes_read = static_cast<std::int64_t>(reply.body.size());
}

void load_trust(SSL_CTX* ctx) {
  if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
    // A file below may still supply the trust anchors.
  }
  const char* paths[] = {"/etc/ssl/certs/ca-certificates.crt", "C:/msys64/ucrt64/etc/ssl/certs/ca-bundle.crt"};
  for (const char* path : paths) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) continue;
    if (SSL_CTX_load_verify_locations(ctx, path, nullptr) != 1) continue;
  }
}

bool dial_numeric(int family, const char* numeric, int port, OwnedSocket& owned) {
  if (family == 4) {
    sockaddr_in addr4{};
    if (inet_pton(AF_INET, numeric, &addr4.sin_addr) != 1) return false;
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(static_cast<std::uint16_t>(port));
    OwnedSocket candidate;
    candidate.socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (candidate.socket != k_bad &&
        connect_timeout(candidate.socket, reinterpret_cast<const sockaddr*>(&addr4), static_cast<int>(sizeof addr4))) {
      owned.socket = candidate.socket;
      candidate.socket = k_bad;
      return true;
    }
    return false;
  }
  if (family == 6) {
    sockaddr_in6 addr6{};
    if (inet_pton(AF_INET6, numeric, &addr6.sin6_addr) != 1) return false;
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons(static_cast<std::uint16_t>(port));
    OwnedSocket candidate;
    candidate.socket = ::socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (candidate.socket != k_bad &&
        connect_timeout(candidate.socket, reinterpret_cast<const sockaddr*>(&addr6), static_cast<int>(sizeof addr6))) {
      owned.socket = candidate.socket;
      candidate.socket = k_bad;
      return true;
    }
    return false;
  }
  return false;
}

bool dial(const ConnectTarget& target, const std::vector<guard::Address>& pinned_addresses, OwnedSocket& owned,
          std::string& error) {
  if (!pinned_addresses.empty()) {
    for (const guard::Address& addr : pinned_addresses) {
      if (dial_numeric(addr.family, addr.numeric.c_str(), target.port, owned)) {
        return true;
      }
    }
    error = "The upstream connection failed.";
    return false;
  }

  sockaddr_in addr4{};
  sockaddr_in6 addr6{};
  if (inet_pton(AF_INET, target.host.c_str(), &addr4.sin_addr) == 1) {
    if (dial_numeric(4, target.host.c_str(), target.port, owned)) return true;
    error = "The upstream connection failed.";
    return false;
  }
  if (inet_pton(AF_INET6, target.host.c_str(), &addr6.sin6_addr) == 1) {
    if (dial_numeric(6, target.host.c_str(), target.port, owned)) return true;
    error = "The upstream connection failed.";
    return false;
  }

  AddrInfo resolved;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  const std::string port_text = std::to_string(target.port);
  if (getaddrinfo(target.host.c_str(), port_text.c_str(), &hints, &resolved.info) != 0) {
    error = "The upstream host did not resolve.";
    return false;
  }
  for (addrinfo* item = resolved.info; item != nullptr; item = item->ai_next) {
    OwnedSocket candidate;
    candidate.socket = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (candidate.socket == k_bad) continue;
    if (!connect_timeout(candidate.socket, item->ai_addr, static_cast<int>(item->ai_addrlen))) continue;
    owned.socket = candidate.socket;
    candidate.socket = k_bad;
    return true;
  }
  error = "The upstream connection failed.";
  return false;
}

void init_ssl_once() {
  static std::once_flag once;
  std::call_once(once, [] {
    if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr) != 1) {
      // Later calls report the failure.
    }
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
  });
}

SSL_CTX* shared_ssl_ctx() {
  init_ssl_once();
  static std::unique_ptr<SSL_CTX, SslCtxFree> cached = [] {
    std::unique_ptr<SSL_CTX, SslCtxFree> ctx(SSL_CTX_new(TLS_client_method()));
    if (ctx) {
      SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
      load_trust(ctx.get());
    }
    return ctx;
  }();
  return cached.get();
}

bool is_ip_literal(const std::string& host) {
  struct in_addr v4{};
  struct in6_addr v6{};
  return inet_pton(AF_INET, host.c_str(), &v4) == 1 || inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

std::string build_request_head(const proxy::UpstreamCall& call, const ConnectTarget& target) {
  const std::string verb = call.method.empty() ? "GET" : call.method;
  std::string host_header = call.host_header;
  if (host_header.empty()) {
    host_header = target.host.find(':') != std::string::npos ? ("[" + target.host + "]") : target.host;
  }
  std::string wire;
  wire.reserve(256 + call.path_and_query.size());
  wire += verb;
  wire += " ";
  wire += call.path_and_query.empty() ? "/" : call.path_and_query;
  wire += " HTTP/1.1\r\nHost: ";
  wire += host_header;
  wire += "\r\nConnection: close\r\nAccept-Encoding: identity\r\n";

  bool has_user_agent = false;
  for (const auto& header : call.headers) {
    if (ascii_iequal(header.first, "host") || ascii_iequal(header.first, "connection") ||
        ascii_iequal(header.first, "accept-encoding") || ascii_iequal(header.first, "content-length")) {
      continue;
    }
    if (ascii_iequal(header.first, "user-agent")) has_user_agent = true;
    wire += header.first;
    wire += ": ";
    wire += header.second;
    wire += "\r\n";
  }
  if (!has_user_agent) {
    wire += "User-Agent: Mozilla/5.0 (compatible; Wormhole/";
    wire += server_version();
    wire += ")\r\n";
  }
  if (!call.body.empty() || verb == "POST" || verb == "PUT" || verb == "PATCH") {
    wire += "Content-Length: ";
    wire += std::to_string(call.body.size());
    wire += "\r\n";
  }
  wire += "\r\n";
  return wire;
}

}  // namespace

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call) {
  proxy::UpstreamReply reply;
  ConnectTarget target;
  if (!parse_connect(call.connect_url, target)) {
    reply.error = "The upstream URL is not an http or https URL this binary can fetch.";
    return reply;
  }

  const std::int64_t cap = call.max_body < 0 ? -1 : (call.max_body > 0 ? call.max_body : 256 * 1024);
  const std::string method = call.method.empty() ? "GET" : call.method;
  const std::string wire = build_request_head(call, target);

  if (target.https) {
    SSL_CTX* ctx = shared_ssl_ctx();
    if (ctx == nullptr) {
      reply.error = "TLS setup failed.";
      return reply;
    }
    OwnedSocket owned;
    if (!dial(target, call.resolved_addresses, owned, reply.error)) return reply;

    std::unique_ptr<SSL, SslFree> ssl(SSL_new(ctx));
    if (!ssl) {
      reply.error = "TLS setup failed.";
      return reply;
    }
    if (is_ip_literal(target.host)) {
      if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()), target.host.c_str()) != 1) {
        reply.error = "TLS setup failed.";
        return reply;
      }
    } else {
      if (SSL_set_tlsext_host_name(ssl.get(), target.host.c_str()) != 1 ||
          SSL_set1_host(ssl.get(), target.host.c_str()) != 1) {
        reply.error = "TLS setup failed.";
        return reply;
      }
    }
    BIO* bio = BIO_new_socket(static_cast<int>(owned.socket), BIO_NOCLOSE);
    if (bio == nullptr) {
      reply.error = "TLS setup failed.";
      return reply;
    }
    SSL_set_bio(ssl.get(), bio, bio);
    ERR_clear_error();
    if (SSL_connect(ssl.get()) != 1) {
      reply.error = "TLS handshake failed.";
      return reply;
    }
    TlsStream stream(ssl.get());
    if (!stream.write_all(wire) || (!call.body.empty() && !stream.write_all(call.body))) {
      reply.error = "The upstream request was not sent.";
      return reply;
    }
    read_response(stream, method, cap, reply);
    return reply;
  }

  OwnedSocket owned;
  if (!dial(target, call.resolved_addresses, owned, reply.error)) return reply;
  TcpStream stream(owned.socket);
  if (!stream.write_all(wire) || (!call.body.empty() && !stream.write_all(call.body))) {
    reply.error = "The upstream request was not sent.";
    return reply;
  }
  read_response(stream, method, cap, reply);
  return reply;
}

}  // namespace wormhole::http
