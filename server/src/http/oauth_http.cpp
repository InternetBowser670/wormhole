#include "oauth_http.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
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

constexpr std::size_t k_max_body = 1024 * 1024;
constexpr std::size_t k_max_headers = 64 * 1024;

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& ch : out) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'A' && c <= 'Z') ch = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

void set_timeouts(Socket socket) {
#ifdef _WIN32
  DWORD ms = 15000;
  setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
  setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
#else
  timeval tv{};
  tv.tv_sec = 15;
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

bool connect_timeout(Socket socket, const addrinfo* item) {
  if (!set_blocking(socket, false)) return false;
  const int rc = ::connect(socket, item->ai_addr, static_cast<int>(item->ai_addrlen));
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
  set_timeouts(socket);
  return true;
}

struct Url {
  bool https = false;
  std::string host;
  int port = 0;
  std::string path;
};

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

bool parse_url(std::string_view url, Url& out, std::string& error) {
  const auto scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    error = "url has no scheme";
    return false;
  }
  const std::string scheme = lower_copy(url.substr(0, scheme_end));
  if (scheme == "https") {
    out.https = true;
    out.port = 443;
  } else if (scheme == "http") {
    out.https = false;
    out.port = 80;
  } else {
    error = "url scheme is not http or https";
    return false;
  }
  std::string_view rest = url.substr(scheme_end + 3);
  const auto hash = rest.find('#');
  if (hash != std::string_view::npos) rest = rest.substr(0, hash);
  std::size_t auth_end = rest.size();
  const auto slash = rest.find('/');
  const auto question = rest.find('?');
  if (slash != std::string_view::npos && slash < auth_end) auth_end = slash;
  if (question != std::string_view::npos && question < auth_end) auth_end = question;
  const std::string_view authority = rest.substr(0, auth_end);
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    error = "url host is missing";
    return false;
  }
  if (authority.front() == '[') {
    const auto bracket = authority.find(']');
    if (bracket == std::string_view::npos || bracket == 1) {
      error = "url host is missing";
      return false;
    }
    out.host = std::string(authority.substr(1, bracket - 1));
    if (bracket + 1 < authority.size()) {
      if (authority[bracket + 1] != ':') {
        error = "url host is missing";
        return false;
      }
      if (!parse_port(authority.substr(bracket + 2), out.port)) {
        error = "url port is unreadable";
        return false;
      }
    }
  } else {
    const auto colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      out.host = std::string(authority.substr(0, colon));
      if (!parse_port(authority.substr(colon + 1), out.port)) {
        error = "url port is unreadable";
        return false;
      }
    } else {
      out.host = std::string(authority);
    }
  }
  if (out.host.empty()) {
    error = "url host is missing";
    return false;
  }
  const std::string_view path = rest.substr(auth_end);
  if (path.empty()) {
    out.path = "/";
  } else if (path.front() == '?') {
    out.path = "/";
    out.path.append(path);
  } else {
    out.path = std::string(path);
  }
  return true;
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
    while (!data.empty()) {
      const int chunk = data.size() > 16384 ? 16384 : static_cast<int>(data.size());
#ifdef _WIN32
      const int n = ::send(socket_, data.data(), chunk, 0);
#else
      const int n = ::send(socket_, data.data(), chunk, MSG_NOSIGNAL);
#endif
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
  std::size_t pulled = 0;

  bool fill() {
    if (failed) return false;
    if (eof) return false;
    char buf[4096];
    const int n = stream->read_some(buf, static_cast<int>(sizeof buf));
    if (n < 0) {
      failed = true;
      return false;
    }
    if (n == 0) {
      eof = true;
      return false;
    }
    if (pulled + static_cast<std::size_t>(n) > k_max_body + k_max_headers + 65536) {
      failed = true;
      return false;
    }
    pulled += static_cast<std::size_t>(n);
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

  bool read_line(std::string& line) {
    line.clear();
    while (true) {
      const auto nl = pending.find('\n');
      if (nl != std::string::npos) {
        line.append(pending, 0, nl + 1);
        pending.erase(0, nl + 1);
        if (!line.empty() && line.back() == '\n') line.pop_back();
        if (!line.empty() && line.back() == '\r') line.pop_back();
        return true;
      }
      if (!pending.empty()) {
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

bool parse_chunk_size(std::string_view line, std::size_t& size) {
  if (line.empty()) return false;
  const auto semi = line.find(';');
  if (semi != std::string_view::npos) line = line.substr(0, semi);
  while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
  if (line.empty() || line.size() > 8) return false;
  std::size_t value = 0;
  for (char ch : line) {
    const int nibble = hex_value(ch);
    if (nibble < 0) return false;
    value = (value << 4) | static_cast<std::size_t>(nibble);
  }
  size = value;
  return true;
}

bool read_chunked(Reader& reader, std::string& body, std::string& error) {
  while (true) {
    std::string line;
    if (!reader.read_line(line)) {
      error = "The chunked response ended early.";
      return false;
    }
    std::size_t size = 0;
    if (!parse_chunk_size(line, size)) {
      error = "A chunk size was unreadable.";
      return false;
    }
    if (size > k_max_body || body.size() > k_max_body - size) {
      error = "The response body exceeds 1 MiB.";
      return false;
    }
    if (size == 0) {
      while (true) {
        std::string trailer;
        if (!reader.read_line(trailer)) {
          error = "The chunked response ended early.";
          return false;
        }
        if (trailer.empty()) return true;
      }
    }
    if (body.size() + size > k_max_body) {
      error = "The response body exceeds 1 MiB.";
      return false;
    }
    if (!reader.take(size, body)) {
      error = "The chunked response ended early.";
      return false;
    }
    std::string crlf;
    if (!reader.take(2, crlf) || crlf != "\r\n") {
      error = "A chunk was not terminated.";
      return false;
    }
  }
}

bool read_response(Stream& stream, int& status, std::string& body, std::string& error) {
  Reader reader;
  reader.stream = &stream;
  std::string raw;
  while (raw.find("\r\n\r\n") == std::string::npos) {
    if (!reader.fill()) {
      error = "The response had no header.";
      return false;
    }
    raw.append(reader.pending);
    reader.pending.clear();
    if (raw.size() > k_max_headers) {
      error = "The response headers were too large.";
      return false;
    }
  }
  const auto header_end = raw.find("\r\n\r\n");
  const std::string header_block = raw.substr(0, header_end);
  reader.pending = raw.substr(header_end + 4);

  std::string status_line;
  bool chunked = false;
  bool saw_length = false;
  std::int64_t content_length = 0;
  std::size_t line_start = 0;
  bool first = true;
  while (line_start < header_block.size()) {
    auto line_end = header_block.find("\r\n", line_start);
    if (line_end == std::string::npos) line_end = header_block.size();
    const std::string line = header_block.substr(line_start, line_end - line_start);
    if (first) {
      status_line = line;
      first = false;
    } else if (!line.empty()) {
      const auto colon = line.find(':');
      if (colon != std::string::npos) {
        const std::string name = lower_copy(line.substr(0, colon));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        if (name == "transfer-encoding" && lower_copy(value).find("chunked") != std::string::npos) chunked = true;
        if (name == "content-length") {
          try {
            std::size_t used = 0;
            const long long parsed = std::stoll(value, &used, 10);
            if (used != value.size() || parsed < 0) {
              error = "Content-Length is unreadable.";
              return false;
            }
            if (saw_length && content_length != parsed) {
              error = "Content-Length is unreadable.";
              return false;
            }
            content_length = parsed;
            saw_length = true;
          } catch (...) {
            error = "Content-Length is unreadable.";
            return false;
          }
        }
      }
    }
    if (line_end == header_block.size()) break;
    line_start = line_end + 2;
  }
  const auto code_at = status_line.find(' ');
  if (code_at == std::string::npos) {
    error = "The status line was unreadable.";
    return false;
  }
  try {
    std::size_t used = 0;
    const int code = std::stoi(status_line.substr(code_at + 1), &used, 10);
    if (code < 100 || code > 599) {
      error = "The status line was unreadable.";
      return false;
    }
    status = code;
  } catch (...) {
    error = "The status line was unreadable.";
    return false;
  }

  body.clear();
  if (chunked) return read_chunked(reader, body, error);
  if (saw_length) {
    if (static_cast<std::uint64_t>(content_length) > k_max_body) {
      error = "The response body exceeds 1 MiB.";
      return false;
    }
    if (!reader.take(static_cast<std::size_t>(content_length), body)) {
      error = "The response body was incomplete.";
      return false;
    }
    return true;
  }
  body = std::move(reader.pending);
  reader.pending.clear();
  while (body.size() <= k_max_body) {
    char buf[4096];
    const int n = stream.read_some(buf, static_cast<int>(sizeof buf));
    if (n < 0) {
      error = "The response body was incomplete.";
      return false;
    }
    if (n == 0) return true;
    if (body.size() + static_cast<std::size_t>(n) > k_max_body) {
      error = "The response body exceeds 1 MiB.";
      return false;
    }
    body.append(buf, static_cast<std::size_t>(n));
  }
  error = "The response body exceeds 1 MiB.";
  return false;
}

std::string host_header_for(const Url& url) {
  std::string host = url.host;
  if (url.host.find(':') != std::string::npos) host = "[" + url.host + "]";
  const bool default_port = (url.https && url.port == 443) || (!url.https && url.port == 80);
  if (!default_port) host += ":" + std::to_string(url.port);
  return host;
}

std::string request_bytes(const Url& url, std::string_view method, std::string_view content_type, std::string_view body,
                          std::string_view authorization) {
  const std::string verb = method.empty() ? "GET" : std::string(method);
  std::string wire = verb;
  wire += " ";
  wire += url.path;
  wire += " HTTP/1.1\r\nHost: ";
  wire += host_header_for(url);
  wire += "\r\nConnection: close\r\nAccept: application/json\r\n";
  if (!authorization.empty()) {
    wire += "Authorization: ";
    wire += authorization;
    wire += "\r\n";
  }
  if (!content_type.empty()) {
    wire += "Content-Type: ";
    wire += content_type;
    wire += "\r\n";
  }
  if (!body.empty() || verb == "POST" || verb == "PUT" || verb == "PATCH") {
    wire += "Content-Length: ";
    wire += std::to_string(body.size());
    wire += "\r\n";
  }
  wire += "\r\n";
  wire.append(body);
  return wire;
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

bool dial(const Url& url, OwnedSocket& owned, std::string& error) {
  AddrInfo resolved;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  const std::string port_text = std::to_string(url.port);
  if (getaddrinfo(url.host.c_str(), port_text.c_str(), &hints, &resolved.info) != 0) {
    error = "The host did not resolve.";
    return false;
  }
  for (addrinfo* item = resolved.info; item != nullptr; item = item->ai_next) {
    OwnedSocket candidate;
    candidate.socket = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (candidate.socket == k_bad) continue;
    if (!connect_timeout(candidate.socket, item)) continue;
    owned.socket = candidate.socket;
    candidate.socket = k_bad;
    return true;
  }
  error = "The connection failed.";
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

SSL_CTX* shared_oauth_ssl_ctx() {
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

HttpResult https_request(const Url& url, std::string_view method, std::string_view content_type, std::string_view body,
                         std::string_view authorization) {
  HttpResult result;
  SSL_CTX* ctx = shared_oauth_ssl_ctx();
  if (ctx == nullptr) {
    result.error = "TLS setup failed.";
    return result;
  }
  OwnedSocket owned;
  if (!dial(url, owned, result.error)) return result;
  std::unique_ptr<SSL, SslFree> ssl(SSL_new(ctx));
  if (!ssl) {
    result.error = "TLS setup failed.";
    return result;
  }
  if (SSL_set_tlsext_host_name(ssl.get(), url.host.c_str()) != 1) {
    result.error = "TLS setup failed.";
    return result;
  }
  if (SSL_set1_host(ssl.get(), url.host.c_str()) != 1) {
    result.error = "TLS setup failed.";
    return result;
  }
  BIO* bio = BIO_new_socket(static_cast<int>(owned.socket), BIO_NOCLOSE);
  if (bio == nullptr) {
    result.error = "TLS setup failed.";
    return result;
  }
  SSL_set_bio(ssl.get(), bio, bio);
  ERR_clear_error();
  if (SSL_connect(ssl.get()) != 1) {
    result.error = "TLS handshake failed.";
    return result;
  }
  TlsStream stream(ssl.get());
  const std::string wire = request_bytes(url, method, content_type, body, authorization);
  if (!stream.write_all(wire)) {
    result.error = "The request was not sent.";
    return result;
  }
  if (!read_response(stream, result.status, result.body, result.error)) {
    result.status = 0;
    result.body.clear();
  }
  return result;
}

HttpResult http_plain(const Url& url, std::string_view method, std::string_view content_type, std::string_view body,
                      std::string_view authorization) {
  HttpResult result;
  OwnedSocket owned;
  if (!dial(url, owned, result.error)) return result;
  TcpStream stream(owned.socket);
  const std::string wire = request_bytes(url, method, content_type, body, authorization);
  if (!stream.write_all(wire)) {
    result.error = "The request was not sent.";
    return result;
  }
  if (!read_response(stream, result.status, result.body, result.error)) {
    result.status = 0;
    result.body.clear();
  }
  return result;
}

}  // namespace

HttpResult http_request(std::string_view url, std::string_view method, std::string_view content_type,
                        std::string_view body, std::string_view authorization) {
  HttpResult result;
  Url parsed;
  if (!parse_url(url, parsed, result.error)) return result;
  if (parsed.https) return https_request(parsed, method, content_type, body, authorization);
  return http_plain(parsed, method, content_type, body, authorization);
}

}  // namespace wormhole::http
