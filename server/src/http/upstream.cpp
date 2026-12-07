#include "upstream.hpp"
#include "h2.hpp"
#include "inflate.hpp"
#include "version.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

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

bool connect_timeout(Socket socket, const sockaddr* addr, int addrlen, int timeout_ms = 5000) {
  if (!set_blocking(socket, false)) return false;
  const int rc = ::connect(socket, addr, addrlen);
  if (rc != 0) {
    const int err = last_error();
    if (!connect_in_progress(err)) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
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

class TcpStream : public H2Stream {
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

class TlsStream : public H2Stream {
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

// OpenSSL BIO adapter over H2Stream so TLS-over-TLS works through https:// egress peers.
int bio_stream_write(BIO* bio, const char* data, int len) {
  if (bio == nullptr || data == nullptr || len < 0) return -1;
  auto* stream = static_cast<H2Stream*>(BIO_get_data(bio));
  if (stream == nullptr) return -1;
  if (!stream->write_all(std::string_view(data, static_cast<std::size_t>(len)))) return -1;
  return len;
}

int bio_stream_read(BIO* bio, char* data, int len) {
  if (bio == nullptr || data == nullptr || len < 0) return -1;
  auto* stream = static_cast<H2Stream*>(BIO_get_data(bio));
  if (stream == nullptr) return -1;
  return stream->read_some(data, len);
}

long bio_stream_ctrl(BIO* /*bio*/, int cmd, long /*num*/, void* /*ptr*/) {
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

int bio_stream_create(BIO* bio) {
  BIO_set_init(bio, 1);
  return 1;
}

int bio_stream_destroy(BIO* bio) {
  if (bio != nullptr) BIO_set_data(bio, nullptr);
  return 1;
}

const BIO_METHOD* stream_bio_method() {
  static BIO_METHOD* method = [] {
    BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "wormhole_h2stream");
    if (m != nullptr) {
      BIO_meth_set_write(m, bio_stream_write);
      BIO_meth_set_read(m, bio_stream_read);
      BIO_meth_set_ctrl(m, bio_stream_ctrl);
      BIO_meth_set_create(m, bio_stream_create);
      BIO_meth_set_destroy(m, bio_stream_destroy);
    }
    return m;
  }();
  return method;
}

struct Reader {
  H2Stream* stream = nullptr;
  std::string pending;
  std::size_t pos = 0;
  bool eof = false;
  bool failed = false;

  std::size_t avail() const { return pending.size() - pos; }
  std::string_view view() const { return std::string_view(pending.data() + pos, pending.size() - pos); }

  void compact_if_needed() {
    if (pos == 0) return;
    if (pos >= pending.size()) {
      pending.clear();
      pos = 0;
    } else if (pos >= 32768) {
      pending.erase(0, pos);
      pos = 0;
    }
  }

  bool fill() {
    if (failed || eof) return false;
    if (pos >= pending.size()) {
      pending.clear();
      pos = 0;
    }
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
    while (avail() < n) {
      if (!fill()) return false;
    }
    out.append(pending.data() + pos, n);
    pos += n;
    compact_if_needed();
    return true;
  }

  bool read_line(std::string& line, bool& too_long) {
    line.clear();
    too_long = false;
    while (true) {
      const std::string_view cur = view();
      const auto nl = cur.find('\n');
      if (nl != std::string_view::npos) {
        if (line.size() + nl > k_max_chunk_line) {
          too_long = true;
          return false;
        }
        line.append(cur.data(), nl + 1);
        pos += nl + 1;
        compact_if_needed();
        if (!line.empty() && line.back() == '\n') line.pop_back();
        if (!line.empty() && line.back() == '\r') line.pop_back();
        return true;
      }
      if (!cur.empty()) {
        if (line.size() + cur.size() > k_max_chunk_line) {
          too_long = true;
          return false;
        }
        line.append(cur.data(), cur.size());
        pending.clear();
        pos = 0;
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
      const std::int64_t buffered = static_cast<std::int64_t>(body.size() + reader.avail());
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

struct Http1ResponseMeta {
  bool can_keep_alive = false;
  bool got_any_bytes = false;
};

bool header_has_token_ci(std::string_view value, std::string_view token) {
  std::size_t pos = 0;
  while (pos < value.size()) {
    auto comma = value.find(',', pos);
    if (comma == std::string_view::npos) comma = value.size();
    std::string_view part = value.substr(pos, comma - pos);
    while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
    while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
    if (ascii_iequal(part, token)) return true;
    if (comma == value.size()) break;
    pos = comma + 1;
  }
  return false;
}

void read_response(H2Stream& stream, std::string_view method, std::int64_t cap, proxy::UpstreamReply& reply,
                   Http1ResponseMeta* meta = nullptr) {
  Reader reader;
  reader.stream = &stream;
  reader.pending.reserve(4096);
  std::size_t scan_from = 0;
  std::size_t header_end = std::string::npos;
  while (header_end == std::string::npos) {
    if (!reader.fill()) break;
    header_end = reader.pending.find("\r\n\r\n", scan_from);
    if (header_end == std::string::npos) {
      scan_from = reader.pending.size() >= 3 ? reader.pending.size() - 3 : 0;
      if (reader.pending.size() > k_max_headers) {
        if (meta != nullptr) meta->got_any_bytes = true;
        reply.error = "The upstream headers were too large.";
        return;
      }
    }
  }
  if (meta != nullptr) {
    meta->got_any_bytes = !reader.pending.empty();
  }
  if (header_end == std::string::npos) {
    reply.error = "The upstream response had no header.";
    return;
  }

  const std::string_view header_block(reader.pending.data(), header_end);
  reader.pos = header_end + 4;

  std::string_view status_line;
  bool chunked = false;
  bool saw_length = false;
  std::int64_t content_length = -1;
  bool conn_close = false;
  bool conn_keep_alive = false;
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
          std::string_view cl_sv = value;
          while (!cl_sv.empty() && (cl_sv.front() == ' ' || cl_sv.front() == '\t')) cl_sv.remove_prefix(1);
          while (!cl_sv.empty() && (cl_sv.back() == ' ' || cl_sv.back() == '\t')) cl_sv.remove_suffix(1);
          long long parsed = -1;
          const char* const cl_end = cl_sv.data() + cl_sv.size();
          const auto fc = std::from_chars(cl_sv.data(), cl_end, parsed, 10);
          if (cl_sv.empty() || fc.ec != std::errc{} || fc.ptr != cl_end || parsed < 0) {
            reply.error = "The upstream Content-Length was unreadable.";
            return;
          }
          if (saw_length && content_length != parsed) {
            reply.error = "The upstream Content-Length was unreadable.";
            return;
          }
          content_length = parsed;
          saw_length = true;
        } else if (ascii_iequal(name, "connection")) {
          if (header_has_token_ci(value, "close")) conn_close = true;
          if (header_has_token_ci(value, "keep-alive")) conn_keep_alive = true;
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
  {
    const std::string_view code_sv = status_line.substr(code_start + 1);
    int code = 0;
    const auto fc = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code, 10);
    if (fc.ec != std::errc{} || (fc.ptr - code_sv.data()) != 3 || code < 100 || code > 599) {
      reply.error = "The upstream status line was unreadable.";
      return;
    }
    reply.status = code;
  }

  const bool is_http11 = status_line.rfind("HTTP/1.1", 0) == 0;
  const bool proto_keep_alive = is_http11 ? !conn_close : (!conn_close && conn_keep_alive);

  if (ascii_iequal(method, "HEAD") || (reply.status >= 100 && reply.status < 200) || reply.status == 204 ||
      reply.status == 304) {
    reply.bytes_read = 0;
    reply.body.clear();
    if (meta != nullptr && reply.status >= 200 && proto_keep_alive && reader.avail() == 0) {
      meta->can_keep_alive = true;
    }
    return;
  }

  if (chunked) {
    if (!read_chunked(reader, cap, reply)) {
      reply.status = 0;
      reply.body.clear();
      return;
    }
    if (meta != nullptr && !reply.too_big && proto_keep_alive && reader.avail() == 0) {
      meta->can_keep_alive = true;
    }
    return;
  }

  if (saw_length) {
    if (cap >= 0 && content_length > cap) {
      const std::int64_t buffered = static_cast<std::int64_t>(reader.avail());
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
    if (meta != nullptr && proto_keep_alive && reader.avail() == 0) {
      meta->can_keep_alive = true;
    }
    return;
  }

  std::string body(reader.pending.data() + reader.pos, reader.avail());
  reader.pending.clear();
  reader.pos = 0;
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

bool bind_source(Socket sock, int family, const char* source_ip, bool freebind) {
#ifdef IP_BIND_ADDRESS_NO_PORT
  {
    const int one = 1;
    setsockopt(sock, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, reinterpret_cast<const char*>(&one), sizeof one);
  }
#endif
  if (family == 4) {
    sockaddr_in src4{};
    if (inet_pton(AF_INET, source_ip, &src4.sin_addr) != 1) return false;
    src4.sin_family = AF_INET;
    src4.sin_port = 0;
#ifdef IP_FREEBIND
    if (freebind) {
      const int one = 1;
      setsockopt(sock, IPPROTO_IP, IP_FREEBIND, reinterpret_cast<const char*>(&one), sizeof one);
    }
#else
    (void)freebind;
#endif
    return ::bind(sock, reinterpret_cast<const sockaddr*>(&src4), static_cast<int>(sizeof src4)) == 0;
  }
  if (family == 6) {
    sockaddr_in6 src6{};
    if (inet_pton(AF_INET6, source_ip, &src6.sin6_addr) != 1) return false;
    src6.sin6_family = AF_INET6;
    src6.sin6_port = 0;
    if (freebind) {
#ifdef IPV6_FREEBIND
      const int one = 1;
      setsockopt(sock, IPPROTO_IPV6, IPV6_FREEBIND, reinterpret_cast<const char*>(&one), sizeof one);
#elif defined(IP_FREEBIND)
      const int one = 1;
      setsockopt(sock, IPPROTO_IP, IP_FREEBIND, reinterpret_cast<const char*>(&one), sizeof one);
#endif
    }
    return ::bind(sock, reinterpret_cast<const sockaddr*>(&src6), static_cast<int>(sizeof src6)) == 0;
  }
  return false;
}

bool dial_numeric_bound(int family, const char* numeric, int port, const char* source_ip, bool freebind,
                        OwnedSocket& owned, bool& bind_failed, int timeout_ms = 5000) {
  bind_failed = false;
  if (family == 4) {
    sockaddr_in addr4{};
    if (inet_pton(AF_INET, numeric, &addr4.sin_addr) != 1) return false;
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(static_cast<std::uint16_t>(port));
    OwnedSocket candidate;
    candidate.socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (candidate.socket == k_bad) return false;
    if (source_ip != nullptr && *source_ip != '\0') {
      if (!bind_source(candidate.socket, 4, source_ip, freebind)) {
        bind_failed = true;
        return false;
      }
    }
    if (connect_timeout(candidate.socket, reinterpret_cast<const sockaddr*>(&addr4), static_cast<int>(sizeof addr4),
                        timeout_ms)) {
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
    if (candidate.socket == k_bad) return false;
    if (source_ip != nullptr && *source_ip != '\0') {
      if (!bind_source(candidate.socket, 6, source_ip, freebind)) {
        bind_failed = true;
        return false;
      }
    }
    if (connect_timeout(candidate.socket, reinterpret_cast<const sockaddr*>(&addr6), static_cast<int>(sizeof addr6),
                        timeout_ms)) {
      owned.socket = candidate.socket;
      candidate.socket = k_bad;
      return true;
    }
    return false;
  }
  return false;
}

bool resolve_destinations(const ConnectTarget& target, const std::vector<guard::Address>& pinned_addresses,
                          std::vector<guard::Address>& destinations, int& family_mask, std::string& error) {
  destinations.clear();
  family_mask = 0;

  if (!pinned_addresses.empty()) {
    destinations = pinned_addresses;
  } else {
    sockaddr_in addr4{};
    sockaddr_in6 addr6{};
    if (inet_pton(AF_INET, target.host.c_str(), &addr4.sin_addr) == 1) {
      destinations.push_back(guard::Address{4, target.host});
    } else if (inet_pton(AF_INET6, target.host.c_str(), &addr6.sin6_addr) == 1) {
      destinations.push_back(guard::Address{6, target.host});
    } else {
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
        char numeric[INET6_ADDRSTRLEN] = {};
        if (item->ai_family == AF_INET) {
          const auto* sin = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
          if (inet_ntop(AF_INET, &sin->sin_addr, numeric, sizeof numeric) != nullptr) {
            destinations.push_back(guard::Address{4, numeric});
          }
        } else if (item->ai_family == AF_INET6) {
          const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(item->ai_addr);
          if (inet_ntop(AF_INET6, &sin6->sin6_addr, numeric, sizeof numeric) != nullptr) {
            destinations.push_back(guard::Address{6, numeric});
          }
        }
      }
      if (destinations.empty()) {
        error = "The upstream host did not resolve.";
        return false;
      }
    }
  }

  for (const guard::Address& addr : destinations) {
    if (addr.family == 4) family_mask |= kFamilyV4;
    if (addr.family == 6) family_mask |= kFamilyV6;
  }
  if (family_mask == 0) {
    error = "The upstream connection failed.";
    return false;
  }
  return true;
}

bool dial_direct(const std::vector<guard::Address>& destinations, int port, int required_family,
                 const char* source_ip, bool freebind, OwnedSocket& owned, bool& bind_failed,
                 std::string* connected_ip = nullptr) {
  bind_failed = false;
  for (const guard::Address& addr : destinations) {
    if (required_family != 0 && addr.family != required_family) continue;
    bool this_bind_failed = false;
    if (dial_numeric_bound(addr.family, addr.numeric.c_str(), port, source_ip, freebind, owned, this_bind_failed)) {
      if (connected_ip != nullptr) *connected_ip = addr.numeric;
      return true;
    }
    if (this_bind_failed) {
      bind_failed = true;
      return false;
    }
  }
  return false;
}

bool dial_peer_host(const std::string& host, int port, OwnedSocket& owned, int timeout_ms = 5000) {
  sockaddr_in addr4{};
  sockaddr_in6 addr6{};
  bool unused = false;
  if (inet_pton(AF_INET, host.c_str(), &addr4.sin_addr) == 1) {
    return dial_numeric_bound(4, host.c_str(), port, nullptr, false, owned, unused, timeout_ms);
  }
  if (inet_pton(AF_INET6, host.c_str(), &addr6.sin6_addr) == 1) {
    return dial_numeric_bound(6, host.c_str(), port, nullptr, false, owned, unused, timeout_ms);
  }
  AddrInfo resolved;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  const std::string port_text = std::to_string(port);
  if (getaddrinfo(host.c_str(), port_text.c_str(), &hints, &resolved.info) != 0) {
    return false;
  }
  for (addrinfo* item = resolved.info; item != nullptr; item = item->ai_next) {
    OwnedSocket candidate;
    candidate.socket = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (candidate.socket == k_bad) continue;
    if (!connect_timeout(candidate.socket, item->ai_addr, static_cast<int>(item->ai_addrlen), timeout_ms)) continue;
    owned.socket = candidate.socket;
    candidate.socket = k_bad;
    return true;
  }
  return false;
}

int parse_retry_after_value(std::string_view value) {
  const std::string trimmed = trim_ows(value);
  if (trimmed.empty() || trimmed.size() > 6) return 0;
  int seconds = 0;
  for (char ch : trimmed) {
    if (ch < '0' || ch > '9') return 0;
    seconds = seconds * 10 + (ch - '0');
    if (seconds > 3600) return 3600;
  }
  return seconds;
}

int parse_retry_after_headers(const proxy::Headers& headers) {
  for (const auto& header : headers) {
    if (ascii_iequal(header.first, "retry-after")) {
      const int val = parse_retry_after_value(header.second);
      if (val > 0) return val;
    }
  }
  return 0;
}

bool read_exact_stream(H2Stream& stream, char* dst, std::size_t n) {
  std::size_t got = 0;
  while (got < n) {
    const int k = stream.read_some(dst + got, static_cast<int>(n - got));
    if (k <= 0) return false;
    got += static_cast<std::size_t>(k);
  }
  return true;
}

bool establish_socks5_tunnel(H2Stream& stream, const EgressCandidate& cand, const ConnectTarget& target,
                             const std::vector<guard::Address>& destinations) {
  const bool has_auth = !cand.peer_username.empty() || !cand.peer_password.empty();
  if (cand.peer_username.size() > 255 || cand.peer_password.size() > 255) return false;

  // 1. Greeting: offer no-auth (0x00) and optionally user/pass (0x02).
  std::string greet;
  greet.push_back(0x05);
  if (has_auth) {
    greet.push_back(0x02);
    greet.push_back(0x00);
    greet.push_back(0x02);
  } else {
    greet.push_back(0x01);
    greet.push_back(0x00);
  }
  if (!stream.write_all(greet)) return false;

  char method_reply[2] = {};
  if (!read_exact_stream(stream, method_reply, 2) || method_reply[0] != 0x05) return false;
  const unsigned char chosen_method = static_cast<unsigned char>(method_reply[1]);
  if (chosen_method == 0xFF) return false;

  // 2. RFC 1929 username/password authentication if selected.
  if (chosen_method == 0x02) {
    if (!has_auth) return false;
    std::string auth;
    auth.reserve(3 + cand.peer_username.size() + cand.peer_password.size());
    auth.push_back(0x01);
    auth.push_back(static_cast<char>(cand.peer_username.size()));
    auth.append(cand.peer_username);
    auth.push_back(static_cast<char>(cand.peer_password.size()));
    auth.append(cand.peer_password);
    if (!stream.write_all(auth)) return false;
    char auth_reply[2] = {};
    if (!read_exact_stream(stream, auth_reply, 2) || auth_reply[1] != 0x00) return false;
  } else if (chosen_method != 0x00) {
    return false;
  }

  // 3. CONNECT request. Use pinned IP for socks5:// when available, or hostname for socks5h://.
  std::string req;
  req.push_back(0x05);  // VER
  req.push_back(0x01);  // CMD = CONNECT
  req.push_back(0x00);  // RSV

  bool encoded_dest = false;
  struct in_addr v4{};
  struct in6_addr v6{};
  if (cand.peer_protocol == EgressPeerProtocol::Socks5 && !destinations.empty()) {
    const guard::Address& dst = destinations.front();
    if (dst.family == 4 && inet_pton(AF_INET, dst.numeric.c_str(), &v4) == 1) {
      req.push_back(0x01);
      req.append(reinterpret_cast<const char*>(&v4), 4);
      encoded_dest = true;
    } else if (dst.family == 6 && inet_pton(AF_INET6, dst.numeric.c_str(), &v6) == 1) {
      req.push_back(0x04);
      req.append(reinterpret_cast<const char*>(&v6), 16);
      encoded_dest = true;
    }
  }
  if (!encoded_dest) {
    if (inet_pton(AF_INET, target.host.c_str(), &v4) == 1) {
      req.push_back(0x01);
      req.append(reinterpret_cast<const char*>(&v4), 4);
    } else if (inet_pton(AF_INET6, target.host.c_str(), &v6) == 1) {
      req.push_back(0x04);
      req.append(reinterpret_cast<const char*>(&v6), 16);
    } else {
      if (target.host.empty() || target.host.size() > 255) return false;
      req.push_back(0x03);
      req.push_back(static_cast<char>(target.host.size()));
      req.append(target.host);
    }
  }
  req.push_back(static_cast<char>((target.port >> 8) & 0xff));
  req.push_back(static_cast<char>(target.port & 0xff));
  if (!stream.write_all(req)) return false;

  // 4. Read CONNECT reply: VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR BND.PORT(2).
  char head[4] = {};
  if (!read_exact_stream(stream, head, 4) || head[0] != 0x05) return false;
  const unsigned char rep = static_cast<unsigned char>(head[1]);
  const unsigned char atyp = static_cast<unsigned char>(head[3]);

  std::size_t addr_len = 0;
  if (atyp == 0x01) {
    addr_len = 4;
  } else if (atyp == 0x04) {
    addr_len = 16;
  } else if (atyp == 0x03) {
    char dlen = 0;
    if (!read_exact_stream(stream, &dlen, 1)) return false;
    addr_len = static_cast<unsigned char>(dlen);
  } else {
    return false;
  }
  std::string discard(addr_len + 2, '\0');
  if (!read_exact_stream(stream, discard.data(), discard.size())) return false;
  return rep == 0x00;
}

class PrefixedH2Stream final : public H2Stream {
 public:
  PrefixedH2Stream(H2Stream& inner, std::string prefix)
      : inner_(inner), prefix_(std::move(prefix)) {}

  int read_some(char* dest, int cap) override {
    if (off_ < prefix_.size()) {
      const std::size_t avail = prefix_.size() - off_;
      const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(cap));
      std::memcpy(dest, prefix_.data() + off_, take);
      off_ += take;
      if (off_ >= prefix_.size()) {
        prefix_.clear();
        off_ = 0;
      }
      return static_cast<int>(take);
    }
    return inner_.read_some(dest, cap);
  }

  bool write_all(std::string_view data) override { return inner_.write_all(data); }

 private:
  H2Stream& inner_;
  std::string prefix_;
  std::size_t off_ = 0;
};

bool establish_peer_connect_tunnel(H2Stream& stream, const ConnectTarget& target, const std::string& peer_auth,
                                   int& peer_status, int& peer_retry_after, std::string& leftover) {
  peer_status = 0;
  peer_retry_after = 0;
  leftover.clear();
  const std::string host_fmt =
      target.host.find(':') != std::string::npos ? ("[" + target.host + "]") : target.host;
  const std::string authority = host_fmt + ":" + std::to_string(target.port);
  std::string req;
  req.reserve(128 + authority.size() * 2 + peer_auth.size());
  req += "CONNECT ";
  req += authority;
  req += " HTTP/1.1\r\nHost: ";
  req += authority;
  req += "\r\nProxy-Connection: close\r\n";
  if (!peer_auth.empty()) {
    req += "Proxy-Authorization: ";
    req += peer_auth;
    req += "\r\n";
  }
  req += "\r\n";

  if (!stream.write_all(req)) return false;

  leftover.reserve(512);
  std::size_t scan_from = 0;
  std::size_t hdr_end = std::string::npos;
  char buf[4096];
  while (hdr_end == std::string::npos) {
    const int n = stream.read_some(buf, static_cast<int>(sizeof buf));
    if (n <= 0) return false;
    leftover.append(buf, static_cast<std::size_t>(n));
    hdr_end = leftover.find("\r\n\r\n", scan_from);
    if (hdr_end == std::string::npos) {
      if (leftover.size() > 64 * 1024) return false;
      scan_from = leftover.size() >= 3 ? leftover.size() - 3 : 0;
    }
  }
  if (hdr_end > 64 * 1024) return false;

  const std::string_view header_block(leftover.data(), hdr_end);
  const auto first_end = header_block.find("\r\n");
  const std::string_view status_line =
      first_end == std::string_view::npos ? header_block : header_block.substr(0, first_end);
  const auto sp = status_line.find(' ');
  if (sp == std::string_view::npos) return false;
  {
    const std::string_view code_sv = status_line.substr(sp + 1);
    int code = 0;
    const auto fc = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code, 10);
    if (fc.ec != std::errc{} || (fc.ptr - code_sv.data()) != 3 || code < 100 || code > 599) return false;
    peer_status = code;
  }

  if (first_end != std::string_view::npos) {
    std::size_t pos = first_end + 2;
    while (pos < header_block.size()) {
      auto next = header_block.find("\r\n", pos);
      if (next == std::string_view::npos) next = header_block.size();
      const std::string_view line = header_block.substr(pos, next - pos);
      const auto colon = line.find(':');
      if (colon != std::string_view::npos && ascii_iequal(line.substr(0, colon), "retry-after")) {
        peer_retry_after = parse_retry_after_value(line.substr(colon + 1));
      }
      if (next == header_block.size()) break;
      pos = next + 2;
    }
  }
  leftover.erase(0, hdr_end + 4);
  return peer_status >= 200 && peer_status < 300;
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

void configure_browser_tls(SSL_CTX* ctx, bool enable_h2) {
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                               SSL_OP_NO_COMPRESSION);
  SSL_CTX_set_ciphersuites(
      ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
  SSL_CTX_set_cipher_list(
      ctx,
      "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305");
  if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256:P-384") != 1) {
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384");
  }
  SSL_CTX_set1_sigalgs_list(
      ctx,
      "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:rsa_pkcs1_sha512");
  SSL_CTX_set_tlsext_status_type(ctx, TLSEXT_STATUSTYPE_ocsp);

  if (enable_h2) {
    static constexpr unsigned char kAlpnH2[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    SSL_CTX_set_alpn_protos(ctx, kAlpnH2, sizeof kAlpnH2);
  } else {
    static constexpr unsigned char kAlpnH1[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    SSL_CTX_set_alpn_protos(ctx, kAlpnH1, sizeof kAlpnH1);
  }
}

SSL_CTX* make_ssl_ctx(bool browser_profile, bool enable_h2) {
  SSL_CTX* raw = SSL_CTX_new(TLS_client_method());
  if (raw == nullptr) return nullptr;
  SSL_CTX_set_verify(raw, SSL_VERIFY_PEER, nullptr);
  load_trust(raw);
  if (browser_profile) {
    configure_browser_tls(raw, enable_h2);
  } else if (enable_h2) {
    static constexpr unsigned char kAlpnH2[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    SSL_CTX_set_alpn_protos(raw, kAlpnH2, sizeof kAlpnH2);
  }
  return raw;
}

SSL_CTX* shared_ssl_ctx(bool browser_profile, bool enable_h2) {
  init_ssl_once();
  if (browser_profile && enable_h2) {
    static std::unique_ptr<SSL_CTX, SslCtxFree> c(make_ssl_ctx(true, true));
    return c.get();
  }
  if (browser_profile && !enable_h2) {
    static std::unique_ptr<SSL_CTX, SslCtxFree> c(make_ssl_ctx(true, false));
    return c.get();
  }
  if (!browser_profile && enable_h2) {
    static std::unique_ptr<SSL_CTX, SslCtxFree> c(make_ssl_ctx(false, true));
    return c.get();
  }
  static std::unique_ptr<SSL_CTX, SslCtxFree> c(make_ssl_ctx(false, false));
  return c.get();
}

// Per-origin TLS session resumption cache for realistic browser PSK/ticket reuse.
class TlsSessionCache {
 public:
  ~TlsSessionCache() {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& [k, sess] : sessions_) {
      SSL_SESSION_free(sess);
    }
    sessions_.clear();
  }

  void apply(const std::string& key, SSL* ssl) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = sessions_.find(key);
    if (it != sessions_.end() && it->second != nullptr) {
      SSL_set_session(ssl, it->second);
    }
  }

  void store(const std::string& key, SSL* ssl) {
    SSL_SESSION* sess = SSL_get1_session(ssl);
    if (sess == nullptr) return;
    if (!SSL_SESSION_is_resumable(sess)) {
      SSL_SESSION_free(sess);
      return;
    }
    std::lock_guard<std::mutex> lock(mu_);
    auto it = sessions_.find(key);
    if (it != sessions_.end()) {
      SSL_SESSION_free(it->second);
      it->second = sess;
      return;
    }
    if (sessions_.size() >= 256) {
      auto victim = sessions_.begin();
      SSL_SESSION_free(victim->second);
      sessions_.erase(victim);
    }
    sessions_.emplace(key, sess);
  }

 private:
  std::mutex mu_;
  std::unordered_map<std::string, SSL_SESSION*> sessions_;
};

TlsSessionCache& tls_session_cache() {
  static TlsSessionCache cache;
  return cache;
}

struct PoolKey {
  std::string pinned_ip;
  int port = 0;
  bool is_tls = false;
  std::string sni_host;
  std::string egress_route;

  bool operator==(const PoolKey& o) const noexcept {
    return port == o.port && is_tls == o.is_tls && pinned_ip == o.pinned_ip && sni_host == o.sni_host &&
           egress_route == o.egress_route;
  }
};

struct PoolKeyHash {
  std::size_t operator()(const PoolKey& k) const noexcept {
    std::size_t h = std::hash<std::string>{}(k.pinned_ip);
    auto mix = [&](std::size_t v) {
      h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    };
    mix(static_cast<std::size_t>(k.port));
    mix(static_cast<std::size_t>(k.is_tls));
    mix(std::hash<std::string>{}(k.sni_host));
    mix(std::hash<std::string>{}(k.egress_route));
    return h;
  }
};

struct PooledConn {
  Socket sock = k_bad;
  std::unique_ptr<SSL, SslFree> peer_ssl;
  std::unique_ptr<TlsStream> peer_tls_stream;
  std::unique_ptr<SSL, SslFree> ssl;
  std::chrono::steady_clock::time_point last_used;

  PooledConn() = default;
  PooledConn(const PooledConn&) = delete;
  PooledConn& operator=(const PooledConn&) = delete;
  PooledConn(PooledConn&& other) noexcept
      : sock(other.sock),
        peer_ssl(std::move(other.peer_ssl)),
        peer_tls_stream(std::move(other.peer_tls_stream)),
        ssl(std::move(other.ssl)),
        last_used(other.last_used) {
    other.sock = k_bad;
  }
  PooledConn& operator=(PooledConn&& other) noexcept {
    if (this != &other) {
      reset();
      sock = other.sock;
      peer_ssl = std::move(other.peer_ssl);
      peer_tls_stream = std::move(other.peer_tls_stream);
      ssl = std::move(other.ssl);
      last_used = other.last_used;
      other.sock = k_bad;
    }
    return *this;
  }
  ~PooledConn() { reset(); }

  void reset() {
    ssl.reset();
    peer_tls_stream.reset();
    peer_ssl.reset();
    if (sock != k_bad) {
      close_socket(sock);
      sock = k_bad;
    }
  }
};

bool is_socket_idle_alive(Socket sock) {
  if (sock == k_bad) return false;
#ifdef _WIN32
  WSAPOLLFD pfd{};
  pfd.fd = sock;
  pfd.events = POLLIN;
  const int rc = WSAPoll(&pfd, 1, 0);
  if (rc < 0) return false;
  if (rc == 0) return true;
  if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return false;
  if ((pfd.revents & POLLIN) != 0) {
    char b = 0;
    const int peek = ::recv(sock, &b, 1, MSG_PEEK);
    if (peek == 0) return false;
    if (peek < 0 && WSAGetLastError() != WSAEWOULDBLOCK) return false;
    if (peek > 0) return false;
  }
  return true;
#else
  pollfd pfd{};
  pfd.fd = sock;
  pfd.events = POLLIN;
  int rc = 0;
  do {
    rc = ::poll(&pfd, 1, 0);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) return false;
  if (rc == 0) return true;
  if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return false;
  if ((pfd.revents & POLLIN) != 0) {
    char b = 0;
    const ssize_t peek = ::recv(sock, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    if (peek == 0) return false;
    if (peek < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
    if (peek > 0) return false;
  }
  return true;
#endif
}

bool is_pooled_conn_alive(const PooledConn& conn) {
  if (conn.ssl && SSL_pending(conn.ssl.get()) > 0) return false;
  if (conn.peer_ssl && SSL_pending(conn.peer_ssl.get()) > 0) return false;
  return is_socket_idle_alive(conn.sock);
}

class Http1Pool {
 public:
  static constexpr std::size_t kMaxTotal = 128;
  static constexpr std::size_t kMaxPerKey = 8;
  static constexpr auto kIdleTtl = std::chrono::seconds(30);

  bool acquire(const PoolKey& key, PooledConn& out) {
    const auto now = std::chrono::steady_clock::now();
    for (;;) {
      PooledConn candidate;
      {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = buckets_.find(key);
        if (it == buckets_.end() || it->second.empty()) return false;
        auto& vec = it->second;
        while (!vec.empty()) {
          PooledConn back = std::move(vec.back());
          vec.pop_back();
          --total_;
          if (now - back.last_used <= kIdleTtl) {
            candidate = std::move(back);
            break;
          }
        }
        if (vec.empty()) buckets_.erase(it);
      }
      if (candidate.sock == k_bad) return false;
      if (is_pooled_conn_alive(candidate)) {
        out = std::move(candidate);
        return true;
      }
    }
  }

  bool acquire_any(const std::vector<guard::Address>& destinations, int port, bool is_tls,
                   const std::string& sni_host, const std::string& egress_route, int required_family,
                   PoolKey& out_key, PooledConn& out_conn) {
    for (const guard::Address& addr : destinations) {
      if (required_family != 0 && addr.family != required_family) continue;
      PoolKey k{addr.numeric, port, is_tls, sni_host, egress_route};
      if (acquire(k, out_conn)) {
        out_key = std::move(k);
        return true;
      }
    }
    return false;
  }

  void release(const PoolKey& key, PooledConn conn) {
    if (conn.sock == k_bad) return;
    conn.last_used = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mu_);
    prune_expired_locked(conn.last_used);
    auto& vec = buckets_[key];
    if (vec.size() >= kMaxPerKey) {
      vec.erase(vec.begin());
      --total_;
    }
    while (total_ >= kMaxTotal && !buckets_.empty()) {
      evict_oldest_locked();
    }
    vec.push_back(std::move(conn));
    ++total_;
  }

 private:
  void prune_expired_locked(std::chrono::steady_clock::time_point now) {
    for (auto it = buckets_.begin(); it != buckets_.end();) {
      auto& vec = it->second;
      std::size_t keep = 0;
      for (std::size_t i = 0; i < vec.size(); ++i) {
        if (now - vec[i].last_used <= kIdleTtl) {
          if (keep != i) vec[keep] = std::move(vec[i]);
          ++keep;
        } else {
          --total_;
        }
      }
      vec.resize(keep);
      if (vec.empty()) {
        it = buckets_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void evict_oldest_locked() {
    auto oldest_it = buckets_.end();
    std::size_t oldest_idx = 0;
    auto oldest_ts = std::chrono::steady_clock::time_point::max();
    for (auto it = buckets_.begin(); it != buckets_.end(); ++it) {
      for (std::size_t i = 0; i < it->second.size(); ++i) {
        if (it->second[i].last_used < oldest_ts) {
          oldest_ts = it->second[i].last_used;
          oldest_it = it;
          oldest_idx = i;
        }
      }
    }
    if (oldest_it != buckets_.end()) {
      oldest_it->second.erase(oldest_it->second.begin() + static_cast<std::ptrdiff_t>(oldest_idx));
      --total_;
      if (oldest_it->second.empty()) buckets_.erase(oldest_it);
    }
  }

  std::mutex mu_;
  std::unordered_map<PoolKey, std::vector<PooledConn>, PoolKeyHash> buckets_;
  std::size_t total_ = 0;
};

Http1Pool& http1_pool() {
  static Http1Pool pool;
  return pool;
}

std::string egress_route_for(const EgressCandidate* cand) {
  if (cand == nullptr) return "direct";
  if (cand->kind == EgressKind::Peer) {
    std::string out = "peer:";
    switch (cand->peer_protocol) {
      case EgressPeerProtocol::Http: out += "http:"; break;
      case EgressPeerProtocol::Https: out += "https:"; break;
      case EgressPeerProtocol::Socks5: out += "socks5:"; break;
      case EgressPeerProtocol::Socks5h: out += "socks5h:"; break;
    }
    out += cand->peer_host;
    out.push_back(':');
    out += std::to_string(cand->peer_port);
    out.push_back(':');
    out += cand->peer_auth;
    if (!cand->peer_username.empty() || !cand->peer_password.empty()) {
      out.push_back(':');
      out += cand->peer_username;
      out.push_back(':');
      out += cand->peer_password;
    }
    return out;
  }
  std::string out = "ip:";
  out += cand->source_ip;
  if (cand->freebind) out += ":fb";
  return out;
}

std::string sni_key_for(const ConnectTarget& target, const UpstreamOptions& opts) {
  if (!target.https) return {};
  const bool browser = (opts.tls_profile != "default");
  return std::string(browser ? "b:" : "d:") + target.host;
}

bool is_ip_literal(const std::string& host) {
  struct in_addr v4{};
  struct in6_addr v6{};
  return inet_pton(AF_INET, host.c_str(), &v4) == 1 || inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

std::string build_request_head(const proxy::UpstreamCall& call, const ConnectTarget& target, bool proxy_form,
                               const std::string& peer_auth, bool keep_alive) {
  const std::string verb = call.method.empty() ? "GET" : call.method;
  std::string host_header = call.host_header;
  if (host_header.empty()) {
    host_header = target.host.find(':') != std::string::npos ? ("[" + target.host + "]") : target.host;
  }
  const std::string path_part = call.path_and_query.empty() ? "/" : call.path_and_query;
  std::string request_target = path_part;
  if (proxy_form) {
    const std::string host_fmt =
        target.host.find(':') != std::string::npos ? ("[" + target.host + "]") : target.host;
    request_target = "http://" + host_fmt;
    if (target.port != 80) {
      request_target += ":" + std::to_string(target.port);
    }
    request_target += path_part;
  }

  std::string wire;
  wire.reserve(256 + request_target.size() + peer_auth.size());
  wire += verb;
  wire += " ";
  wire += request_target;
  wire += " HTTP/1.1\r\nHost: ";
  wire += host_header;
  wire += keep_alive ? "\r\nConnection: keep-alive\r\nAccept-Encoding: gzip, deflate\r\n"
                     : "\r\nConnection: close\r\nAccept-Encoding: gzip, deflate\r\n";
  if (proxy_form) {
    wire += keep_alive ? "Proxy-Connection: keep-alive\r\n" : "Proxy-Connection: close\r\n";
    if (!peer_auth.empty()) {
      wire += "Proxy-Authorization: ";
      wire += peer_auth;
      wire += "\r\n";
    }
  }

  bool has_user_agent = false;
  for (const auto& header : call.headers) {
    if (ascii_iequal(header.first, "host") || ascii_iequal(header.first, "connection") ||
        ascii_iequal(header.first, "proxy-connection") || ascii_iequal(header.first, "proxy-authorization") ||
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

void apply_content_encoding(std::int64_t cap, proxy::UpstreamReply& reply) {
  if (reply.status == 0 || reply.too_big || reply.body.empty()) return;

  std::string encoding;
  for (const auto& h : reply.headers) {
    if (ascii_iequal(h.first, "content-encoding")) {
      encoding = lower_copy(trim_ows(h.second));
      break;
    }
  }
  if (encoding.empty() || encoding == "identity") return;

  const std::int64_t max_out =
      cap < 0 ? (64LL * 1024 * 1024) : std::max<std::int64_t>(cap * 8, 8LL * 1024 * 1024);

  InflateResult dec;
  if (encoding == "gzip" || encoding == "x-gzip") {
    dec = decompress_gzip(reply.body, max_out);
  } else if (encoding == "deflate") {
    dec = decompress_deflate(reply.body, max_out);
  } else {
    return;
  }

  if (dec.too_big) {
    reply.too_big = true;
    reply.body.clear();
    return;
  }
  if (!dec.ok) {
    reply.status = 0;
    reply.body.clear();
    reply.error = "The upstream compressed response was unreadable.";
    return;
  }
  reply.body = std::move(dec.body);
  std::erase_if(reply.headers, [](const auto& h) {
    return ascii_iequal(h.first, "content-encoding") || ascii_iequal(h.first, "content-length");
  });
}

void perform_http1_exchange(H2Stream& stream, const proxy::UpstreamCall& call, const ConnectTarget& target,
                            const std::string& method, std::int64_t cap, bool proxy_form,
                            const std::string& peer_auth, bool keep_alive, proxy::UpstreamReply& reply,
                            Http1ResponseMeta* meta = nullptr) {
  const std::string wire = build_request_head(call, target, proxy_form, peer_auth, keep_alive);
  if (!stream.write_all(wire) || (!call.body.empty() && !stream.write_all(call.body))) {
    reply.error = "The upstream request was not sent.";
    return;
  }
  read_response(stream, method, cap, reply, meta);
  apply_content_encoding(cap, reply);
}

bool try_pooled_http1_exchange(PooledConn& conn, const PoolKey& key, const proxy::UpstreamCall& call,
                               const ConnectTarget& target, const std::string& method, std::int64_t cap,
                               bool proxy_form, const std::string& peer_auth, proxy::UpstreamReply& reply) {
  Http1ResponseMeta meta;
  if (conn.ssl) {
    TlsStream tls_stream(conn.ssl.get());
    perform_http1_exchange(tls_stream, call, target, method, cap, proxy_form, peer_auth, true, reply, &meta);
  } else if (conn.peer_tls_stream) {
    perform_http1_exchange(*conn.peer_tls_stream, call, target, method, cap, proxy_form, peer_auth, true, reply,
                           &meta);
  } else {
    TcpStream tcp_stream(conn.sock);
    perform_http1_exchange(tcp_stream, call, target, method, cap, proxy_form, peer_auth, true, reply, &meta);
  }
  if (reply.status > 0) {
    if (meta.can_keep_alive && reply.status != 429 && reply.error.empty() && !reply.too_big &&
        (!conn.ssl || SSL_pending(conn.ssl.get()) == 0) &&
        (!conn.peer_ssl || SSL_pending(conn.peer_ssl.get()) == 0)) {
      http1_pool().release(key, std::move(conn));
    }
    return true;
  }
  // Safe stale-socket retry when the pooled socket closed before sending any response bytes.
  if (!meta.got_any_bytes && !reply.too_big) {
    reply = proxy::UpstreamReply{};
    return false;
  }
  return true;
}

void perform_target_tls_exchange(std::unique_ptr<TlsStream> peer_tls_stream,
                                 std::unique_ptr<SSL, SslFree> peer_ssl, OwnedSocket& owned,
                                 const std::string& leftover, const PoolKey* pool_key,
                                 const proxy::UpstreamCall& call, const ConnectTarget& target,
                                 const std::string& method, std::int64_t cap, const UpstreamOptions& opts,
                                 proxy::UpstreamReply& reply) {
  const bool browser = (opts.tls_profile != "default");
  SSL_CTX* ctx = shared_ssl_ctx(browser, opts.http2_enabled);
  if (ctx == nullptr) {
    reply.error = "TLS setup failed.";
    return;
  }
  std::unique_ptr<SSL, SslFree> ssl(SSL_new(ctx));
  if (!ssl) {
    reply.error = "TLS setup failed.";
    return;
  }
  if (is_ip_literal(target.host)) {
    if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()), target.host.c_str()) != 1) {
      reply.error = "TLS setup failed.";
      return;
    }
  } else {
    if (SSL_set_tlsext_host_name(ssl.get(), target.host.c_str()) != 1 ||
        SSL_set1_host(ssl.get(), target.host.c_str()) != 1) {
      reply.error = "TLS setup failed.";
      return;
    }
  }

  const std::string cache_key = (browser ? "b:" : "d:") + target.host + ":" + std::to_string(target.port);
  if (browser) {
    tls_session_cache().apply(cache_key, ssl.get());
  }

  std::unique_ptr<TcpStream> raw_tcp_wrapper;
  std::unique_ptr<PrefixedH2Stream> prefixed_stream;
  H2Stream* underlying_stream = peer_tls_stream.get();
  if (!leftover.empty()) {
    if (underlying_stream == nullptr) {
      raw_tcp_wrapper = std::make_unique<TcpStream>(owned.socket);
      underlying_stream = raw_tcp_wrapper.get();
    }
    prefixed_stream = std::make_unique<PrefixedH2Stream>(*underlying_stream, leftover);
    underlying_stream = prefixed_stream.get();
  }

  BIO* bio = nullptr;
  if (underlying_stream != nullptr) {
    bio = BIO_new(stream_bio_method());
    if (bio != nullptr) BIO_set_data(bio, underlying_stream);
  } else {
    bio = BIO_new_socket(static_cast<int>(owned.socket), BIO_NOCLOSE);
  }
  if (bio == nullptr) {
    reply.error = "TLS setup failed.";
    return;
  }
  SSL_set_bio(ssl.get(), bio, bio);
  ERR_clear_error();
  if (SSL_connect(ssl.get()) != 1) {
    reply.error = "TLS handshake failed.";
    return;
  }
  if (browser) {
    tls_session_cache().store(cache_key, ssl.get());
  }

  const unsigned char* alpn = nullptr;
  unsigned int alpn_len = 0;
  SSL_get0_alpn_selected(ssl.get(), &alpn, &alpn_len);
  const bool negotiated_h2 =
      opts.http2_enabled && alpn != nullptr && alpn_len == 2 && alpn[0] == 'h' && alpn[1] == '2';

  TlsStream tls_stream(ssl.get());
  if (negotiated_h2) {
    H2Request h2req;
    h2req.method = method;
    h2req.scheme = "https";
    h2req.authority = call.host_header.empty()
                          ? (target.host.find(':') != std::string::npos ? ("[" + target.host + "]") : target.host)
                          : call.host_header;
    h2req.path_and_query = call.path_and_query.empty() ? "/" : call.path_and_query;
    h2req.headers = call.headers;
    bool has_ua = false;
    for (const auto& h : h2req.headers) {
      if (ascii_iequal(h.first, "user-agent")) {
        has_ua = true;
        break;
      }
    }
    if (!has_ua) {
      h2req.headers.emplace_back(
          "user-agent", "Mozilla/5.0 (compatible; Wormhole/" + std::string(server_version()) + ")");
    }
    h2req.headers.emplace_back("accept-encoding", "gzip, deflate");
    h2req.body = call.body;
    h2req.max_body = cap;
    reply = fetch_h2(tls_stream, h2req);
    apply_content_encoding(cap, reply);
    return;
  }

  const bool can_pool = (pool_key != nullptr && leftover.empty());
  Http1ResponseMeta meta;
  perform_http1_exchange(tls_stream, call, target, method, cap, false, {}, can_pool, reply, &meta);
  if (can_pool && meta.can_keep_alive && reply.status > 0 && reply.status != 429 && reply.error.empty() &&
      !reply.too_big && SSL_pending(ssl.get()) == 0 && (!peer_ssl || SSL_pending(peer_ssl.get()) == 0)) {
    PooledConn pc;
    pc.sock = owned.socket;
    owned.socket = k_bad;
    pc.peer_ssl = std::move(peer_ssl);
    pc.peer_tls_stream = std::move(peer_tls_stream);
    pc.ssl = std::move(ssl);
    http1_pool().release(*pool_key, std::move(pc));
  }
}

void perform_direct_exchange(OwnedSocket& owned, const PoolKey& pool_key, const proxy::UpstreamCall& call,
                             const ConnectTarget& target, const std::string& method, std::int64_t cap,
                             const UpstreamOptions& opts, proxy::UpstreamReply& reply) {
  if (target.https) {
    perform_target_tls_exchange(nullptr, nullptr, owned, {}, &pool_key, call, target, method, cap, opts, reply);
    return;
  }
  TcpStream stream(owned.socket);
  Http1ResponseMeta meta;
  perform_http1_exchange(stream, call, target, method, cap, false, {}, true, reply, &meta);
  if (meta.can_keep_alive && reply.status > 0 && reply.status != 429 && reply.error.empty() && !reply.too_big) {
    PooledConn pc;
    pc.sock = owned.socket;
    owned.socket = k_bad;
    http1_pool().release(pool_key, std::move(pc));
  }
}

}  // namespace

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call) {
  return fetch_upstream(call, UpstreamOptions{});
}

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, EgressPool* egress) {
  UpstreamOptions opts;
  opts.egress = egress;
  return fetch_upstream(call, opts);
}

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call, const UpstreamOptions& options) {
  proxy::UpstreamReply reply;
  ConnectTarget target;
  if (!parse_connect(call.connect_url, target)) {
    reply.error = "The upstream URL is not an http or https URL this binary can fetch.";
    return reply;
  }

  const std::int64_t cap = call.max_body < 0 ? -1 : (call.max_body > 0 ? call.max_body : 256 * 1024);
  const std::string method = call.method.empty() ? "GET" : call.method;
  const std::string_view rate_host = call.target_host.empty() ? std::string_view(target.host)
                                                              : std::string_view(call.target_host);

  std::vector<guard::Address> destinations;
  int family_mask = 0;
  if (!resolve_destinations(target, call.resolved_addresses, destinations, family_mask, reply.error)) {
    return reply;
  }

  EgressPool* egress = options.egress;
  if (egress != nullptr && !egress->peer_file().empty()) {
    egress->reload_peer_file(false);
  }

  const std::string sni_key = sni_key_for(target, options);

  auto run_default_direct = [&]() -> proxy::UpstreamReply {
    const std::string route = egress_route_for(nullptr);
    PoolKey pooled_key;
    PooledConn pooled_conn;
    if (http1_pool().acquire_any(destinations, target.port, target.https, sni_key, route, 0, pooled_key,
                                   pooled_conn)) {
      if (try_pooled_http1_exchange(pooled_conn, pooled_key, call, target, method, cap, false, {}, reply)) {
        return reply;
      }
    }
    OwnedSocket owned;
    bool unused_bind = false;
    std::string connected_ip;
    if (!dial_direct(destinations, target.port, 0, nullptr, false, owned, unused_bind, &connected_ip)) {
      reply.error = "The upstream connection failed.";
      return reply;
    }
    PoolKey fresh_key{std::move(connected_ip), target.port, target.https, sni_key, route};
    perform_direct_exchange(owned, fresh_key, call, target, method, cap, options, reply);
    return reply;
  };

  // No egress pool configured: dial directly from the host's default outbound route.
  if (egress == nullptr || egress->empty()) {
    return run_default_direct();
  }

  const std::vector<EgressCandidate> candidates =
      egress->select(family_mask, call.session_key, std::chrono::steady_clock::now(), rate_host);
  if (candidates.empty()) {
    // No configured egress entry matches the destination's address family (e.g., IPv6-only target
    // with an IPv4-only local pool): fall back safely to the OS default route for the pinned target.
    return run_default_direct();
  }

  constexpr std::size_t kMaxNetworkAttempts = 3;
  std::size_t network_attempts = 0;

  for (const EgressCandidate& cand : candidates) {
    if (network_attempts >= kMaxNetworkAttempts) break;

    const std::string route = egress_route_for(&cand);
    OwnedSocket owned;
    if (cand.kind == EgressKind::Peer) {
      const bool is_proxy_form =
          !target.https && (cand.peer_protocol == EgressPeerProtocol::Http ||
                            cand.peer_protocol == EgressPeerProtocol::Https);
      const PoolKey peer_pool_key{
          is_proxy_form ? cand.peer_host : (destinations.empty() ? target.host : destinations.front().numeric),
          is_proxy_form ? cand.peer_port : target.port,
          target.https,
          sni_key,
          route,
      };
      PooledConn pooled_conn;
      if (http1_pool().acquire(peer_pool_key, pooled_conn)) {
        if (try_pooled_http1_exchange(pooled_conn, peer_pool_key, call, target, method, cap, is_proxy_form,
                                      is_proxy_form ? cand.peer_auth : std::string{}, reply)) {
          if (reply.status == 429) {
            egress->record_rate_limit(cand, call.session_key, parse_retry_after_headers(reply.headers), rate_host);
          } else if (reply.status > 0) {
            egress->record_success(cand);
          } else if (!reply.error.empty()) {
            egress->record_connect_error(cand, call.session_key);
          }
          return reply;
        }
      }

      ++network_attempts;
      if (!dial_peer_host(cand.peer_host, cand.peer_port, owned)) {
        egress->record_connect_error(cand, call.session_key);
        continue;
      }

      if (cand.peer_protocol == EgressPeerProtocol::Socks5 ||
          cand.peer_protocol == EgressPeerProtocol::Socks5h) {
        TcpStream peer_stream(owned.socket);
        if (!establish_socks5_tunnel(peer_stream, cand, target, destinations)) {
          egress->record_connect_error(cand, call.session_key);
          continue;
        }
        if (target.https) {
          perform_target_tls_exchange(nullptr, nullptr, owned, {}, &peer_pool_key, call, target, method, cap,
                                      options, reply);
        } else {
          Http1ResponseMeta meta;
          perform_http1_exchange(peer_stream, call, target, method, cap, false, {}, true, reply, &meta);
          if (meta.can_keep_alive && reply.status > 0 && reply.status != 429 && reply.error.empty() &&
              !reply.too_big) {
            PooledConn pc;
            pc.sock = owned.socket;
            owned.socket = k_bad;
            http1_pool().release(peer_pool_key, std::move(pc));
          }
        }
      } else if (cand.peer_protocol == EgressPeerProtocol::Https) {
        SSL_CTX* peer_ctx = shared_ssl_ctx(false, false);
        if (peer_ctx == nullptr) {
          egress->record_connect_error(cand, call.session_key);
          continue;
        }
        std::unique_ptr<SSL, SslFree> peer_ssl(SSL_new(peer_ctx));
        if (!peer_ssl) {
          egress->record_connect_error(cand, call.session_key);
          continue;
        }
        if (is_ip_literal(cand.peer_host)) {
          if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(peer_ssl.get()), cand.peer_host.c_str()) != 1) {
            egress->record_connect_error(cand, call.session_key);
            continue;
          }
        } else {
          if (SSL_set_tlsext_host_name(peer_ssl.get(), cand.peer_host.c_str()) != 1 ||
              SSL_set1_host(peer_ssl.get(), cand.peer_host.c_str()) != 1) {
            egress->record_connect_error(cand, call.session_key);
            continue;
          }
        }
        BIO* peer_bio = BIO_new_socket(static_cast<int>(owned.socket), BIO_NOCLOSE);
        if (peer_bio == nullptr) {
          egress->record_connect_error(cand, call.session_key);
          continue;
        }
        SSL_set_bio(peer_ssl.get(), peer_bio, peer_bio);
        ERR_clear_error();
        if (SSL_connect(peer_ssl.get()) != 1) {
          egress->record_connect_error(cand, call.session_key);
          continue;
        }
        auto peer_tls_stream = std::make_unique<TlsStream>(peer_ssl.get());
        if (target.https) {
          int peer_status = 0;
          int peer_retry = 0;
          std::string leftover;
          if (!establish_peer_connect_tunnel(*peer_tls_stream, target, cand.peer_auth, peer_status, peer_retry,
                                             leftover)) {
            if (peer_status == 429) {
              egress->record_rate_limit(cand, call.session_key, peer_retry, rate_host);
            } else {
              egress->record_connect_error(cand, call.session_key);
            }
            continue;
          }
          perform_target_tls_exchange(std::move(peer_tls_stream), std::move(peer_ssl), owned, leftover,
                                      &peer_pool_key, call, target, method, cap, options, reply);
        } else {
          Http1ResponseMeta meta;
          perform_http1_exchange(*peer_tls_stream, call, target, method, cap, true, cand.peer_auth, true, reply,
                                 &meta);
          if (meta.can_keep_alive && reply.status > 0 && reply.status != 429 && reply.error.empty() &&
              !reply.too_big && SSL_pending(peer_ssl.get()) == 0) {
            PooledConn pc;
            pc.sock = owned.socket;
            owned.socket = k_bad;
            pc.peer_ssl = std::move(peer_ssl);
            pc.peer_tls_stream = std::move(peer_tls_stream);
            http1_pool().release(peer_pool_key, std::move(pc));
          }
        }
      } else {
        // Plaintext HTTP egress peer.
        TcpStream peer_stream(owned.socket);
        if (target.https) {
          int peer_status = 0;
          int peer_retry = 0;
          std::string leftover;
          if (!establish_peer_connect_tunnel(peer_stream, target, cand.peer_auth, peer_status, peer_retry,
                                             leftover)) {
            if (peer_status == 429) {
              egress->record_rate_limit(cand, call.session_key, peer_retry, rate_host);
            } else {
              egress->record_connect_error(cand, call.session_key);
            }
            continue;
          }
          perform_target_tls_exchange(nullptr, nullptr, owned, leftover, &peer_pool_key, call, target, method, cap,
                                      options, reply);
        } else {
          Http1ResponseMeta meta;
          perform_http1_exchange(peer_stream, call, target, method, cap, true, cand.peer_auth, true, reply, &meta);
          if (meta.can_keep_alive && reply.status > 0 && reply.status != 429 && reply.error.empty() &&
              !reply.too_big) {
            PooledConn pc;
            pc.sock = owned.socket;
            owned.socket = k_bad;
            http1_pool().release(peer_pool_key, std::move(pc));
          }
        }
      }

      if (reply.status == 429) {
        egress->record_rate_limit(cand, call.session_key, parse_retry_after_headers(reply.headers), rate_host);
      } else if (reply.status > 0) {
        egress->record_success(cand);
      } else if (!reply.error.empty()) {
        egress->record_connect_error(cand, call.session_key);
      }
      return reply;
    }

    // Local IPv4 / IPv6 / IPv6-subnet source binding matched to the pinned destination's address family.
    {
      PoolKey local_pool_key;
      PooledConn pooled_conn;
      if (http1_pool().acquire_any(destinations, target.port, target.https, sni_key, route, cand.family,
                                     local_pool_key, pooled_conn)) {
        if (try_pooled_http1_exchange(pooled_conn, local_pool_key, call, target, method, cap, false, {}, reply)) {
          if (reply.status == 429) {
            egress->record_rate_limit(cand, call.session_key, parse_retry_after_headers(reply.headers), rate_host);
          } else if (reply.status > 0) {
            egress->record_success(cand);
          }
          return reply;
        }
      }
    }

    bool bind_failed = false;
    std::string connected_ip;
    if (!dial_direct(destinations, target.port, cand.family, cand.source_ip.c_str(), cand.freebind, owned,
                     bind_failed, &connected_ip)) {
      if (bind_failed) {
        // Local bind failure (e.g., EADDRNOTAVAIL) does not hit the network: cool down immediately
        // and fail over to the next egress candidate without consuming a connect-attempt slot.
        egress->record_connect_error(cand, call.session_key, std::chrono::steady_clock::now(), true);
        continue;
      }
      ++network_attempts;
      egress->record_connect_error(cand, call.session_key);
      continue;
    }

    PoolKey fresh_key{std::move(connected_ip), target.port, target.https, sni_key, route};
    perform_direct_exchange(owned, fresh_key, call, target, method, cap, options, reply);
    if (reply.status == 429) {
      egress->record_rate_limit(cand, call.session_key, parse_retry_after_headers(reply.headers), rate_host);
    } else if (reply.status > 0) {
      egress->record_success(cand);
    }
    return reply;
  }

  reply.error = "The upstream connection failed.";
  return reply;
}

bool probe_egress_peer(std::string_view peer_spec, int timeout_ms) {
  EgressPool probe;
  if (!probe.add_peer_spec(peer_spec)) return false;
  const auto cands = probe.select(kFamilyAny);
  if (cands.empty()) return false;
  const EgressCandidate& cand = cands.front();

  OwnedSocket owned;
  if (!dial_peer_host(cand.peer_host, cand.peer_port, owned, timeout_ms)) return false;
  if (cand.peer_protocol == EgressPeerProtocol::Socks5 ||
      cand.peer_protocol == EgressPeerProtocol::Socks5h) {
    TcpStream stream(owned.socket);
    const bool has_auth = !cand.peer_username.empty() || !cand.peer_password.empty();
    std::string greet;
    greet.push_back(0x05);
    if (has_auth) {
      greet.push_back(0x02);
      greet.push_back(0x00);
      greet.push_back(0x02);
    } else {
      greet.push_back(0x01);
      greet.push_back(0x00);
    }
    if (!stream.write_all(greet)) return false;
    char rep[2] = {};
    if (!read_exact_stream(stream, rep, 2) || rep[0] != 0x05 || static_cast<unsigned char>(rep[1]) == 0xFF) {
      return false;
    }
  }
  return true;
}

namespace {

bool is_would_block_err() {
#ifdef _WIN32
  const int err = WSAGetLastError();
  return err == WSAEWOULDBLOCK;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

class RawTcpTunnelStream final : public RawTunnelStream {
 public:
  explicit RawTcpTunnelStream(Socket sock, std::string prefix = {})
      : sock_(sock), prefix_(std::move(prefix)) {
    if (sock_ != k_bad) {
      set_blocking(sock_, false);
      const int one = 1;
      setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
      const int bufsz = 4 * 1024 * 1024;
      setsockopt(sock_, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&bufsz), sizeof bufsz);
      setsockopt(sock_, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&bufsz), sizeof bufsz);
    }
  }

  ~RawTcpTunnelStream() override { close(); }

  std::intptr_t native_fd() const override { return static_cast<std::intptr_t>(sock_); }
  bool has_pending_read() const override { return prefix_off_ < prefix_.size(); }

  int read_some(char* dest, int cap) override {
    if (prefix_off_ < prefix_.size()) {
      const std::size_t avail = prefix_.size() - prefix_off_;
      const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(cap));
      std::memcpy(dest, prefix_.data() + prefix_off_, take);
      prefix_off_ += take;
      if (prefix_off_ >= prefix_.size()) {
        prefix_.clear();
        prefix_off_ = 0;
      }
      return static_cast<int>(take);
    }
    if (sock_ == k_bad) return -1;
    const int n = ::recv(sock_, dest, cap, 0);
    if (n >= 0) return n;
#ifndef _WIN32
    if (errno == EINTR) return -2;
#endif
    if (is_would_block_err()) return -2;
    return -1;
  }

  int write_some(const char* src, int len) override {
    if (sock_ == k_bad) return -1;
#ifdef _WIN32
    constexpr int k_flags = 0;
#else
    constexpr int k_flags = MSG_NOSIGNAL;
#endif
    const int n = ::send(sock_, src, len, k_flags);
    if (n > 0) return n;
    if (n == 0) return -1;
#ifndef _WIN32
    if (errno == EINTR) return -2;
#endif
    if (is_would_block_err()) return -2;
    return -1;
  }

  void shutdown_write() override {
    if (sock_ == k_bad) return;
#ifdef _WIN32
    ::shutdown(sock_, SD_SEND);
#else
    ::shutdown(sock_, SHUT_WR);
#endif
  }

  void close() override {
    if (sock_ != k_bad) {
      close_socket(sock_);
      sock_ = k_bad;
    }
  }

 private:
  Socket sock_ = k_bad;
  std::string prefix_;
  std::size_t prefix_off_ = 0;
};

class RawTlsPeerTunnelStream final : public RawTunnelStream {
 public:
  RawTlsPeerTunnelStream(Socket sock, std::unique_ptr<SSL, SslFree> ssl, std::string prefix = {})
      : sock_(sock), ssl_(std::move(ssl)), prefix_(std::move(prefix)) {
    if (sock_ != k_bad) {
      set_blocking(sock_, false);
      const int one = 1;
      setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
    }
    if (ssl_) {
      SSL_set_mode(ssl_.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    }
  }

  ~RawTlsPeerTunnelStream() override { close(); }

  std::intptr_t native_fd() const override { return static_cast<std::intptr_t>(sock_); }
  bool has_pending_read() const override {
    return prefix_off_ < prefix_.size() || (ssl_ && SSL_pending(ssl_.get()) > 0);
  }

  int read_some(char* dest, int cap) override {
    if (prefix_off_ < prefix_.size()) {
      const std::size_t avail = prefix_.size() - prefix_off_;
      const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(cap));
      std::memcpy(dest, prefix_.data() + prefix_off_, take);
      prefix_off_ += take;
      if (prefix_off_ >= prefix_.size()) {
        prefix_.clear();
        prefix_off_ = 0;
      }
      return static_cast<int>(take);
    }
    if (!ssl_ || sock_ == k_bad) return -1;
    const int n = SSL_read(ssl_.get(), dest, cap);
    if (n > 0) return n;
    const int err = SSL_get_error(ssl_.get(), n);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return -2;
    return -1;
  }

  int write_some(const char* src, int len) override {
    if (!ssl_ || sock_ == k_bad) return -1;
    const int n = SSL_write(ssl_.get(), src, len);
    if (n > 0) return n;
    const int err = SSL_get_error(ssl_.get(), n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return -2;
    return -1;
  }

  void shutdown_write() override {
    if (ssl_) SSL_shutdown(ssl_.get());
  }

  void close() override {
    ssl_.reset();
    if (sock_ != k_bad) {
      close_socket(sock_);
      sock_ = k_bad;
    }
  }

 private:
  Socket sock_ = k_bad;
  std::unique_ptr<SSL, SslFree> ssl_;
  std::string prefix_;
  std::size_t prefix_off_ = 0;
};

}  // namespace

TunnelDialResult dial_tunnel_upstream(const TunnelDialRequest& req, EgressPool* egress) {
  TunnelDialResult result;
  if (req.connect_host.empty() || req.connect_port <= 0 || req.connect_port > 65535) {
    result.error = "Invalid tunnel destination.";
    return result;
  }

  ConnectTarget connect_target;
  connect_target.https = false;
  connect_target.host = req.connect_host;
  connect_target.port = req.connect_port;

  ConnectTarget peer_target;
  peer_target.https = true;
  peer_target.host = req.target_host.empty() ? req.connect_host : req.target_host;
  peer_target.port = req.target_port > 0 ? req.target_port : req.connect_port;

  std::vector<guard::Address> destinations;
  int family_mask = 0;
  if (!resolve_destinations(connect_target, req.resolved_addresses, destinations, family_mask, result.error)) {
    return result;
  }

  if (egress != nullptr && !egress->peer_file().empty()) {
    egress->reload_peer_file(false);
  }

  auto dial_default_direct = [&]() -> bool {
    OwnedSocket owned;
    bool unused_bind = false;
    if (!dial_direct(destinations, connect_target.port, 0, nullptr, false, owned, unused_bind)) {
      result.error = "The upstream tunnel connection failed.";
      return false;
    }
    const Socket sock = owned.socket;
    owned.socket = k_bad;
    result.stream = std::make_unique<RawTcpTunnelStream>(sock);
    return true;
  };

  if (egress == nullptr || egress->empty()) {
    dial_default_direct();
    return result;
  }

  const std::string_view rate_host = peer_target.host;
  const std::vector<EgressCandidate> candidates =
      egress->select(family_mask, req.session_key, std::chrono::steady_clock::now(), rate_host);
  if (candidates.empty()) {
    dial_default_direct();
    return result;
  }

  constexpr std::size_t kMaxNetworkAttempts = 3;
  std::size_t network_attempts = 0;

  for (const EgressCandidate& cand : candidates) {
    if (network_attempts >= kMaxNetworkAttempts) break;

    OwnedSocket owned;
    if (cand.kind == EgressKind::Peer) {
      ++network_attempts;
      if (!dial_peer_host(cand.peer_host, cand.peer_port, owned, req.connect_timeout_ms)) {
        egress->record_connect_error(cand, req.session_key);
        continue;
      }

      if (cand.peer_protocol == EgressPeerProtocol::Socks5 ||
          cand.peer_protocol == EgressPeerProtocol::Socks5h) {
        TcpStream peer_stream(owned.socket);
        if (!establish_socks5_tunnel(peer_stream, cand, peer_target, destinations)) {
          egress->record_connect_error(cand, req.session_key);
          continue;
        }
        egress->record_success(cand);
        const Socket sock = owned.socket;
        owned.socket = k_bad;
        result.stream = std::make_unique<RawTcpTunnelStream>(sock);
        return result;
      }

      if (cand.peer_protocol == EgressPeerProtocol::Https) {
        SSL_CTX* peer_ctx = shared_ssl_ctx(false, false);
        if (peer_ctx == nullptr) {
          egress->record_connect_error(cand, req.session_key);
          continue;
        }
        std::unique_ptr<SSL, SslFree> peer_ssl(SSL_new(peer_ctx));
        if (!peer_ssl) {
          egress->record_connect_error(cand, req.session_key);
          continue;
        }
        if (is_ip_literal(cand.peer_host)) {
          if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(peer_ssl.get()), cand.peer_host.c_str()) != 1) {
            egress->record_connect_error(cand, req.session_key);
            continue;
          }
        } else {
          if (SSL_set_tlsext_host_name(peer_ssl.get(), cand.peer_host.c_str()) != 1 ||
              SSL_set1_host(peer_ssl.get(), cand.peer_host.c_str()) != 1) {
            egress->record_connect_error(cand, req.session_key);
            continue;
          }
        }
        BIO* peer_bio = BIO_new_socket(static_cast<int>(owned.socket), BIO_NOCLOSE);
        if (peer_bio == nullptr) {
          egress->record_connect_error(cand, req.session_key);
          continue;
        }
        SSL_set_bio(peer_ssl.get(), peer_bio, peer_bio);
        ERR_clear_error();
        if (SSL_connect(peer_ssl.get()) != 1) {
          egress->record_connect_error(cand, req.session_key);
          continue;
        }
        TlsStream peer_tls_stream(peer_ssl.get());
        int peer_status = 0;
        int peer_retry = 0;
        std::string leftover;
        if (!establish_peer_connect_tunnel(peer_tls_stream, peer_target, cand.peer_auth, peer_status, peer_retry,
                                           leftover)) {
          if (peer_status == 429) {
            egress->record_rate_limit(cand, req.session_key, peer_retry, rate_host);
          } else {
            egress->record_connect_error(cand, req.session_key);
          }
          continue;
        }
        egress->record_success(cand);
        const Socket sock = owned.socket;
        owned.socket = k_bad;
        result.stream = std::make_unique<RawTlsPeerTunnelStream>(sock, std::move(peer_ssl), std::move(leftover));
        return result;
      }

      // Plaintext HTTP egress peer using CONNECT for raw byte tunneling.
      TcpStream peer_stream(owned.socket);
      int peer_status = 0;
      int peer_retry = 0;
      std::string leftover;
      if (!establish_peer_connect_tunnel(peer_stream, peer_target, cand.peer_auth, peer_status, peer_retry,
                                         leftover)) {
        if (peer_status == 429) {
          egress->record_rate_limit(cand, req.session_key, peer_retry, rate_host);
        } else {
          egress->record_connect_error(cand, req.session_key);
        }
        continue;
      }
      egress->record_success(cand);
      const Socket sock = owned.socket;
      owned.socket = k_bad;
      result.stream = std::make_unique<RawTcpTunnelStream>(sock, std::move(leftover));
      return result;
    }

    // Local IPv4 / IPv6 / routed IPv6 subnet source binding matched to destination family.
    bool bind_failed = false;
    if (!dial_direct(destinations, connect_target.port, cand.family, cand.source_ip.c_str(), cand.freebind, owned,
                     bind_failed)) {
      if (bind_failed) {
        egress->record_connect_error(cand, req.session_key, std::chrono::steady_clock::now(), true);
        continue;
      }
      ++network_attempts;
      egress->record_connect_error(cand, req.session_key);
      continue;
    }

    egress->record_success(cand);
    const Socket sock = owned.socket;
    owned.socket = k_bad;
    result.stream = std::make_unique<RawTcpTunnelStream>(sock);
    return result;
  }

  result.error = "The upstream tunnel connection failed.";
  return result;
}

}  // namespace wormhole::http
