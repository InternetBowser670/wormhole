#include "remote_chromium.hpp"

#include "http_wire.hpp"
#include "proxy/tunnel.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <process.h>
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace wormhole::http {

const RemoteJson* RemoteJson::find(std::string_view key) const {
  if (type != Type::Object) return nullptr;
  const RemoteJson* found = nullptr;
  for (const auto& entry : object) {
    if (entry.first == key) found = &entry.second;
  }
  return found;
}

std::string RemoteJson::str(std::string_view key, std::string_view def) const {
  const RemoteJson* node = find(key);
  if (node == nullptr || node->type != Type::String) return std::string(def);
  return node->text;
}

bool RemoteJson::as_bool(std::string_view key, bool def) const {
  const RemoteJson* node = find(key);
  if (node == nullptr || node->type != Type::Bool) return def;
  return node->boolean;
}

std::int64_t RemoteJson::as_i64(std::string_view key, std::int64_t def) const {
  const RemoteJson* node = find(key);
  if (node == nullptr || node->type != Type::Number) return def;
  std::int64_t val = 0;
  const auto fc = std::from_chars(node->text.data(), node->text.data() + node->text.size(), val, 10);
  if (fc.ec == std::errc{} && fc.ptr == node->text.data() + node->text.size()) return val;
  try {
    return static_cast<std::int64_t>(std::stod(node->text));
  } catch (...) {
    return def;
  }
}

double RemoteJson::as_double(std::string_view key, double def) const {
  const RemoteJson* node = find(key);
  if (node == nullptr || node->type != Type::Number) return def;
  try {
    return std::stod(node->text);
  } catch (...) {
    return def;
  }
}

namespace {

class RemoteJsonParser {
 public:
  explicit RemoteJsonParser(std::string_view in) : in_(in) {}

  bool parse(RemoteJson& out) {
    skip_ws();
    if (!parse_value(out, 0)) return false;
    skip_ws();
    return pos_ == in_.size();
  }

 private:
  void skip_ws() {
    while (pos_ < in_.size()) {
      const char ch = in_[pos_];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void append_utf8(std::uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4 > in_.size()) return false;
    out = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = in_[pos_++];
      out <<= 4;
      if (c >= '0' && c <= '9') out |= static_cast<std::uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') out |= static_cast<std::uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') out |= static_cast<std::uint32_t>(c - 'A' + 10);
      else return false;
    }
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= in_.size() || in_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < in_.size()) {
      const unsigned char ch = static_cast<unsigned char>(in_[pos_++]);
      if (ch == '"') return true;
      if (ch < 0x20u) return false;
      if (ch != '\\') {
        out.push_back(static_cast<char>(ch));
        continue;
      }
      if (pos_ >= in_.size()) return false;
      const char esc = in_[pos_++];
      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          std::uint32_t cp = 0;
          if (!parse_hex4(cp)) return false;
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (pos_ + 2 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') return false;
            pos_ += 2;
            std::uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) return false;
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return false;
          }
          append_utf8(cp, out);
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool parse_number(std::string& out) {
    const std::size_t start = pos_;
    if (pos_ < in_.size() && in_[pos_] == '-') ++pos_;
    if (pos_ >= in_.size()) return false;
    if (in_[pos_] == '0') {
      ++pos_;
    } else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    } else {
      return false;
    }
    if (pos_ < in_.size() && in_[pos_] == '.') {
      ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    if (pos_ < in_.size() && (in_[pos_] == 'e' || in_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < in_.size() && (in_[pos_] == '+' || in_[pos_] == '-')) ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    out.assign(in_.substr(start, pos_ - start));
    return true;
  }

  bool parse_literal(std::string_view lit) {
    if (in_.substr(pos_, lit.size()) != lit) return false;
    pos_ += lit.size();
    return true;
  }

  bool parse_value(RemoteJson& out, int depth) {
    if (depth > 32) return false;
    skip_ws();
    if (pos_ >= in_.size()) return false;
    const char ch = in_[pos_];
    if (ch == '{') {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Object;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == '}') {
        ++pos_;
        return true;
      }
      while (true) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return false;
        skip_ws();
        if (pos_ >= in_.size() || in_[pos_] != ':') return false;
        ++pos_;
        RemoteJson val;
        if (!parse_value(val, depth + 1)) return false;
        out.object.emplace_back(std::move(key), std::move(val));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == '}') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '[') {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Array;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == ']') {
        ++pos_;
        return true;
      }
      while (true) {
        RemoteJson elem;
        if (!parse_value(elem, depth + 1)) return false;
        out.array.push_back(std::move(elem));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == ']') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '"') {
      out = RemoteJson{};
      out.type = RemoteJson::Type::String;
      return parse_string(out.text);
    }
    if (ch == 't' && parse_literal("true")) {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Bool;
      out.boolean = true;
      return true;
    }
    if (ch == 'f' && parse_literal("false")) {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Bool;
      out.boolean = false;
      return true;
    }
    if (ch == 'n' && parse_literal("null")) {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Null;
      return true;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
      out = RemoteJson{};
      out.type = RemoteJson::Type::Number;
      return parse_number(out.text);
    }
    return false;
  }

  std::string_view in_;
  std::size_t pos_ = 0;
};

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket k_bad = INVALID_SOCKET;
void close_sock(Socket s) {
  if (s != k_bad) closesocket(s);
}
bool sock_would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
bool set_sock_nonblocking(Socket s, bool nonblock) {
  u_long mode = nonblock ? 1u : 0u;
  return ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
using Socket = int;
constexpr Socket k_bad = -1;
void close_sock(Socket s) {
  if (s != k_bad) ::close(s);
}
bool sock_would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
bool set_sock_nonblocking(Socket s, bool nonblock) {
  const int flags = fcntl(s, F_GETFL, 0);
  if (flags < 0) return false;
  return fcntl(s, F_SETFL, nonblock ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
}
#endif

void set_tcp_nodelay(Socket s) {
  const int one = 1;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
}

bool is_exec_file(const std::filesystem::path& p) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(p, ec)) return false;
#ifdef _WIN32
  return true;
#else
  return ::access(p.c_str(), X_OK) == 0;
#endif
}

std::string find_on_path(std::string_view name) {
  const char* path_env = std::getenv("PATH");
  if (path_env == nullptr) return {};
#ifdef _WIN32
  constexpr char k_sep = ';';
#else
  constexpr char k_sep = ':';
#endif
  std::string_view paths(path_env);
  std::size_t pos = 0;
  while (pos <= paths.size()) {
    const auto sep = paths.find(k_sep, pos);
    const std::string_view dir = sep == std::string_view::npos ? paths.substr(pos) : paths.substr(pos, sep - pos);
    if (!dir.empty()) {
      std::filesystem::path candidate = std::filesystem::path(dir) / name;
      if (is_exec_file(candidate)) return candidate.string();
    }
    if (sep == std::string_view::npos) break;
    pos = sep + 1;
  }
  return {};
}

bool parse_ws_or_http_url(std::string_view url, std::string& scheme_out, std::string& host_out,
                          int& port_out, std::string& path_out) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos || mark == 0) return false;
  scheme_out = std::string(url.substr(0, mark));
  for (char& ch : scheme_out) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  }
  if (scheme_out != "http" && scheme_out != "ws") return false;
  std::string_view rest = url.substr(mark + 3);
  const auto slash = rest.find('/');
  const std::string_view auth = slash == std::string_view::npos ? rest : rest.substr(0, slash);
  path_out = slash == std::string_view::npos ? "/" : std::string(rest.substr(slash));
  if (auth.empty() || auth.find('@') != std::string_view::npos) return false;
  if (auth.front() == '[') {
    const auto bracket = auth.find(']');
    if (bracket == std::string_view::npos || bracket < 2) return false;
    host_out = std::string(auth.substr(1, bracket - 1));
    if (bracket + 1 < auth.size()) {
      if (auth[bracket + 1] != ':') return false;
      const std::string_view p = auth.substr(bracket + 2);
      const auto fc = std::from_chars(p.data(), p.data() + p.size(), port_out, 10);
      if (p.empty() || fc.ec != std::errc{} || fc.ptr != p.data() + p.size()) return false;
    } else {
      port_out = 80;
    }
  } else {
    const auto colon = auth.rfind(':');
    if (colon != std::string_view::npos && auth.find(':') == colon) {
      host_out = std::string(auth.substr(0, colon));
      const std::string_view p = auth.substr(colon + 1);
      const auto fc = std::from_chars(p.data(), p.data() + p.size(), port_out, 10);
      if (p.empty() || fc.ec != std::errc{} || fc.ptr != p.data() + p.size()) return false;
    } else if (colon == std::string_view::npos) {
      host_out = std::string(auth);
      port_out = 80;
    } else {
      return false;
    }
  }
  return !host_out.empty() && port_out > 0 && port_out < 65536;
}

bool is_loopback_name(std::string_view host) {
  return ascii_iequal(host, "127.0.0.1") || ascii_iequal(host, "localhost") || host == "::1";
}

Socket dial_tcp_blocking(std::string_view host, int port, int timeout_ms = 3000) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* info = nullptr;
  const std::string port_str = std::to_string(port);
  const std::string host_str(host);
  if (getaddrinfo(host_str.c_str(), port_str.c_str(), &hints, &info) != 0) return k_bad;

  Socket sock = k_bad;
  for (addrinfo* item = info; item != nullptr; item = item->ai_next) {
    Socket s = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (s == k_bad) continue;
    set_sock_nonblocking(s, true);
    const int rc = ::connect(s, item->ai_addr, static_cast<int>(item->ai_addrlen));
    bool ok = (rc == 0);
    if (!ok) {
#ifdef _WIN32
      const int err = WSAGetLastError();
      const bool in_prog = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
      const bool in_prog = (errno == EINPROGRESS || errno == EINTR);
#endif
      if (in_prog) {
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = s;
        pfd.events = POLLOUT;
        if (WSAPoll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLOUT)) {
#else
        pollfd pfd{};
        pfd.fd = s;
        pfd.events = POLLOUT;
        if (::poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLOUT)) {
#endif
          int so_err = 0;
          socklen_t len = sizeof so_err;
          if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len) == 0 && so_err == 0) {
            ok = true;
          }
        }
      }
    }
    if (ok) {
      set_sock_nonblocking(s, false);
      set_tcp_nodelay(s);
#ifdef _WIN32
      DWORD ms = static_cast<DWORD>(timeout_ms);
      setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
      setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
#else
      timeval tv{};
      tv.tv_sec = timeout_ms / 1000;
      tv.tv_usec = (timeout_ms % 1000) * 1000;
      setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
      sock = s;
      break;
    }
    close_sock(s);
  }
  freeaddrinfo(info);
  return sock;
}

bool send_all_blocking(Socket s, std::string_view data) {
#ifdef _WIN32
  constexpr int k_flags = 0;
#else
  constexpr int k_flags = MSG_NOSIGNAL;
#endif
  while (!data.empty()) {
    const int n = ::send(s, data.data(), static_cast<int>(std::min<std::size_t>(data.size(), 65536)), k_flags);
    if (n <= 0) return false;
    data.remove_prefix(static_cast<std::size_t>(n));
  }
  return true;
}

bool http_loopback_request(std::string_view host, int port, std::string_view method, std::string_view path,
                           int& status_out, std::string& body_out) {
  status_out = 0;
  body_out.clear();
  Socket s = dial_tcp_blocking(host, port, 3000);
  if (s == k_bad) return false;

  std::string req;
  req.reserve(128 + path.size());
  req += method;
  req += ' ';
  req += path;
  req += " HTTP/1.1\r\nHost: ";
  req += host;
  req += ':';
  req += std::to_string(port);
  req += "\r\nConnection: close\r\n\r\n";

  if (!send_all_blocking(s, req)) {
    close_sock(s);
    return false;
  }

  std::string raw;
  char buf[8192];
  for (;;) {
    const int n = ::recv(s, buf, sizeof buf, 0);
    if (n > 0) {
      raw.append(buf, static_cast<std::size_t>(n));
      if (raw.size() > 2 * 1024 * 1024) break;
      continue;
    }
    break;
  }
  close_sock(s);

  const auto sep = raw.find("\r\n\r\n");
  if (sep == std::string::npos) return false;
  const std::string_view head(raw.data(), sep);
  std::string_view rest(raw.data() + sep + 4, raw.size() - (sep + 4));

  const auto line_end = head.find("\r\n");
  const std::string_view status_line = line_end == std::string_view::npos ? head : head.substr(0, line_end);
  const auto sp1 = status_line.find(' ');
  if (sp1 == std::string_view::npos) return false;
  const auto sp2 = status_line.find(' ', sp1 + 1);
  const std::string_view code_sv =
      sp2 == std::string_view::npos ? status_line.substr(sp1 + 1) : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
  const auto fc = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), status_out, 10);
  if (fc.ec != std::errc{}) return false;

  bool chunked = false;
  std::size_t pos = line_end == std::string_view::npos ? head.size() : line_end + 2;
  while (pos < head.size()) {
    auto next = head.find("\r\n", pos);
    if (next == std::string_view::npos) next = head.size();
    const std::string_view line = head.substr(pos, next - pos);
    const auto colon = line.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view k = line.substr(0, colon);
      std::string_view v = line.substr(colon + 1);
      while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
      if (ascii_iequal(k, "transfer-encoding") && v.find("chunked") != std::string_view::npos) {
        chunked = true;
      }
    }
    if (next == head.size()) break;
    pos = next + 2;
  }

  if (!chunked) {
    body_out.assign(rest);
    return true;
  }

  std::size_t off = 0;
  while (off < rest.size()) {
    const auto crlf = rest.find("\r\n", off);
    if (crlf == std::string_view::npos) break;
    std::string_view sz_sv = rest.substr(off, crlf - off);
    const auto semi = sz_sv.find(';');
    if (semi != std::string_view::npos) sz_sv = sz_sv.substr(0, semi);
    std::size_t chunk_len = 0;
    const auto cfc = std::from_chars(sz_sv.data(), sz_sv.data() + sz_sv.size(), chunk_len, 16);
    if (cfc.ec != std::errc{}) break;
    off = crlf + 2;
    if (chunk_len == 0) break;
    if (off + chunk_len > rest.size()) break;
    body_out.append(rest.substr(off, chunk_len));
    off += chunk_len + 2;
  }
  return true;
}

std::string base64_encode_bytes(const unsigned char* data, std::size_t len) {
  static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (std::size_t i = 0; i < len; i += 3) {
    const std::uint32_t b0 = data[i];
    const std::uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0u;
    const std::uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0u;
    const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kAlpha[(triple >> 18) & 0x3fu]);
    out.push_back(kAlpha[(triple >> 12) & 0x3fu]);
    out.push_back((i + 1 < len) ? kAlpha[(triple >> 6) & 0x3fu] : '=');
    out.push_back((i + 2 < len) ? kAlpha[triple & 0x3fu] : '=');
  }
  return out;
}

std::string encode_masked_ws_frame(proxy::WsOpcode opcode, std::string_view payload) {
  unsigned char mask[4] = {0x12, 0x34, 0x56, 0x78};
  (void)RAND_bytes(mask, sizeof mask);

  std::string out;
  const std::size_t len = payload.size();
  const std::size_t hdr_len = (len <= 125 ? 2 : (len <= 65535 ? 4 : 10)) + 4;
  out.reserve(hdr_len + len);
  out.push_back(static_cast<char>(0x80u | (static_cast<unsigned char>(opcode) & 0x0fu)));
  if (len <= 125) {
    out.push_back(static_cast<char>(0x80u | len));
  } else if (len <= 65535) {
    out.push_back(static_cast<char>(0x80u | 126u));
    out.push_back(static_cast<char>((len >> 8) & 0xffu));
    out.push_back(static_cast<char>(len & 0xffu));
  } else {
    out.push_back(static_cast<char>(0x80u | 127u));
    const std::uint64_t u64 = static_cast<std::uint64_t>(len);
    for (int i = 0; i < 8; ++i) {
      out.push_back(static_cast<char>((u64 >> ((7 - i) * 8)) & 0xffu));
    }
  }
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>(mask[i]));
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(static_cast<char>(static_cast<unsigned char>(payload[i]) ^ mask[i & 3u]));
  }
  return out;
}

#ifdef _WIN32
std::string quote_win_arg(std::string_view arg) {
  if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string_view::npos) {
    return std::string(arg);
  }
  std::string out;
  out.push_back('"');
  std::size_t bs_count = 0;
  for (char ch : arg) {
    if (ch == '\\') {
      ++bs_count;
    } else if (ch == '"') {
      out.append(bs_count * 2 + 1, '\\');
      out.push_back('"');
      bs_count = 0;
    } else {
      out.append(bs_count, '\\');
      bs_count = 0;
      out.push_back(ch);
    }
  }
  out.append(bs_count * 2, '\\');
  out.push_back('"');
  return out;
}
#endif

std::string make_temp_profile_dir() {
  static std::atomic<std::uint64_t> counter{1};
#ifdef _WIN32
  const unsigned long pid = static_cast<unsigned long>(_getpid());
#else
  const unsigned long pid = static_cast<unsigned long>(::getpid());
#endif
  const std::uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
  const auto base = std::filesystem::temp_directory_path();
  const auto dir = base / ("wormhole-chromium-" + std::to_string(pid) + "-" + std::to_string(seq));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir.string();
}

std::string extract_devtools_ws_from_logs(std::string_view logs) {
  constexpr std::string_view k_marker = "DevTools listening on ";
  const auto pos = logs.find(k_marker);
  if (pos == std::string_view::npos) return {};
  const auto start = pos + k_marker.size();
  auto end = logs.find_first_of("\r\n", start);
  if (end == std::string_view::npos) end = logs.size();
  std::string_view url = logs.substr(start, end - start);
  while (!url.empty() && (url.back() == ' ' || url.back() == '\t')) url.remove_suffix(1);
  if (url.rfind("ws://", 0) == 0) return std::string(url);
  return {};
}

std::string read_devtools_active_port(const std::filesystem::path& profile_dir) {
  std::ifstream in(profile_dir / "DevToolsActivePort");
  if (!in) return {};
  std::string port_line;
  std::string path_line;
  if (!std::getline(in, port_line) || !std::getline(in, path_line)) return {};
  while (!port_line.empty() && (port_line.back() == '\r' || port_line.back() == ' ')) port_line.pop_back();
  while (!path_line.empty() && (path_line.back() == '\r' || path_line.back() == ' ')) path_line.pop_back();
  int port = 0;
  const auto fc = std::from_chars(port_line.data(), port_line.data() + port_line.size(), port, 10);
  if (fc.ec != std::errc{} || port <= 0 || port > 65535 || path_line.empty() || path_line.front() != '/') {
    return {};
  }
  return "ws://127.0.0.1:" + std::to_string(port) + path_line;
}

}  // namespace

bool parse_remote_json(std::string_view input, RemoteJson& out) {
  RemoteJsonParser parser(input);
  return parser.parse(out);
}

bool decode_base64_string(std::string_view input, std::string& out) {
  static constexpr auto decode_char = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  };
  out.clear();
  out.reserve((input.size() * 3) / 4);
  std::uint32_t acc = 0;
  int bits = 0;
  for (unsigned char ch : input) {
    if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
    const int val = decode_char(ch);
    if (val < 0) return false;
    acc = (acc << 6) | static_cast<std::uint32_t>(val);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xffu));
    }
  }
  return true;
}

std::string discover_chromium_binary(std::string_view configured_path) {
  if (!configured_path.empty() && configured_path != "auto") {
    const std::filesystem::path p(configured_path);
    if (p.has_parent_path()) {
      return is_exec_file(p) ? p.string() : std::string{};
    }
    return find_on_path(configured_path);
  }

#ifdef _WIN32
  for (const char* name : {"chrome.exe", "chromium.exe", "msedge.exe"}) {
    std::string found = find_on_path(name);
    if (!found.empty()) return found;
  }
  auto env_path = [](const char* var) -> std::filesystem::path {
    const char* val = std::getenv(var);
    return (val != nullptr && *val != '\0') ? std::filesystem::path(val) : std::filesystem::path();
  };
  const std::filesystem::path roots[] = {
      env_path("ProgramFiles"),
      env_path("ProgramFiles(x86)"),
      env_path("LocalAppData"),
  };
  const char* suffixes[] = {
      "Google/Chrome/Application/chrome.exe",
      "Chromium/Application/chrome.exe",
      "Microsoft/Edge/Application/msedge.exe",
  };
  for (const auto& root : roots) {
    if (root.empty()) continue;
    for (const char* suf : suffixes) {
      const auto candidate = root / suf;
      if (is_exec_file(candidate)) return candidate.string();
    }
  }
  return {};
#else
  for (const char* name : {"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge"}) {
    std::string found = find_on_path(name);
    if (!found.empty()) return found;
  }
  for (const char* path : {
           "/usr/bin/chromium",
           "/usr/bin/chromium-browser",
           "/usr/bin/google-chrome",
           "/usr/bin/google-chrome-stable",
           "/snap/bin/chromium",
           "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
           "/Applications/Chromium.app/Contents/MacOS/Chromium",
           "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
       }) {
    const std::filesystem::path p(path);
    if (is_exec_file(p)) return p.string();
  }
  return {};
#endif
}

bool resolve_cdp_ws_url(std::string_view cdp_url, std::string& ws_url_out, std::string& error_out) {
  ws_url_out.clear();
  error_out.clear();
  std::string scheme;
  std::string host;
  int port = 0;
  std::string path;
  if (!parse_ws_or_http_url(cdp_url, scheme, host, port, path)) {
    error_out = "Invalid CDP URL.";
    return false;
  }
  if (!is_loopback_name(host)) {
    error_out = "CDP endpoint must be on loopback (127.0.0.1/localhost).";
    return false;
  }

  auto try_http_json = [&](std::string_view method, std::string_view json_path, bool expect_array) -> std::string {
    int status = 0;
    std::string body;
    if (!http_loopback_request(host, port, method, json_path, status, body) || status < 200 || status >= 300) {
      return {};
    }
    RemoteJson parsed;
    if (!parse_remote_json(body, parsed)) return {};
    if (expect_array) {
      if (parsed.type != RemoteJson::Type::Array) return {};
      for (const RemoteJson& entry : parsed.array) {
        if (entry.str("type") == "page") {
          std::string ws = entry.str("webSocketDebuggerUrl");
          if (!ws.empty()) return ws;
        }
      }
      for (const RemoteJson& entry : parsed.array) {
        std::string ws = entry.str("webSocketDebuggerUrl");
        if (!ws.empty()) return ws;
      }
      return {};
    }
    return parsed.str("webSocketDebuggerUrl");
  };

  if (scheme == "ws") {
    if (path.rfind("/devtools/browser/", 0) == 0) {
      std::string page_ws = try_http_json("GET", "/json/list", true);
      if (page_ws.empty()) page_ws = try_http_json("PUT", "/json/new?about:blank", false);
      if (page_ws.empty()) page_ws = try_http_json("GET", "/json/new?about:blank", false);
      if (!page_ws.empty()) {
        ws_url_out = std::move(page_ws);
        return true;
      }
    }
    ws_url_out = std::string(cdp_url);
    return true;
  }

  // http:// CDP endpoint: discover a page target via /json/list or /json/new, else /json/version.
  std::string ws = try_http_json("GET", "/json/list", true);
  if (ws.empty()) ws = try_http_json("PUT", "/json/new?about:blank", false);
  if (ws.empty()) ws = try_http_json("GET", "/json/new?about:blank", false);
  if (ws.empty()) ws = try_http_json("GET", "/json/version", false);
  if (ws.empty()) {
    error_out = "Could not discover webSocketDebuggerUrl from CDP HTTP endpoint.";
    return false;
  }
  ws_url_out = std::move(ws);
  return true;
}

struct ChromiumProcess::Impl {
  std::filesystem::path user_data_dir;
  bool started = false;
#ifdef _WIN32
  HANDLE process = nullptr;
  HANDLE thread = nullptr;
  HANDLE job = nullptr;
  HANDLE stderr_read = nullptr;
#else
  pid_t pid = -1;
  int stderr_read = -1;
#endif
};

ChromiumProcess::ChromiumProcess() = default;
ChromiumProcess::~ChromiumProcess() { stop(); }

bool ChromiumProcess::start(const RemoteChromiumOptions& opts, int egress_proxy_port,
                            std::string& cdp_ws_url_out, std::string& error_out) {
  stop();
  cdp_ws_url_out.clear();
  error_out.clear();

  if (!opts.cdp_url.empty()) {
    return resolve_cdp_ws_url(opts.cdp_url, cdp_ws_url_out, error_out);
  }

  const std::string bin = discover_chromium_binary(opts.binary_path);
  if (bin.empty()) {
    error_out = "No Chromium/Chrome binary found for Remote Chromium.";
    return false;
  }

  auto impl = std::make_unique<Impl>();
  impl->user_data_dir = make_temp_profile_dir();

  std::vector<std::string> argv_list;
  argv_list.push_back(bin);
  if (opts.headless) {
    argv_list.push_back("--headless=new");
  }
  argv_list.push_back("--remote-debugging-port=0");
  argv_list.push_back("--user-data-dir=" + impl->user_data_dir.string());
  argv_list.push_back("--proxy-server=http://127.0.0.1:" + std::to_string(egress_proxy_port));
  argv_list.push_back("--proxy-bypass-list=");
  argv_list.push_back("--webrtc-ip-handling-policy=disable_non_proxied_udp");
  argv_list.push_back("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
  argv_list.push_back("--no-first-run");
  argv_list.push_back("--no-default-browser-check");
  argv_list.push_back("--disable-blink-features=AutomationControlled");
  argv_list.push_back("--window-size=1280,800");
  argv_list.push_back("--disable-sync");
  argv_list.push_back("--disable-background-networking");
  argv_list.push_back("--mute-audio");
  argv_list.push_back("--disable-dev-shm-usage");
  for (const std::string& extra : opts.extra_args) {
    if (!extra.empty()) argv_list.push_back(extra);
  }
  argv_list.push_back("about:blank");

#ifdef _WIN32
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof sa;
  sa.bInheritHandle = TRUE;
  HANDLE pipe_read = nullptr;
  HANDLE pipe_write = nullptr;
  if (!CreatePipe(&pipe_read, &pipe_write, &sa, 0)) {
    error_out = "Could not create Chromium log pipe.";
    std::error_code ec;
    std::filesystem::remove_all(impl->user_data_dir, ec);
    return false;
  }
  SetHandleInformation(pipe_read, HANDLE_FLAG_INHERIT, 0);

  HANDLE job = CreateJobObjectA(nullptr, nullptr);
  if (job != nullptr) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof jeli);
  }

  std::string cmdline;
  for (std::size_t i = 0; i < argv_list.size(); ++i) {
    if (i > 0) cmdline.push_back(' ');
    cmdline += quote_win_arg(argv_list[i]);
  }

  STARTUPINFOA si{};
  si.cb = sizeof si;
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = INVALID_HANDLE_VALUE;
  si.hStdOutput = pipe_write;
  si.hStdError = pipe_write;

  PROCESS_INFORMATION pi{};
  std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
  mutable_cmd.push_back('\0');
  const BOOL ok = CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                                 nullptr, &si, &pi);
  CloseHandle(pipe_write);
  if (!ok) {
    CloseHandle(pipe_read);
    if (job != nullptr) CloseHandle(job);
    error_out = "Failed to launch Chromium binary: " + bin;
    std::error_code ec;
    std::filesystem::remove_all(impl->user_data_dir, ec);
    return false;
  }
  if (job != nullptr) {
    AssignProcessToJobObject(job, pi.hProcess);
  }
  impl->process = pi.hProcess;
  impl->thread = pi.hThread;
  impl->job = job;
  impl->stderr_read = pipe_read;
  impl->started = true;
#else
  int pipe_fds[2] = {-1, -1};
  if (::pipe(pipe_fds) != 0) {
    error_out = "Could not create Chromium log pipe.";
    std::error_code ec;
    std::filesystem::remove_all(impl->user_data_dir, ec);
    return false;
  }
  fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);
  fcntl(pipe_fds[0], F_SETFL, fcntl(pipe_fds[0], F_GETFL, 0) | O_NONBLOCK);

  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
    error_out = "fork() failed launching Chromium.";
    std::error_code ec;
    std::filesystem::remove_all(impl->user_data_dir, ec);
    return false;
  }
  if (pid == 0) {
    ::setsid();
    ::close(pipe_fds[0]);
    ::dup2(pipe_fds[1], STDOUT_FILENO);
    ::dup2(pipe_fds[1], STDERR_FILENO);
    if (pipe_fds[1] != STDOUT_FILENO && pipe_fds[1] != STDERR_FILENO) {
      ::close(pipe_fds[1]);
    }
    const int devnull = ::open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDIN_FILENO);
      if (devnull != STDIN_FILENO) ::close(devnull);
    }
    std::vector<char*> c_argv;
    c_argv.reserve(argv_list.size() + 1);
    for (std::string& s : argv_list) c_argv.push_back(s.data());
    c_argv.push_back(nullptr);
    ::execvp(bin.c_str(), c_argv.data());
    ::_exit(127);
  }
  ::close(pipe_fds[1]);
  impl->pid = pid;
  impl->stderr_read = pipe_fds[0];
  impl->started = true;
#endif

  impl_ = std::move(impl);

  std::string logs;
  std::string browser_ws;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(12);
  while (std::chrono::steady_clock::now() < deadline) {
    char buf[4096];
#ifdef _WIN32
    DWORD avail = 0;
    while (PeekNamedPipe(impl_->stderr_read, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
      DWORD got = 0;
      if (!ReadFile(impl_->stderr_read, buf, sizeof buf, &got, nullptr) || got == 0) break;
      logs.append(buf, got);
      if (logs.size() > 256 * 1024) logs.erase(0, logs.size() - 65536);
    }
#else
    for (;;) {
      const ssize_t got = ::read(impl_->stderr_read, buf, sizeof buf);
      if (got > 0) {
        logs.append(buf, static_cast<std::size_t>(got));
        if (logs.size() > 256 * 1024) logs.erase(0, logs.size() - 65536);
        continue;
      }
      break;
    }
#endif
    browser_ws = extract_devtools_ws_from_logs(logs);
    if (browser_ws.empty()) {
      browser_ws = read_devtools_active_port(impl_->user_data_dir);
    }
    if (!browser_ws.empty()) break;
    if (!running()) {
      error_out = "Chromium exited before opening DevTools.";
      stop();
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  if (browser_ws.empty()) {
    error_out = "Timed out waiting for Chromium DevTools endpoint.";
    stop();
    return false;
  }

  if (!resolve_cdp_ws_url(browser_ws, cdp_ws_url_out, error_out)) {
    stop();
    return false;
  }
  return true;
}

void ChromiumProcess::drain_logs() {
  if (!impl_) return;
  char buf[4096];
#ifdef _WIN32
  if (impl_->stderr_read == nullptr) return;
  DWORD avail = 0;
  while (PeekNamedPipe(impl_->stderr_read, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
    DWORD got = 0;
    if (!ReadFile(impl_->stderr_read, buf, sizeof buf, &got, nullptr) || got == 0) break;
  }
#else
  if (impl_->stderr_read < 0) return;
  while (::read(impl_->stderr_read, buf, sizeof buf) > 0) {
  }
#endif
}

bool ChromiumProcess::running() const {
  if (!impl_ || !impl_->started) return false;
#ifdef _WIN32
  if (impl_->process == nullptr) return false;
  DWORD code = 0;
  if (!GetExitCodeProcess(impl_->process, &code)) return false;
  return code == STILL_ACTIVE;
#else
  if (impl_->pid <= 0) return false;
  int status = 0;
  const pid_t rc = ::waitpid(impl_->pid, &status, WNOHANG);
  if (rc == 0) return true;
  if (rc == impl_->pid) {
    impl_->pid = -1;
    return false;
  }
  return false;
#endif
}

void ChromiumProcess::stop() {
  if (!impl_) return;
#ifdef _WIN32
  if (impl_->job != nullptr) {
    TerminateJobObject(impl_->job, 1);
  }
  if (impl_->process != nullptr) {
    TerminateProcess(impl_->process, 1);
    WaitForSingleObject(impl_->process, 2000);
    CloseHandle(impl_->process);
    impl_->process = nullptr;
  }
  if (impl_->thread != nullptr) {
    CloseHandle(impl_->thread);
    impl_->thread = nullptr;
  }
  if (impl_->job != nullptr) {
    CloseHandle(impl_->job);
    impl_->job = nullptr;
  }
  if (impl_->stderr_read != nullptr) {
    CloseHandle(impl_->stderr_read);
    impl_->stderr_read = nullptr;
  }
#else
  if (impl_->pid > 0) {
    ::kill(-impl_->pid, SIGTERM);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    bool reaped = false;
    while (std::chrono::steady_clock::now() < deadline) {
      int status = 0;
      const pid_t rc = ::waitpid(impl_->pid, &status, WNOHANG);
      if (rc == impl_->pid) {
        reaped = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
      ::kill(-impl_->pid, SIGKILL);
      int status = 0;
      ::waitpid(impl_->pid, &status, 0);
    }
    impl_->pid = -1;
  }
  if (impl_->stderr_read >= 0) {
    ::close(impl_->stderr_read);
    impl_->stderr_read = -1;
  }
#endif
  if (!impl_->user_data_dir.empty()) {
    std::error_code ec;
    for (int attempt = 0; attempt < 5; ++attempt) {
      std::filesystem::remove_all(impl_->user_data_dir, ec);
      if (!ec || !std::filesystem::exists(impl_->user_data_dir, ec)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
  }
  impl_.reset();
}

struct CdpWsClient::Impl {
  Socket fd = k_bad;
  bool is_connected = false;
  bool is_closed = false;
  std::string in_buf;
  std::size_t in_off = 0;
  std::string out_buf;
  std::size_t out_off = 0;

  bool in_message = false;
  bool current_binary = false;
  std::string current_payload;
};

CdpWsClient::CdpWsClient() = default;
CdpWsClient::~CdpWsClient() { close(); }

bool CdpWsClient::connect(std::string_view ws_url, std::string& error_out) {
  close();
  error_out.clear();

  std::string scheme;
  std::string host;
  int port = 0;
  std::string path;
  if (!parse_ws_or_http_url(ws_url, scheme, host, port, path) || scheme != "ws") {
    error_out = "CDP WebSocket URL must use ws://.";
    return false;
  }
  if (!is_loopback_name(host)) {
    error_out = "CDP WebSocket host must be loopback.";
    return false;
  }

  Socket s = dial_tcp_blocking(host, port, 3000);
  if (s == k_bad) {
    error_out = "Failed to connect to CDP WebSocket.";
    return false;
  }

  unsigned char nonce[16] = {};
  if (RAND_bytes(nonce, sizeof nonce) != 1) {
    close_sock(s);
    error_out = "Failed to generate WebSocket handshake nonce.";
    return false;
  }
  const std::string ws_key = base64_encode_bytes(nonce, sizeof nonce);
  const std::string expected_accept = proxy::compute_websocket_accept(ws_key);

  std::string req;
  req.reserve(256 + path.size());
  req += "GET ";
  req += path;
  req += " HTTP/1.1\r\nHost: ";
  req += host;
  req += ':';
  req += std::to_string(port);
  req += "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ";
  req += ws_key;
  req += "\r\nSec-WebSocket-Version: 13\r\n\r\n";

  if (!send_all_blocking(s, req)) {
    close_sock(s);
    error_out = "Failed to send CDP WebSocket upgrade.";
    return false;
  }

  std::string resp;
  char buf[4096];
  std::size_t hdr_end = std::string::npos;
  while (resp.size() < 65536) {
    const int n = ::recv(s, buf, sizeof buf, 0);
    if (n <= 0) break;
    resp.append(buf, static_cast<std::size_t>(n));
    hdr_end = resp.find("\r\n\r\n");
    if (hdr_end != std::string::npos) break;
  }
  if (hdr_end == std::string::npos) {
    close_sock(s);
    error_out = "Incomplete CDP WebSocket upgrade response.";
    return false;
  }

  const std::string_view header_block(resp.data(), hdr_end);
  const auto line_end = header_block.find("\r\n");
  const std::string_view status_line =
      line_end == std::string_view::npos ? header_block : header_block.substr(0, line_end);
  if (status_line.find(" 101 ") == std::string_view::npos && status_line.find(" 101\r") == std::string_view::npos) {
    close_sock(s);
    error_out = "CDP WebSocket handshake did not return 101.";
    return false;
  }

  std::string got_accept;
  std::size_t pos = line_end == std::string_view::npos ? header_block.size() : line_end + 2;
  while (pos < header_block.size()) {
    auto next = header_block.find("\r\n", pos);
    if (next == std::string_view::npos) next = header_block.size();
    const std::string_view line = header_block.substr(pos, next - pos);
    const auto colon = line.find(':');
    if (colon != std::string_view::npos && ascii_iequal(line.substr(0, colon), "sec-websocket-accept")) {
      std::string_view val = line.substr(colon + 1);
      while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
      while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.remove_suffix(1);
      got_accept.assign(val);
    }
    if (next == header_block.size()) break;
    pos = next + 2;
  }
  if (got_accept != expected_accept) {
    close_sock(s);
    error_out = "CDP WebSocket Sec-WebSocket-Accept mismatch.";
    return false;
  }

  if (!set_sock_nonblocking(s, true)) {
    close_sock(s);
    error_out = "Could not set CDP WebSocket non-blocking.";
    return false;
  }

  impl_ = std::make_unique<Impl>();
  impl_->fd = s;
  impl_->is_connected = true;
  if (hdr_end + 4 < resp.size()) {
    impl_->in_buf.assign(resp.data() + hdr_end + 4, resp.size() - (hdr_end + 4));
  }
  return true;
}

void CdpWsClient::close() {
  if (!impl_) return;
  close_sock(impl_->fd);
  impl_->fd = k_bad;
  impl_->is_connected = false;
  impl_->is_closed = true;
  impl_.reset();
}

std::intptr_t CdpWsClient::native_fd() const noexcept {
  return impl_ ? static_cast<std::intptr_t>(impl_->fd) : static_cast<std::intptr_t>(k_bad);
}

bool CdpWsClient::connected() const noexcept { return impl_ && impl_->is_connected && !impl_->is_closed; }
bool CdpWsClient::closed() const noexcept { return !impl_ || impl_->is_closed; }
bool CdpWsClient::want_write() const noexcept { return impl_ && impl_->out_off < impl_->out_buf.size(); }

bool CdpWsClient::send_text(std::string_view text) {
  if (!connected()) return false;
  impl_->out_buf.append(encode_masked_ws_frame(proxy::WsOpcode::Text, text));
  return flush_writes();
}

bool CdpWsClient::send_pong(std::string_view payload) {
  if (!connected()) return false;
  impl_->out_buf.append(encode_masked_ws_frame(proxy::WsOpcode::Pong, payload));
  return flush_writes();
}

bool CdpWsClient::send_close(std::uint16_t code, std::string_view reason) {
  if (!connected()) return false;
  if (reason.size() > 123) reason = reason.substr(0, 123);
  std::string payload;
  payload.push_back(static_cast<char>((code >> 8) & 0xffu));
  payload.push_back(static_cast<char>(code & 0xffu));
  payload.append(reason);
  impl_->out_buf.append(encode_masked_ws_frame(proxy::WsOpcode::Close, payload));
  return flush_writes();
}

bool CdpWsClient::flush_writes() {
  if (!impl_ || impl_->fd == k_bad) return false;
#ifdef _WIN32
  constexpr int k_flags = 0;
#else
  constexpr int k_flags = MSG_NOSIGNAL;
#endif
  while (impl_->out_off < impl_->out_buf.size()) {
    const std::size_t rem = impl_->out_buf.size() - impl_->out_off;
    const int n = ::send(impl_->fd, impl_->out_buf.data() + impl_->out_off,
                         static_cast<int>(std::min<std::size_t>(rem, 65536)), k_flags);
    if (n > 0) {
      impl_->out_off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0) {
#ifndef _WIN32
      if (errno == EINTR) continue;
#endif
      if (sock_would_block()) break;
    }
    impl_->is_closed = true;
    return false;
  }
  if (impl_->out_off >= impl_->out_buf.size()) {
    impl_->out_buf.clear();
    impl_->out_off = 0;
  } else if (impl_->out_off >= 32768) {
    impl_->out_buf.erase(0, impl_->out_off);
    impl_->out_off = 0;
  }
  return true;
}

bool CdpWsClient::read_messages(std::vector<Message>& out) {
  if (!impl_ || impl_->fd == k_bad) return false;
  char buf[65536];
  for (;;) {
    const int n = ::recv(impl_->fd, buf, sizeof buf, 0);
    if (n > 0) {
      impl_->in_buf.append(buf, static_cast<std::size_t>(n));
      if (impl_->in_buf.size() - impl_->in_off > 32 * 1024 * 1024) {
        impl_->is_closed = true;
        return false;
      }
      continue;
    }
    if (n == 0) {
      impl_->is_closed = true;
      break;
    }
#ifndef _WIN32
    if (errno == EINTR) continue;
#endif
    if (sock_would_block()) break;
    impl_->is_closed = true;
    return false;
  }

  constexpr std::size_t k_max_cdp_frame = 16 * 1024 * 1024;
  std::size_t consumed = impl_->in_off;
  while (impl_->in_buf.size() - consumed >= 2) {
    const unsigned char b0 = static_cast<unsigned char>(impl_->in_buf[consumed]);
    const unsigned char b1 = static_cast<unsigned char>(impl_->in_buf[consumed + 1]);
    const bool fin = (b0 & 0x80u) != 0;
    const unsigned char opcode = b0 & 0x0fu;
    const bool masked = (b1 & 0x80u) != 0;
    std::uint64_t plen = b1 & 0x7fu;

    std::size_t hdr_len = 2;
    if (plen == 126) {
      if (impl_->in_buf.size() - consumed < 4) break;
      plen = (static_cast<std::uint64_t>(static_cast<unsigned char>(impl_->in_buf[consumed + 2])) << 8) |
             static_cast<std::uint64_t>(static_cast<unsigned char>(impl_->in_buf[consumed + 3]));
      hdr_len = 4;
    } else if (plen == 127) {
      if (impl_->in_buf.size() - consumed < 10) break;
      plen = 0;
      for (int i = 0; i < 8; ++i) {
        plen = (plen << 8) | static_cast<unsigned char>(impl_->in_buf[consumed + 2 + i]);
      }
      if ((plen & (1ull << 63)) != 0) {
        impl_->is_closed = true;
        return false;
      }
      hdr_len = 10;
    }

    if (plen > k_max_cdp_frame) {
      impl_->is_closed = true;
      return false;
    }
    const std::size_t mask_len = masked ? 4 : 0;
    const std::size_t total = hdr_len + mask_len + static_cast<std::size_t>(plen);
    if (impl_->in_buf.size() - consumed < total) break;

    std::string frame_payload(impl_->in_buf.data() + consumed + hdr_len + mask_len, static_cast<std::size_t>(plen));
    if (masked) {
      const unsigned char* mask = reinterpret_cast<const unsigned char*>(impl_->in_buf.data() + consumed + hdr_len);
      for (std::size_t i = 0; i < frame_payload.size(); ++i) {
        frame_payload[i] = static_cast<char>(static_cast<unsigned char>(frame_payload[i]) ^ mask[i & 3u]);
      }
    }
    consumed += total;

    if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Text) ||
        opcode == static_cast<unsigned char>(proxy::WsOpcode::Binary)) {
      impl_->current_binary = (opcode == static_cast<unsigned char>(proxy::WsOpcode::Binary));
      impl_->current_payload = std::move(frame_payload);
      if (fin) {
        out.push_back(Message{impl_->current_binary, std::move(impl_->current_payload)});
        impl_->current_payload.clear();
        impl_->in_message = false;
      } else {
        impl_->in_message = true;
      }
    } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Continuation)) {
      if (!impl_->in_message) {
        impl_->is_closed = true;
        return false;
      }
      if (impl_->current_payload.size() + frame_payload.size() > k_max_cdp_frame) {
        impl_->is_closed = true;
        return false;
      }
      impl_->current_payload.append(frame_payload);
      if (fin) {
        out.push_back(Message{impl_->current_binary, std::move(impl_->current_payload)});
        impl_->current_payload.clear();
        impl_->in_message = false;
      }
    } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Ping)) {
      send_pong(frame_payload);
    } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Pong)) {
      // Ignore pongs.
    } else if (opcode == static_cast<unsigned char>(proxy::WsOpcode::Close)) {
      impl_->is_closed = true;
      break;
    }
  }

  impl_->in_off = consumed;
  if (impl_->in_off >= impl_->in_buf.size()) {
    impl_->in_buf.clear();
    impl_->in_off = 0;
  } else if (impl_->in_off >= 32768) {
    impl_->in_buf.erase(0, impl_->in_off);
    impl_->in_off = 0;
  }
  return !impl_->is_closed;
}

RemoteChromiumManager::RemoteChromiumManager(RemoteChromiumOptions opts) : opts_(std::move(opts)) {
  if (opts_.enabled) {
    if (!opts_.cdp_url.empty()) {
      available_ = true;
    } else {
      available_ = !discover_chromium_binary(opts_.binary_path).empty();
    }
  }
}

RemoteChromiumManager::~RemoteChromiumManager() {
  request_shutdown();
  wait_until_empty(3000);
}

std::uint64_t RemoteChromiumManager::try_acquire_slot(std::function<void()> wake_fn) {
  std::lock_guard<std::mutex> lock(mu_);
  if (shutting_down_.load(std::memory_order_acquire)) return 0;
  if (opts_.max_sessions <= 0 || static_cast<int>(active_.size()) >= opts_.max_sessions) return 0;
  const std::uint64_t id = next_id_++;
  active_.emplace(id, std::move(wake_fn));
  return id;
}

void RemoteChromiumManager::release_slot(std::uint64_t id) {
  if (id == 0) return;
  std::lock_guard<std::mutex> lock(mu_);
  active_.erase(id);
  if (active_.empty()) {
    cv_.notify_all();
  }
}

int RemoteChromiumManager::active_sessions() const {
  std::lock_guard<std::mutex> lock(mu_);
  return static_cast<int>(active_.size());
}

void RemoteChromiumManager::request_shutdown() {
  shutting_down_.store(true, std::memory_order_release);
  std::vector<std::function<void()>> wakes;
  {
    std::lock_guard<std::mutex> lock(mu_);
    wakes.reserve(active_.size());
    for (const auto& [id, fn] : active_) {
      if (fn) wakes.push_back(fn);
    }
  }
  for (auto& fn : wakes) {
    fn();
  }
}

void RemoteChromiumManager::wait_until_empty(int timeout_ms) {
  std::unique_lock<std::mutex> lock(mu_);
  cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this]() { return active_.empty(); });
}

}  // namespace wormhole::http
