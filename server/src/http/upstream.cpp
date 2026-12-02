#include "upstream.hpp"

#include <chrono>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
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
#else
using Socket = int;
constexpr Socket k_bad = -1;
void close_socket(Socket socket) {
  if (socket != k_bad) ::close(socket);
}
#endif

struct OwnedSocket {
  Socket socket = k_bad;
  ~OwnedSocket() { close_socket(socket); }
  OwnedSocket() = default;
  OwnedSocket(const OwnedSocket&) = delete;
  OwnedSocket& operator=(const OwnedSocket&) = delete;
};

void set_timeouts(Socket socket) {
#ifdef _WIN32
  DWORD ms = 5000;
  setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
  setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
#else
  timeval tv{};
  tv.tv_sec = 5;
  setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
}

bool send_all(Socket socket, std::string_view data) {
  while (!data.empty()) {
    const int sent = ::send(socket, data.data(), static_cast<int>(data.size()), 0);
    if (sent <= 0) return false;
    data.remove_prefix(static_cast<std::size_t>(sent));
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

bool parse_connect(std::string_view url, std::string& host, int& port) {
  const auto mark = url.find("://");
  if (mark == std::string_view::npos) return false;
  const std::string scheme = lower_copy(url.substr(0, mark));
  if (scheme != "http") return false;
  std::string_view rest = url.substr(mark + 3);
  const auto slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);
  const auto colon = rest.rfind(':');
  if (colon == std::string_view::npos) {
    host = std::string(rest);
    port = 80;
    return !host.empty();
  }
  host = std::string(rest.substr(0, colon));
  try {
    port = std::stoi(std::string(rest.substr(colon + 1)));
  } catch (...) {
    return false;
  }
  return !host.empty() && port > 0 && port < 65536;
}

}  // namespace

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call) {
  proxy::UpstreamReply reply;
  std::string host;
  int port = 0;
  if (!parse_connect(call.connect_url, host, port)) {
    reply.error = "The upstream URL is not an http URL this binary can fetch.";
    return reply;
  }

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* info = nullptr;
  const std::string port_text = std::to_string(port);
  if (getaddrinfo(host.c_str(), port_text.c_str(), &hints, &info) != 0) {
    reply.error = "The upstream host did not resolve.";
    return reply;
  }

  OwnedSocket owned;
  for (addrinfo* item = info; item != nullptr; item = item->ai_next) {
    owned.socket = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (owned.socket == k_bad) continue;
    set_timeouts(owned.socket);
    if (::connect(owned.socket, item->ai_addr, static_cast<int>(item->ai_addrlen)) == 0) break;
    close_socket(owned.socket);
    owned.socket = k_bad;
  }
  freeaddrinfo(info);
  if (owned.socket == k_bad) {
    reply.error = "The upstream connection failed.";
    return reply;
  }

  std::string wire = call.method.empty() ? "GET" : call.method;
  wire += " ";
  wire += call.path_and_query.empty() ? "/" : call.path_and_query;
  wire += " HTTP/1.1\r\nHost: ";
  wire += call.host_header.empty() ? host : call.host_header;
  wire += "\r\nConnection: close\r\nAccept-Encoding: identity\r\n";
  for (const auto& header : call.headers) {
    wire += header.first;
    wire += ": ";
    wire += header.second;
    wire += "\r\n";
  }
  if (!call.body.empty()) {
    wire += "Content-Length: ";
    wire += std::to_string(call.body.size());
    wire += "\r\n";
  }
  wire += "\r\n";
  wire += call.body;
  if (!send_all(owned.socket, wire)) {
    reply.error = "The upstream request was not sent.";
    return reply;
  }

  std::string raw;
  char buffer[4096];
  while (raw.find("\r\n\r\n") == std::string::npos) {
    const int got = ::recv(owned.socket, buffer, sizeof buffer, 0);
    if (got <= 0) break;
    raw.append(buffer, static_cast<std::size_t>(got));
    if (raw.size() > 1024 * 1024) {
      reply.error = "The upstream headers were too large.";
      return reply;
    }
  }
  const auto header_end = raw.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    reply.error = "The upstream response had no header.";
    return reply;
  }
  const std::string header_block = raw.substr(0, header_end);
  std::string body = raw.substr(header_end + 4);
  std::string status_line;
  std::string::size_type line_start = 0;
  bool first = true;
  while (line_start < header_block.size()) {
    auto line_end = header_block.find("\r\n", line_start);
    if (line_end == std::string::npos) line_end = header_block.size();
    const std::string line = header_block.substr(line_start, line_end - line_start);
    if (first) {
      status_line = line;
      first = false;
    } else {
      const auto colon = line.find(':');
      if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        reply.headers.emplace_back(std::move(name), std::move(value));
      }
    }
    if (line_end == header_block.size()) break;
    line_start = line_end + 2;
  }
  const auto code_start = status_line.find(' ');
  if (code_start == std::string::npos) {
    reply.error = "The upstream status line was unreadable.";
    return reply;
  }
  try {
    reply.status = std::stoi(status_line.substr(code_start + 1, 3));
  } catch (...) {
    reply.error = "The upstream status line was unreadable.";
    return reply;
  }

  std::string transfer;
  for (const auto& header : reply.headers) {
    if (lower_copy(header.first) == "transfer-encoding") {
      transfer = lower_copy(header.second);
      break;
    }
  }
  if (transfer.find("chunked") != std::string::npos) {
    reply.error = "Chunked upstream responses are not accepted.";
    return reply;
  }

  std::int64_t content_length = -1;
  for (const auto& header : reply.headers) {
    if (lower_copy(header.first) == "content-length") {
      try {
        content_length = std::stoll(header.second);
      } catch (...) {
        content_length = -1;
      }
    }
  }
  const std::int64_t cap = call.max_body > 0 ? call.max_body : 256 * 1024;
  while (content_length < 0 || static_cast<std::int64_t>(body.size()) < content_length) {
    if (static_cast<std::int64_t>(body.size()) > cap) {
      reply.too_big = true;
      reply.bytes_read = static_cast<std::int64_t>(body.size());
      reply.body.clear();
      return reply;
    }
    const int got = ::recv(owned.socket, buffer, sizeof buffer, 0);
    if (got <= 0) break;
    body.append(buffer, static_cast<std::size_t>(got));
  }
  if (static_cast<std::int64_t>(body.size()) > cap) {
    reply.too_big = true;
    reply.bytes_read = static_cast<std::int64_t>(body.size());
    reply.body.clear();
    return reply;
  }
  reply.body = std::move(body);
  reply.bytes_read = static_cast<std::int64_t>(reply.body.size());
  return reply;
}

}  // namespace wormhole::http
