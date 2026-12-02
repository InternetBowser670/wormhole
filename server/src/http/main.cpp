#include "upstream.hpp"

#include "jar/jar.hpp"
#include "proxy/proxy.hpp"
#include "store/db.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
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
#include <netdb.h>
#include <netinet/in.h>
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
  explicit OwnedSocket(Socket value = k_bad) : socket(value) {}
  ~OwnedSocket() { close_socket(socket); }
  OwnedSocket(const OwnedSocket&) = delete;
  OwnedSocket& operator=(const OwnedSocket&) = delete;
  OwnedSocket(OwnedSocket&& other) noexcept : socket(other.socket) { other.socket = k_bad; }
  OwnedSocket& operator=(OwnedSocket&& other) noexcept {
    if (this != &other) {
      close_socket(socket);
      socket = other.socket;
      other.socket = k_bad;
    }
    return *this;
  }
  Socket release() {
    const Socket value = socket;
    socket = k_bad;
    return value;
  }
};

struct Options {
  std::string listen = "127.0.0.1:8080";
  std::string public_origin;
  std::string db_path = "wormhole.sqlite";
  std::string web = "web";
  std::string jar_path;
  std::string fixture_upstream;
  std::vector<std::string> allow;
  struct Seed {
    std::string token;
    std::string user;
    std::string embedder;
    std::int64_t remaining = 0;
  };
  std::vector<Seed> sessions;
  std::int64_t max_body = 256 * 1024;
  int inflight = 16;
  bool demo = false;
  bool max_body_set = false;
  bool inflight_set = false;
};

void fail(const std::string& message) { throw std::runtime_error(message); }

void usage() {
  std::cerr
      << "wormhole --listen HOST:PORT --public-origin ORIGIN --db FILE --web DIR\n"
      << "  --demo                  fixture allowlist, 1 in-flight, 256 KiB, token demo, 1 MiB\n"
      << "  --allow URL             repeatable; required unless --demo adds one\n"
      << "  --session TOK,USER,EMB,BYTES\n"
      << "  --fixture-upstream URL  dial this http origin instead of an allowlisted target\n"
      << "  --max-body BYTES\n"
      << "  --inflight N\n"
      << "  --jar FILE              defaults to the database path plus .jar\n";
}

bool parse_i64(std::string_view text, std::int64_t& out) {
  if (text.empty()) return false;
  try {
    std::size_t used = 0;
    const long long value = std::stoll(std::string(text), &used, 10);
    if (used != text.size() || value < 0) return false;
    out = static_cast<std::int64_t>(value);
    return true;
  } catch (...) {
    return false;
  }
}

bool parse_host_port(std::string_view spec, std::string& host, int& port) {
  try {
    if (!spec.empty() && spec.front() == '[') {
      const auto end = spec.find(']');
      if (end == std::string_view::npos || end + 2 > spec.size() || spec[end + 1] != ':') return false;
      host = std::string(spec.substr(1, end - 1));
      const int value = std::stoi(std::string(spec.substr(end + 2)));
      if (value < 0 || value > 65535) return false;
      port = value;
      return !host.empty();
    }
    const auto colon = spec.rfind(':');
    if (colon == std::string_view::npos || colon == 0) return false;
    host = std::string(spec.substr(0, colon));
    const int value = std::stoi(std::string(spec.substr(colon + 1)));
    if (value < 0 || value > 65535) return false;
    port = value;
    return !host.empty();
  } catch (...) {
    return false;
  }
}

Options parse_args(int argc, char** argv) {
  Options options;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    auto need = [&](std::string_view flag) {
      if (i + 1 >= argc) fail(std::string(flag) + " needs a value");
      return std::string(argv[++i]);
    };
    if (arg == "--help" || arg == "-h") {
      usage();
      std::exit(0);
    } else if (arg == "--listen") {
      options.listen = need(arg);
    } else if (arg == "--public-origin") {
      options.public_origin = need(arg);
    } else if (arg == "--db") {
      options.db_path = need(arg);
    } else if (arg == "--web") {
      options.web = need(arg);
    } else if (arg == "--jar") {
      options.jar_path = need(arg);
    } else if (arg == "--fixture-upstream") {
      options.fixture_upstream = need(arg);
    } else if (arg == "--allow") {
      options.allow.push_back(need(arg));
    } else if (arg == "--max-body") {
      if (!parse_i64(need(arg), options.max_body)) fail("--max-body must be a non-negative integer");
      options.max_body_set = true;
    } else if (arg == "--inflight") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 1000000) fail("--inflight must be a non-negative integer");
      options.inflight = static_cast<int>(value);
      options.inflight_set = true;
    } else if (arg == "--session") {
      const std::string raw = need(arg);
      Options::Seed seed;
      std::string part;
      std::vector<std::string> parts;
      std::istringstream stream(raw);
      while (std::getline(stream, part, ',')) parts.push_back(part);
      if (parts.size() != 4 || parts[0].empty() || parts[1].empty() || parts[2].empty()) {
        fail("--session must be token,user,embedder,bytes");
      }
      if (!parse_i64(parts[3], seed.remaining)) fail("--session bytes must be a non-negative integer");
      seed.token = parts[0];
      seed.user = parts[1];
      seed.embedder = parts[2];
      options.sessions.push_back(std::move(seed));
    } else if (arg == "--demo") {
      options.demo = true;
    } else {
      fail("unknown argument " + std::string(arg));
    }
  }
  if (options.demo) {
    if (!options.max_body_set) options.max_body = 262144;
    if (!options.inflight_set) options.inflight = 1;
    bool listed = false;
    for (const std::string& rule : options.allow) {
      if (rule == "https://fixture.local/page") listed = true;
    }
    if (!listed) options.allow.emplace_back("https://fixture.local/page");
    options.sessions.push_back(Options::Seed{"demo", "demo-user", "demo-embedder", 1048576});
  }
  while (!options.public_origin.empty() && options.public_origin.back() == '/') options.public_origin.pop_back();
  if (options.public_origin.rfind("http://", 0) != 0 && options.public_origin.rfind("https://", 0) != 0) {
    fail("--public-origin must be an http or https origin with no trailing slash");
  }
  if (options.allow.empty()) fail("an allowlist is required; pass --allow or --demo");
  if (options.sessions.empty()) fail("at least one --session is required, or pass --demo");
  if (options.jar_path.empty()) options.jar_path = options.db_path + ".jar";
  std::string host;
  int port = 0;
  if (!parse_host_port(options.listen, host, port)) fail("--listen must be host:port or [ipv6]:port");
  return options;
}

bool constraint_error(const std::exception& ex) {
  const std::string message = ex.what();
  return message.find("UNIQUE") != std::string::npos || message.find("constraint") != std::string::npos;
}

void seed_sessions(store::Db& db, const std::vector<Options::Seed>& sessions) {
  const auto expiry = std::chrono::system_clock::now() + std::chrono::hours(24 * 365 * 10);
  for (const Options::Seed& seed : sessions) {
    if (db.lookup_session(seed.token, std::chrono::system_clock::now())) continue;
    try {
      db.seed_embedder(seed.embedder, seed.remaining);
    } catch (const std::exception& ex) {
      if (!constraint_error(ex)) throw;
    }
    try {
      db.seed_user(seed.user, seed.embedder, seed.remaining);
    } catch (const std::exception& ex) {
      if (!constraint_error(ex)) throw;
    }
    try {
      db.insert_session(seed.token, seed.embedder, seed.user, expiry);
    } catch (const std::exception& ex) {
      if (!constraint_error(ex)) throw;
    }
  }
}

jar::Jar load_jar(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  std::ostringstream buffer;
  buffer << in.rdbuf();
  const std::string blob = buffer.str();
  if (blob.empty()) return {};
  return jar::Jar::import_state(blob);
}

void save_jar(const jar::Jar& jar, const std::string& path) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) return;
  out << jar.export_state();
}

std::vector<guard::Address> resolve_name(std::string_view host) {
  std::vector<guard::Address> found;
  const std::string name(host);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* info = nullptr;
  if (getaddrinfo(name.c_str(), nullptr, &hints, &info) != 0) return found;
  for (addrinfo* item = info; item != nullptr; item = item->ai_next) {
    char numeric[INET6_ADDRSTRLEN] = {};
    if (item->ai_family == AF_INET) {
      const auto* addr = reinterpret_cast<sockaddr_in*>(item->ai_addr);
      if (inet_ntop(AF_INET, &addr->sin_addr, numeric, sizeof numeric) == nullptr) continue;
      found.push_back(guard::Address{4, numeric});
    } else if (item->ai_family == AF_INET6) {
      const auto* addr = reinterpret_cast<sockaddr_in6*>(item->ai_addr);
      if (inet_ntop(AF_INET6, &addr->sin6_addr, numeric, sizeof numeric) == nullptr) continue;
      found.push_back(guard::Address{6, numeric});
    }
  }
  freeaddrinfo(info);
  return found;
}

void rewrite_origin_port(std::string& origin, int port) {
  const auto scheme = origin.find("://");
  if (scheme == std::string::npos) return;
  const auto auth = scheme + 3;
  auto auth_end = origin.find('/', auth);
  if (auth_end == std::string::npos) auth_end = origin.size();
  auto host_begin = origin.find('@', auth);
  if (host_begin == std::string::npos || host_begin > auth_end) host_begin = auth;
  else host_begin += 1;
  const std::string replacement = ":" + std::to_string(port);
  if (host_begin < auth_end && origin[host_begin] == '[') {
    const auto bracket = origin.find(']', host_begin);
    if (bracket == std::string::npos || bracket >= auth_end) return;
    if (origin.compare(bracket + 1, auth_end - (bracket + 1), ":0") == 0) {
      origin.replace(bracket + 1, auth_end - (bracket + 1), replacement);
    }
    return;
  }
  const auto colon = origin.rfind(':', auth_end);
  if (colon == std::string::npos || colon < host_begin) return;
  if (origin.compare(colon, auth_end - colon, ":0") == 0) origin.replace(colon, auth_end - colon, replacement);
}

struct Bound {
  OwnedSocket socket;
  std::string host;
  int port = 0;
};

bool send_all(Socket socket, std::string_view data) {
  while (!data.empty()) {
    const std::size_t chunk = data.size() > 1048576 ? 1048576 : data.size();
    const int sent = ::send(socket, data.data(), static_cast<int>(chunk), 0);
    if (sent <= 0) return false;
    data.remove_prefix(static_cast<std::size_t>(sent));
  }
  return true;
}

bool recv_some(Socket socket, std::string& buffer) {
  char chunk[4096];
  const int got = ::recv(socket, chunk, sizeof chunk, 0);
  if (got <= 0) return false;
  buffer.append(chunk, static_cast<std::size_t>(got));
  return true;
}

const char* reason_phrase(int status) {
  switch (status) {
    case 200: return "OK";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Error";
  }
}

void write_http(Socket socket, int status, const std::string& content_type, const proxy::Headers& extra,
                const std::string& body, bool head_only) {
  std::string wire = "HTTP/1.1 " + std::to_string(status) + " " + reason_phrase(status) + "\r\n";
  wire += "Content-Type: " + content_type + "\r\n";
  wire += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  wire += "Connection: close\r\n";
  for (const auto& header : extra) {
    wire += header.first;
    wire += ": ";
    wire += header.second;
    wire += "\r\n";
  }
  wire += "\r\n";
  if (!head_only) wire += body;
  send_all(socket, wire);
}

std::string html_page(std::string_view text) {
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body><p>" +
         std::string(text) + "</p></body></html>";
}

std::string js_quote(std::string_view text) {
  std::string out = "\"";
  for (unsigned char ch : text) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(ch));
    } else if (ch == '\n') {
      out += "\\n";
    } else if (ch == '\r') {
      out += "\\r";
    } else if (ch < 0x20) {
      continue;
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  out.push_back('"');
  return out;
}

int hex_value(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool percent_decode(std::string_view in, std::string& out) {
  out.clear();
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] != '%') {
      out.push_back(in[i]);
      continue;
    }
    if (i + 2 >= in.size()) return false;
    const int hi = hex_value(in[i + 1]);
    const int lo = hex_value(in[i + 2]);
    if (hi < 0 || lo < 0) return false;
    const char decoded = static_cast<char>((hi << 4) | lo);
    if (decoded == '\0') return false;
    out.push_back(decoded);
    i += 2;
  }
  return true;
}

bool under_root(const std::filesystem::path& root, const std::filesystem::path& full) {
  auto root_it = root.begin();
  auto full_it = full.begin();
  for (; root_it != root.end(); ++root_it, ++full_it) {
    if (full_it == full.end()) return false;
    if (*full_it != *root_it) return false;
  }
  return true;
}

std::string content_type_for(const std::filesystem::path& path) {
  std::string ext = path.extension().string();
  for (char& ch : ext) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  }
  if (ext == ".html" || ext == ".htm") return "text/html; charset=utf-8";
  if (ext == ".css") return "text/css; charset=utf-8";
  if (ext == ".js" || ext == ".mjs") return "text/javascript; charset=utf-8";
  if (ext == ".svg") return "image/svg+xml";
  if (ext == ".json" || ext == ".map") return "application/json";
  if (ext == ".png") return "image/png";
  if (ext == ".ico") return "image/x-icon";
  if (ext == ".txt") return "text/plain; charset=utf-8";
  if (ext == ".woff2") return "font/woff2";
  return "application/octet-stream";
}

struct StaticHit {
  int status = 404;
  std::string location;
  std::string content_type = "text/html; charset=utf-8";
  std::string body;
};

StaticHit serve_static(const std::filesystem::path& root, std::string_view url_path, std::string_view query) {
  StaticHit hit;
  std::string decoded;
  if (url_path.empty() || url_path.front() != '/' || !percent_decode(url_path, decoded)) {
    hit.status = 400;
    hit.body = html_page("Bad path.");
    return hit;
  }
  if (decoded.find('\\') != std::string::npos || decoded.find(':') != std::string::npos) {
    hit.status = 403;
    hit.body = html_page("Bad path.");
    return hit;
  }
  const bool slash = decoded.back() == '/';
  std::filesystem::path relative;
  std::size_t cursor = 0;
  while (cursor < decoded.size()) {
    if (decoded[cursor] == '/') {
      ++cursor;
      continue;
    }
    const auto next = decoded.find('/', cursor);
    const std::string segment = decoded.substr(cursor, next == std::string::npos ? std::string::npos : next - cursor);
    if (segment.empty() || segment == "." || segment == "..") {
      hit.status = 403;
      hit.body = html_page("Bad path.");
      return hit;
    }
    relative /= segment;
    if (next == std::string::npos) break;
    cursor = next + 1;
  }

  std::error_code error;
  const std::filesystem::path root_canon = std::filesystem::weakly_canonical(root, error);
  if (error) {
    hit.status = 500;
    hit.body = html_page("The web directory is not available.");
    return hit;
  }
  std::filesystem::path candidate = root_canon / relative;
  const std::filesystem::path canon = std::filesystem::weakly_canonical(candidate, error);
  if (error || !under_root(root_canon, canon)) {
    hit.status = 403;
    hit.body = html_page("Bad path.");
    return hit;
  }

  std::error_code dir_error;
  if (std::filesystem::is_directory(canon, dir_error)) {
    if (!slash && url_path != "/") {
      hit.status = 302;
      hit.location = std::string(url_path) + "/";
      if (!query.empty()) {
        hit.location.push_back('?');
        hit.location.append(query);
      }
      hit.body = html_page("Moved.");
      return hit;
    }
    candidate = canon / "index.html";
  } else {
    candidate = canon;
  }

  if (url_path == "/" && !std::filesystem::is_regular_file(candidate)) {
    hit.status = 200;
    hit.body =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body>"
        "<p><a href=\"/demo/\">Static demo</a></p><p><a href=\"/react/\">React demo</a></p></body></html>";
    return hit;
  }

  std::ifstream in(candidate, std::ios::binary);
  if (!in) {
    hit.status = 404;
    hit.body = html_page("Not found.");
    return hit;
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  hit.status = 200;
  hit.content_type = content_type_for(candidate);
  hit.body = buffer.str();
  return hit;
}

struct Incoming {
  std::string method;
  std::string target;
  proxy::Headers headers;
  std::string body;
};

bool read_request(Socket socket, Incoming& incoming, std::string& error_body) {
  std::string raw;
  while (raw.find("\r\n\r\n") == std::string::npos) {
    if (!recv_some(socket, raw)) {
      error_body = html_page("The request was incomplete.");
      return false;
    }
    if (raw.size() > 64 * 1024) {
      error_body = html_page("The request headers are too large.");
      return false;
    }
  }
  const auto header_end = raw.find("\r\n\r\n");
  const std::string header_block = raw.substr(0, header_end);
  std::string body = raw.substr(header_end + 4);
  std::string::size_type line_start = 0;
  bool first = true;
  while (line_start < header_block.size()) {
    auto line_end = header_block.find("\r\n", line_start);
    if (line_end == std::string::npos) line_end = header_block.size();
    const std::string line = header_block.substr(line_start, line_end - line_start);
    if (first) {
      const auto method_end = line.find(' ');
      const auto target_end = method_end == std::string::npos ? std::string::npos : line.find(' ', method_end + 1);
      if (method_end == std::string::npos || target_end == std::string::npos) {
        error_body = html_page("The request line is unreadable.");
        return false;
      }
      incoming.method = line.substr(0, method_end);
      incoming.target = line.substr(method_end + 1, target_end - method_end - 1);
      const std::string version = line.substr(target_end + 1);
      if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        error_body = html_page("The request version is not supported.");
        return false;
      }
      first = false;
    } else if (!line.empty()) {
      const auto colon = line.find(':');
      if (colon == std::string::npos) {
        error_body = html_page("A request header is unreadable.");
        return false;
      }
      std::string name = line.substr(0, colon);
      std::string value = line.substr(colon + 1);
      while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
      incoming.headers.emplace_back(std::move(name), std::move(value));
    }
    if (line_end == header_block.size()) break;
    line_start = line_end + 2;
  }
  if (incoming.target.empty() || incoming.target.front() != '/') {
    error_body = html_page("The request target must be a path.");
    return false;
  }

  std::int64_t content_length = 0;
  bool saw_length = false;
  for (const auto& header : incoming.headers) {
    std::string name = header.first;
    for (char& ch : name) {
      if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (name == "transfer-encoding") {
      error_body = html_page("Chunked requests are not accepted.");
      return false;
    }
    if (name == "content-length") {
      std::int64_t value = 0;
      if (!parse_i64(header.second, value)) {
        error_body = html_page("Content-Length is unreadable.");
        return false;
      }
      content_length = value;
      saw_length = true;
    }
  }
  if (saw_length && content_length > 1024 * 1024) {
    error_body = html_page("The request body is too large.");
    return false;
  }
  if (!saw_length) content_length = 0;
  while (static_cast<std::int64_t>(body.size()) < content_length) {
    if (!recv_some(socket, body)) {
      error_body = html_page("The request body was incomplete.");
      return false;
    }
  }
  if (static_cast<std::int64_t>(body.size()) > content_length) body.resize(static_cast<std::size_t>(content_length));
  incoming.body = std::move(body);
  return true;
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

Bound bind_listen(const std::string& spec) {
  std::string host;
  int requested = 0;
  if (!parse_host_port(spec, host, requested)) fail("--listen must be host:port or [ipv6]:port");
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  addrinfo* info = nullptr;
  const std::string port_text = std::to_string(requested);
  if (getaddrinfo(host.c_str(), port_text.c_str(), &hints, &info) != 0) fail("listen address did not resolve");
  Bound bound;
  bound.host = host;
  for (addrinfo* item = info; item != nullptr; item = item->ai_next) {
    OwnedSocket owned(::socket(item->ai_family, item->ai_socktype, item->ai_protocol));
    if (owned.socket == k_bad) continue;
    const int yes = 1;
    setsockopt(owned.socket, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof yes);
    if (::bind(owned.socket, item->ai_addr, static_cast<int>(item->ai_addrlen)) != 0) continue;
    if (::listen(owned.socket, 128) != 0) continue;
    sockaddr_storage storage{};
    socklen_t length = sizeof storage;
    if (::getsockname(owned.socket, reinterpret_cast<sockaddr*>(&storage), &length) != 0) continue;
    int port = requested;
    if (storage.ss_family == AF_INET) {
      port = ntohs(reinterpret_cast<sockaddr_in*>(&storage)->sin_port);
    } else if (storage.ss_family == AF_INET6) {
      port = ntohs(reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port);
    }
    bound.socket.socket = owned.release();
    bound.port = port;
    break;
  }
  freeaddrinfo(info);
  if (bound.socket.socket == k_bad) fail("could not listen on " + spec);
  return bound;
}

void serve_client(Socket raw, proxy::Service& service, const std::filesystem::path& web_root, const std::string& origin) {
  OwnedSocket client(raw);
  set_timeouts(client.socket);
  Incoming incoming;
  std::string error_body;
  if (!read_request(client.socket, incoming, error_body)) {
    if (!error_body.empty()) write_http(client.socket, 400, "text/html; charset=utf-8", {}, error_body, false);
    return;
  }
  const bool head = incoming.method == "HEAD";
  const auto query_at = incoming.target.find('?');
  const std::string path = query_at == std::string::npos ? incoming.target : incoming.target.substr(0, query_at);
  const std::string query = query_at == std::string::npos ? std::string() : incoming.target.substr(query_at + 1);

  if (path.rfind("/p/", 0) == 0) {
    proxy::Request request;
    request.method = incoming.method;
    request.target = incoming.target;
    request.headers = incoming.headers;
    request.body = incoming.body;
    proxy::Response response;
    try {
      response = service.handle(request, fetch_upstream);
    } catch (const std::exception& ex) {
      response.status = 500;
      response.content_type = "text/html; charset=utf-8";
      response.headers.clear();
      response.body = html_page(ex.what());
    }
    write_http(client.socket, response.status, response.content_type, response.headers, response.body, head);
    return;
  }

  if (incoming.method != "GET" && incoming.method != "HEAD") {
    write_http(client.socket, 405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    return;
  }
  if (path == "/backend.js") {
    const std::string body = "export const backendOrigin = " + js_quote(origin) + ";\n";
    write_http(client.socket, 200, "text/javascript; charset=utf-8", {}, body, head);
    return;
  }
  const StaticHit file = serve_static(web_root, path, query);
  proxy::Headers extra;
  if (!file.location.empty()) extra.push_back({"Location", file.location});
  write_http(client.socket, file.status, file.content_type, extra, file.body, head);
}

}  // namespace

int run(int argc, char** argv) {
#ifdef _WIN32
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
    std::cerr << "winsock startup failed\n";
    return 1;
  }
#endif
  try {
    Options options = parse_args(argc, argv);
    if (!std::filesystem::is_directory(options.web)) fail("web directory does not exist: " + options.web);
    std::string listen_host;
    int requested_port = 0;
    if (!parse_host_port(options.listen, listen_host, requested_port)) fail("--listen must be host:port");
    (void)listen_host;
    store::Db db(options.db_path);
    seed_sessions(db, options.sessions);
    jar::Jar jar = load_jar(options.jar_path);
    Bound bound = bind_listen(options.listen);
    if (requested_port == 0) rewrite_origin_port(options.public_origin, bound.port);

    const std::string jar_path = options.jar_path;
    auto persist = [&jar, jar_path]() { save_jar(jar, jar_path); };
    proxy::Settings settings;
    settings.public_origin = options.public_origin;
    settings.allow = options.allow;
    settings.fixture_upstream = options.fixture_upstream;
    settings.max_body = options.max_body;
    settings.inflight_cap = options.inflight;
    proxy::Service service(db, jar, std::move(settings), persist, resolve_name);
    const std::filesystem::path web_root = std::filesystem::path(options.web);
    const std::string origin = options.public_origin;

    std::cout << "listening " << bound.host << " " << bound.port << std::endl;

    while (true) {
      const Socket accepted = ::accept(bound.socket.socket, nullptr, nullptr);
      if (accepted == k_bad) continue;
      try {
        std::thread(serve_client, accepted, std::ref(service), web_root, origin).detach();
      } catch (...) {
        close_socket(accepted);
      }
    }
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    usage();
#ifdef _WIN32
    WSACleanup();
#endif
    return 1;
  }
}

}  // namespace wormhole::http

int main(int argc, char** argv) { return wormhole::http::run(argc, argv); }
