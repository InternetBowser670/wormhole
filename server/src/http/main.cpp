#include "oauth_http.hpp"
#include "upstream.hpp"
#include "version.hpp"

#include "auth/auth.hpp"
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
#include <mutex>
#include <sstream>
#include <optional>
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
  std::string dashboard_origin;
  bool dashboard_origin_set = false;
  std::string db_path = "wormhole.sqlite";
  std::string web = "web";
  std::string jar_path;
  std::string fixture_upstream;
  std::vector<std::string> allow;
  struct Seed {
    std::string token;
    std::string user;
    std::string embedder;
    std::int64_t user_remaining = 0;
    std::int64_t embedder_remaining = 0;
  };
  std::vector<Seed> sessions;
  std::int64_t max_body = 256 * 1024;
  int inflight = 16;
  bool demo = false;
  bool max_body_set = false;
  bool inflight_set = false;
  std::string google_client_id;
  std::string google_client_secret;
  std::string oauth_issuer;
  std::string oauth_token_url = "https://oauth2.googleapis.com/token";
  std::string oauth_jwks_url = "https://www.googleapis.com/oauth2/v3/certs";
  std::string oauth_jwks_file;
};

void fail(const std::string& message) { throw std::runtime_error(message); }

void usage() {
  std::cerr
      << "wormhole --listen HOST:PORT --public-origin ORIGIN --db FILE --web DIR\n"
      << "  --demo                  fixture allowlist, 1 in-flight, 256 KiB, token demo, 1 MiB\n"
      << "  --allow URL             repeatable; required unless --demo adds one\n"
      << "  --session TOK,USER,EMB,BYTES\n"
      << "  --session TOK,USER,EMB,USERBYTES,EMBEDDERBYTES\n"
      << "  --fixture-upstream URL  dial this http origin instead of an allowlisted target\n"
      << "  --max-body BYTES\n"
      << "  --inflight N\n"
      << "  --jar FILE              defaults to the database path plus .jar\n"
      << "  --google-client-id ID\n"
      << "  --google-client-secret SECRET\n"
      << "  --dashboard-origin ORIGIN         optional main-site origin for /dashboard (self disables auto-detect)\n"
      << "  --oauth-issuer ISSUER             empty means https://accounts.google.com\n"
      << "  --oauth-token-url URL             default https://oauth2.googleapis.com/token\n"
      << "  --oauth-jwks-url URL              default https://www.googleapis.com/oauth2/v3/certs\n"
      << "  --oauth-jwks-file FILE            optional; skips the JWKS fetch\n";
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

std::string derive_dashboard_origin(std::string_view public_origin) {
  const auto scheme_end = public_origin.find("://");
  if (scheme_end == std::string_view::npos) return {};
  const std::string_view scheme = public_origin.substr(0, scheme_end + 3);
  const std::string_view rest = public_origin.substr(scheme_end + 3);
  if (rest.empty() || rest.front() == '[' || rest.find('/') != std::string_view::npos) return {};
  const auto colon = rest.rfind(':');
  const std::string_view host = colon == std::string_view::npos ? rest : rest.substr(0, colon);
  const std::string_view port = colon == std::string_view::npos ? std::string_view{} : rest.substr(colon);
  const auto dot = host.find('.');
  if (dot == std::string_view::npos || dot == 0 || dot + 1 >= host.size()) return {};
  const std::string_view label = host.substr(0, dot);
  const std::string_view parent = host.substr(dot + 1);
  if (parent.find('.') == std::string_view::npos) return {};
  if (label == "api") {
    return std::string(scheme) + std::string(parent) + std::string(port);
  }
  if (label.size() > 4 && label.substr(label.size() - 4) == "-api") {
    return std::string(scheme) + std::string(label.substr(0, label.size() - 4)) + "." + std::string(parent) +
           std::string(port);
  }
  return {};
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
      if ((parts.size() != 4 && parts.size() != 5) || parts[0].empty() || parts[1].empty() || parts[2].empty()) {
        fail("--session must be token,user,embedder,bytes or token,user,embedder,userBytes,embedderBytes");
      }
      if (parts.size() == 4) {
        std::int64_t bytes = 0;
        if (!parse_i64(parts[3], bytes)) fail("--session bytes must be a non-negative integer");
        seed.user_remaining = bytes;
        seed.embedder_remaining = bytes;
      } else if (!parse_i64(parts[3], seed.user_remaining) || !parse_i64(parts[4], seed.embedder_remaining)) {
        fail("--session bytes must be a non-negative integer");
      }
      seed.token = parts[0];
      seed.user = parts[1];
      seed.embedder = parts[2];
      options.sessions.push_back(std::move(seed));
    } else if (arg == "--google-client-id") {
      options.google_client_id = need(arg);
    } else if (arg == "--google-client-secret") {
      options.google_client_secret = need(arg);
    } else if (arg == "--dashboard-origin") {
      options.dashboard_origin = need(arg);
      options.dashboard_origin_set = true;
    } else if (arg == "--oauth-issuer") {
      options.oauth_issuer = need(arg);
    } else if (arg == "--oauth-token-url") {
      options.oauth_token_url = need(arg);
    } else if (arg == "--oauth-jwks-url") {
      options.oauth_jwks_url = need(arg);
    } else if (arg == "--oauth-jwks-file") {
      options.oauth_jwks_file = need(arg);
    } else if (arg == "--demo") {
      options.demo = true;
    } else {
      fail("unknown argument " + std::string(arg));
    }
  }
  if (options.demo) {
    if (!options.max_body_set) options.max_body = 262144;
    if (!options.inflight_set) options.inflight = 1;
    auto ensure_allow = [&](const std::string& target) {
      for (const std::string& rule : options.allow) {
        if (rule == target) return;
      }
      options.allow.push_back(target);
    };
    ensure_allow("https://fixture.local/page");
    ensure_allow("https://fixture.local/next");
    ensure_allow("https://fixture.local/style.css");
    options.sessions.push_back(Options::Seed{"demo", "demo-user", "demo-embedder", 1048576, 1048576});
  }
  while (!options.public_origin.empty() && options.public_origin.back() == '/') options.public_origin.pop_back();
  if (options.public_origin.rfind("http://", 0) != 0 && options.public_origin.rfind("https://", 0) != 0) {
    fail("--public-origin must be an http or https origin with no trailing slash");
  }
  if (options.dashboard_origin_set) {
    while (!options.dashboard_origin.empty() && options.dashboard_origin.back() == '/') {
      options.dashboard_origin.pop_back();
    }
    if (options.dashboard_origin == "self" || options.dashboard_origin == "none") {
      options.dashboard_origin.clear();
    } else if (!options.dashboard_origin.empty() &&
               options.dashboard_origin.rfind("http://", 0) != 0 &&
               options.dashboard_origin.rfind("https://", 0) != 0) {
      fail("--dashboard-origin must be an http or https origin, or self");
    }
    if (options.dashboard_origin == options.public_origin) options.dashboard_origin.clear();
  } else {
    options.dashboard_origin = derive_dashboard_origin(options.public_origin);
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
      db.seed_embedder(seed.embedder, seed.embedder_remaining);
    } catch (const std::exception& ex) {
      if (!constraint_error(ex)) throw;
    }
    try {
      db.seed_user(seed.user, seed.embedder, seed.user_remaining);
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
    case 204: return "No Content";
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
  if (status != 204) {
    wire += "Content-Type: " + content_type + "\r\n";
    wire += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  }
  wire += "Connection: close\r\n";
  for (const auto& header : extra) {
    wire += header.first;
    wire += ": ";
    wire += header.second;
    wire += "\r\n";
  }
  wire += "\r\n";
  if (!head_only && status != 204) wire += body;
  send_all(socket, wire);
}

std::string html_page(std::string_view text) {
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body><p>" +
         std::string(text) + "</p></body></html>";
}

std::string html_escape(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (unsigned char ch : text) {
    switch (ch) {
      case '&':
        out += "&amp;";
        break;
      case '<':
        out += "&lt;";
        break;
      case '>':
        out += "&gt;";
        break;
      case '"':
        out += "&quot;";
        break;
      case '\'':
        out += "&#39;";
        break;
      default:
        out.push_back(static_cast<char>(ch));
        break;
    }
  }
  return out;
}

std::string js_quote(std::string_view text) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out = "\"";
  for (unsigned char ch : text) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(ch));
    } else if (ch == '\b') {
      out += "\\b";
    } else if (ch == '\f') {
      out += "\\f";
    } else if (ch == '\n') {
      out += "\\n";
    } else if (ch == '\r') {
      out += "\\r";
    } else if (ch == '\t') {
      out += "\\t";
    } else if (ch < 0x20) {
      out += "\\u00";
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 0x0F]);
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
        "<p><a href=\"/demo/\">Static demo</a></p><p><a href=\"/react/\">React demo</a></p>"
        "<p><a href=\"/dashboard/\">Embedder dashboard</a></p></body></html>";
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

struct AuthContext {
  store::Db* db = nullptr;
  std::mutex db_mutex;
  auth::Config config;
  std::string public_origin;
  std::string dashboard_origin;
  std::string token_url;
  std::string jwks_url;
  std::string jwks_file;
};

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

std::string header_value(const proxy::Headers& headers, std::string_view name) {
  std::string found;
  for (const auto& header : headers) {
    if (!ascii_iequal(header.first, name)) continue;
    if (!found.empty()) found += "; ";
    found += header.second;
  }
  return found;
}

std::string cookie_value(const proxy::Headers& headers, std::string_view name) {
  const std::string raw = header_value(headers, "cookie");
  std::size_t i = 0;
  while (i < raw.size()) {
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == ';')) ++i;
    if (i >= raw.size()) break;
    const auto eq = raw.find('=', i);
    const auto semi = raw.find(';', i);
    if (eq == std::string::npos || (semi != std::string::npos && semi < eq)) {
      i = semi == std::string::npos ? raw.size() : semi + 1;
      continue;
    }
    std::string key = raw.substr(i, eq - i);
    while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.pop_back();
    const std::size_t value_end = semi == std::string::npos ? raw.size() : semi;
    std::string value = raw.substr(eq + 1, value_end - (eq + 1));
    if (key == name) return value;
    i = value_end == raw.size() ? raw.size() : value_end + 1;
  }
  return {};
}

bool form_decode(std::string_view in, std::string& out) {
  std::string plus(in);
  for (char& ch : plus) {
    if (ch == '+') ch = ' ';
  }
  return percent_decode(plus, out);
}

bool parse_form(std::string_view query, std::vector<std::pair<std::string, std::string>>& out) {
  out.clear();
  std::size_t i = 0;
  while (i < query.size()) {
    std::size_t amp = query.find('&', i);
    if (amp == std::string_view::npos) amp = query.size();
    const std::string_view part = query.substr(i, amp - i);
    if (!part.empty()) {
      const auto eq = part.find('=');
      const std::string_view raw_key = eq == std::string_view::npos ? part : part.substr(0, eq);
      const std::string_view raw_val = eq == std::string_view::npos ? std::string_view{} : part.substr(eq + 1);
      std::string key;
      std::string value;
      if (!form_decode(raw_key, key) || !form_decode(raw_val, value)) return false;
      out.emplace_back(std::move(key), std::move(value));
    }
    if (amp == query.size()) break;
    i = amp + 1;
  }
  return true;
}

const std::string* form_field(const std::vector<std::pair<std::string, std::string>>& fields, std::string_view key) {
  const std::string* found = nullptr;
  for (const auto& item : fields) {
    if (item.first == key) found = &item.second;
  }
  return found;
}

std::string form_encode(std::string_view text) {
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char ch : text) {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
        ch == '.' || ch == '~') {
      out.push_back(static_cast<char>(ch));
    } else if (ch == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(hex[ch >> 4]);
      out.push_back(hex[ch & 15]);
    }
  }
  return out;
}

std::string read_limited(const std::string& path, std::size_t cap) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  std::string data;
  char buf[4096];
  while (in) {
    in.read(buf, sizeof buf);
    const auto n = in.gcount();
    if (n <= 0) break;
    if (data.size() + static_cast<std::size_t>(n) > cap) return std::string(cap + 1, 'x');
    data.append(buf, static_cast<std::size_t>(n));
  }
  return data;
}

std::string fetch_id_token(const AuthContext& auth, std::string_view code) {
  const std::string body = "grant_type=authorization_code&code=" + form_encode(code) +
                           "&redirect_uri=" + form_encode(auth.config.redirect_uri) +
                           "&client_id=" + form_encode(auth.config.client_id) +
                           "&client_secret=" + form_encode(auth.config.client_secret);
  const HttpResult response = http_request(auth.token_url, "POST", "application/x-www-form-urlencoded", body);
  if (response.status != 200) {
    std::cerr << "oauth token fetch failed: status=" << response.status << " error=" << response.error << '\n';
    return {};
  }
  const std::optional<std::string> token = auth::id_token_from_json(response.body);
  return token ? *token : std::string{};
}

std::string load_jwks(const AuthContext& auth) {
  constexpr std::size_t cap = 1024 * 1024;
  if (!auth.jwks_file.empty()) return read_limited(auth.jwks_file, cap);
  const HttpResult response = http_request(auth.jwks_url, "GET", "", "");
  if (response.status != 200) {
    std::cerr << "oauth jwks fetch failed: status=" << response.status << " error=" << response.error << '\n';
    return {};
  }
  if (response.body.size() > cap) return response.body.substr(0, cap + 1);
  return response.body;
}

bool dashboard_path(std::string_view path) {
  return path == "/dashboard" || path == "/dashboard/" || path == "/dashboard/index.html";
}

bool dashboard_api_path(std::string_view path) {
  return path == "/dashboard/session" || path == "/dashboard/grant" || path == "/dashboard/users" ||
         path == "/dashboard/admin" || path == "/dashboard/logout";
}

bool wants_json(const proxy::Headers& headers) {
  std::string accept = header_value(headers, "accept");
  for (char& ch : accept) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  }
  return accept.find("application/json") != std::string::npos;
}

bool is_https_origin(std::string_view origin) { return origin.rfind("https://", 0) == 0; }

std::string cookie_attrs(const AuthContext& auth, int max_age) {
  std::string attrs = "; HttpOnly; Path=/; SameSite=Lax; Max-Age=" + std::to_string(max_age);
  if (is_https_origin(auth.public_origin)) attrs += "; Secure";
  return attrs;
}

std::string safe_next_path(std::string_view next) {
  if (next == "/admin") return "/admin";
  return "/dashboard";
}

std::string dashboard_redirect_url(const AuthContext& auth, std::string_view next_path = "/dashboard") {
  if (!auth.dashboard_origin.empty()) return auth.dashboard_origin + safe_next_path(next_path);
  return "/dashboard/";
}

bool origin_allowed_for_cors(const AuthContext& auth, std::string_view req_origin) {
  if (req_origin.empty()) return false;
  if (!auth.dashboard_origin.empty() && req_origin == auth.dashboard_origin) return true;
  if (!auth.public_origin.empty() && req_origin == auth.public_origin) return true;
  return false;
}

bool origin_allowed_for_post(const AuthContext& auth, const proxy::Headers& headers) {
  const std::string req_origin = header_value(headers, "origin");
  if (req_origin.empty()) return true;
  return origin_allowed_for_cors(auth, req_origin);
}

void append_cors_headers(const AuthContext& auth, const proxy::Headers& req_headers, proxy::Headers& out) {
  const std::string req_origin = header_value(req_headers, "origin");
  if (origin_allowed_for_cors(auth, req_origin)) {
    out.push_back({"Access-Control-Allow-Origin", req_origin});
    out.push_back({"Access-Control-Allow-Credentials", "true"});
    out.push_back({"Vary", "Origin"});
  }
}

std::string embedder_json(const store::EmbedderIdentity& row) {
  std::string out = "{\"subject\":";
  out += js_quote(row.subject);
  out += ",\"email\":";
  out += js_quote(row.email);
  out += ",\"name\":";
  out += js_quote(row.name);
  out += ",\"admin\":";
  out += row.admin ? "true" : "false";
  out += ",\"unlimited\":";
  out += row.unlimited ? "true" : "false";
  out += ",\"balance\":";
  out += std::to_string(row.balance);
  out += "}";
  return out;
}

std::string dashboard_state_json(bool signed_in, bool google_configured, const store::EmbedderIdentity* who,
                                 std::string_view csrf, bool admin,
                                 const std::vector<store::EmbedderIdentity>& embedders,
                                 const std::vector<store::UserAccount>& users,
                                 const std::vector<std::string>& admins, bool include_ok = false) {
  std::string out = "{";
  if (include_ok) out += "\"ok\":true,";
  out += "\"signedIn\":";
  out += signed_in ? "true" : "false";
  out += ",\"googleConfigured\":";
  out += google_configured ? "true" : "false";
  if (signed_in && who != nullptr) {
    out += ",\"csrf\":";
    out += js_quote(csrf);
    out += ",\"embedder\":";
    out += embedder_json(*who);
    if (admin) {
      out += ",\"admins\":[";
      for (std::size_t i = 0; i < admins.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += js_quote(admins[i]);
      }
      out += "],\"embedders\":[";
      for (std::size_t i = 0; i < embedders.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += embedder_json(embedders[i]);
      }
      out += "],\"users\":[";
      for (std::size_t i = 0; i < users.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += "{\"id\":";
        out += js_quote(users[i].id);
        out += ",\"embedderId\":";
        out += js_quote(users[i].embedder_id);
        out += ",\"consumed\":";
        out += std::to_string(users[i].consumed);
        out += ",\"remaining\":";
        out += std::to_string(users[i].remaining);
        out += "}";
      }
      out += "]";
    }
  }
  out += "}\n";
  return out;
}

void write_dashboard_error(Socket socket, const AuthContext& auth, const Incoming& incoming, int status,
                           std::string_view message, bool head) {
  if (wants_json(incoming.headers)) {
    proxy::Headers extra;
    extra.push_back({"Cache-Control", "no-store"});
    append_cors_headers(auth, incoming.headers, extra);
    const std::string body = "{\"ok\":false,\"error\":" + js_quote(message) + "}\n";
    write_http(socket, status, "application/json; charset=utf-8", extra, body, head);
    return;
  }
  write_http(socket, status, "text/html; charset=utf-8", {}, html_page(message), head);
}

void handle_dashboard_options(Socket socket, const AuthContext& auth, const Incoming& incoming) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (!origin_allowed_for_cors(auth, req_origin)) {
    write_http(socket, 403, "text/html; charset=utf-8", {}, html_page("Origin not allowed."), false);
    return;
  }
  proxy::Headers extra;
  append_cors_headers(auth, incoming.headers, extra);
  extra.push_back({"Access-Control-Allow-Methods", "GET, POST, OPTIONS"});
  extra.push_back({"Access-Control-Allow-Headers", "Content-Type, Accept"});
  extra.push_back({"Access-Control-Max-Age", "600"});
  write_http(socket, 204, "text/plain; charset=utf-8", extra, "", true);
}

void write_logged_out(Socket socket, const std::filesystem::path& web_root, std::string_view path, bool head) {
  if (path == "/dashboard") {
    proxy::Headers extra;
    extra.push_back({"Location", "/dashboard/"});
    const std::string body =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body>"
        "<p><a href=\"/auth/google\">Sign in with Google</a></p><p>Moved.</p></body></html>";
    write_http(socket, 302, "text/html; charset=utf-8", extra, body, head);
    return;
  }
  const StaticHit file = serve_static(web_root, "/dashboard/index.html", "");
  write_http(socket, file.status, file.content_type, {}, file.body, head);
}

std::optional<store::DashboardSession> dashboard_session_locked(store::Db& db, const proxy::Headers& headers) {
  const std::string token = cookie_value(headers, "wh_dashboard");
  if (token.empty()) return std::nullopt;
  return db.lookup_dashboard_session(token, std::chrono::system_clock::now());
}

void handle_google_start(Socket socket, AuthContext& auth, std::string_view query, bool head) {
  if (auth.config.client_id.empty()) {
    write_http(socket, 503, "text/html; charset=utf-8", {}, html_page("Google sign-in is not configured."), head);
    return;
  }
  std::string next_path = "/dashboard";
  std::vector<std::pair<std::string, std::string>> fields;
  if (!query.empty() && parse_form(query, fields)) {
    if (const std::string* next = form_field(fields, "next")) {
      next_path = safe_next_path(*next);
    }
  }
  auth::BeginResult started;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    started = auth::begin_sign_in(*auth.db, auth.config, std::chrono::system_clock::now());
  }
  proxy::Headers extra;
  extra.push_back({"Location", started.location});
  extra.push_back({"Set-Cookie", "wh_oauth_state=" + started.state + cookie_attrs(auth, 600)});
  if (!auth.dashboard_origin.empty()) {
    extra.push_back({"Set-Cookie", "wh_oauth_next=" + next_path + cookie_attrs(auth, 600)});
  }
  write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Redirecting to Google."), head);
}

void handle_google_callback(Socket socket, AuthContext& auth, const Incoming& incoming, std::string_view query, bool head) {
  if (auth.config.client_id.empty()) {
    write_http(socket, 503, "text/html; charset=utf-8", {}, html_page("Google sign-in is not configured."), head);
    return;
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(query, fields)) {
    if (!auth.dashboard_origin.empty()) {
      proxy::Headers extra;
      extra.push_back({"Location", auth.dashboard_origin + "/dashboard?auth_error=malformed"});
      extra.push_back({"Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, 0)});
      extra.push_back({"Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, 0)});
      write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Sign-in failed."), head);
      return;
    }
    write_http(socket, 400, "text/html; charset=utf-8", {}, html_page("auth_result=malformed"), head);
    return;
  }
  const std::string* query_state = form_field(fields, "state");
  const std::string* code = form_field(fields, "code");
  const std::string cookie = cookie_value(incoming.headers, "wh_oauth_state");
  const std::string query_state_text = query_state == nullptr ? std::string() : *query_state;
  const bool match = !cookie.empty() && query_state != nullptr && cookie == *query_state;
  std::string id_token;
  std::string jwks;
  if (match) {
    if (code != nullptr && !code->empty()) id_token = fetch_id_token(auth, *code);
    if (!id_token.empty()) jwks = load_jwks(auth);
  }
  auth::FinishResult finished;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    finished = auth::finish_sign_in(*auth.db, auth.config, cookie, query_state_text, id_token, jwks,
                                    std::chrono::system_clock::now());
  }
  if (finished.code != auth::Code::ok) {
    std::cerr << "oauth callback rejected: " << auth::code_name(finished.code) << '\n';
    if (!auth.dashboard_origin.empty()) {
      proxy::Headers extra;
      extra.push_back(
          {"Location", auth.dashboard_origin + "/dashboard?auth_error=" + std::string(auth::code_name(finished.code))});
      extra.push_back({"Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, 0)});
      extra.push_back({"Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, 0)});
      write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Sign-in failed."), head);
      return;
    }
    write_http(socket, 400, "text/html; charset=utf-8", {},
               html_page(std::string("auth_result=") + auth::code_name(finished.code)), head);
    return;
  }
  const std::string next_path = safe_next_path(cookie_value(incoming.headers, "wh_oauth_next"));
  proxy::Headers extra;
  extra.push_back({"Location", dashboard_redirect_url(auth, next_path)});
  extra.push_back({"Set-Cookie", "wh_dashboard=" + finished.session_token + cookie_attrs(auth, 43200)});
  extra.push_back({"Set-Cookie", "wh_oauth_state=" + cookie_attrs(auth, 0)});
  if (!auth.dashboard_origin.empty()) {
    extra.push_back({"Set-Cookie", "wh_oauth_next=" + cookie_attrs(auth, 0)});
  }
  write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Signed in."), head);
}

std::string signed_in_page_locked(AuthContext& auth, const store::EmbedderIdentity& who, std::string_view csrf,
                                  bool admin) {
  if (!admin) return auth::render_signed_in(who, false, csrf);
  return auth::render_signed_in(who, true, csrf, auth.db->list_embedders(), auth.db->list_users(),
                                auth.db->list_admins());
}

std::string signed_in_json_locked(AuthContext& auth, const store::EmbedderIdentity& who, std::string_view csrf,
                                  bool admin, bool include_ok) {
  const bool configured = !auth.config.client_id.empty();
  if (!admin) return dashboard_state_json(true, configured, &who, csrf, false, {}, {}, {}, include_ok);
  return dashboard_state_json(true, configured, &who, csrf, true, auth.db->list_embedders(), auth.db->list_users(),
                              auth.db->list_admins(), include_ok);
}

void insert_before_body(std::string& html, const std::string& paragraph) {
  const auto at = html.rfind("</body>");
  if (at == std::string::npos) html += paragraph;
  else html.insert(at, paragraph);
}

void handle_dashboard_session(Socket socket, AuthContext& auth, const Incoming& incoming, bool head) {
  const bool configured = !auth.config.client_id.empty();
  std::string body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      body = dashboard_state_json(false, configured, nullptr, "", false, {}, {}, {});
    } else {
      const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
      if (!who) {
        body = dashboard_state_json(false, configured, nullptr, "", false, {}, {}, {});
      } else {
        const bool admin = auth::is_admin(*auth.db, who->subject);
        body = signed_in_json_locked(auth, *who, session->csrf, admin, false);
      }
    }
  }
  proxy::Headers extra;
  extra.push_back({"Cache-Control", "no-store"});
  append_cors_headers(auth, incoming.headers, extra);
  write_http(socket, 200, "application/json; charset=utf-8", extra, body, head);
}

void handle_dashboard_logout(Socket socket, AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming.headers)) {
    write_dashboard_error(socket, auth, incoming, 403, "Origin not allowed.", head);
    return;
  }
  const std::string token = cookie_value(incoming.headers, "wh_dashboard");
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    write_dashboard_error(socket, auth, incoming, 400, "The form was unreadable.", head);
    return;
  }
  const std::string* csrf = form_field(fields, "csrf");
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (session) {
      if (csrf == nullptr || *csrf != session->csrf) {
        write_dashboard_error(socket, auth, incoming, 403, "The form token does not match.", head);
        return;
      }
      if (!token.empty()) auth.db->delete_dashboard_session(token);
    }
  }
  proxy::Headers extra;
  extra.push_back({"Cache-Control", "no-store"});
  extra.push_back({"Set-Cookie", "wh_dashboard=" + cookie_attrs(auth, 0)});
  append_cors_headers(auth, incoming.headers, extra);
  if (wants_json(incoming.headers)) {
    const std::string body =
        dashboard_state_json(false, !auth.config.client_id.empty(), nullptr, "", false, {}, {}, {}, true);
    write_http(socket, 200, "application/json; charset=utf-8", extra, body, head);
    return;
  }
  extra.push_back({"Location", dashboard_redirect_url(auth)});
  write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Signed out."), head);
}

void handle_dashboard(Socket socket, AuthContext& auth, const Incoming& incoming, const std::filesystem::path& web_root,
                      std::string_view path, bool head) {
  if (!auth.dashboard_origin.empty()) {
    proxy::Headers extra;
    extra.push_back({"Location", auth.dashboard_origin + "/dashboard"});
    write_http(socket, 302, "text/html; charset=utf-8", extra, html_page("Moved to the dashboard."), head);
    return;
  }
  std::string html;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      write_logged_out(socket, web_root, path, head);
      return;
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      write_logged_out(socket, web_root, path, head);
      return;
    }
    const bool admin = auth::is_admin(*auth.db, who->subject);
    html = signed_in_page_locked(auth, *who, session->csrf, admin);
  }
  write_http(socket, 200, "text/html; charset=utf-8", {}, html, head);
}

void handle_grant(Socket socket, AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming.headers)) {
    write_dashboard_error(socket, auth, incoming, 403, "Origin not allowed.", head);
    return;
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    write_dashboard_error(socket, auth, incoming, 400, "The form was unreadable.", head);
    return;
  }
  const std::string* subject = form_field(fields, "subject");
  const std::string* unlimited = form_field(fields, "unlimited");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    if (subject == nullptr || subject->empty() || unlimited == nullptr || csrf == nullptr) {
      write_dashboard_error(socket, auth, incoming, 400, "The form was incomplete.", head);
      return;
    }
    if (*csrf != session->csrf) {
      write_dashboard_error(socket, auth, incoming, 403, "The form token does not match.", head);
      return;
    }
    if (*unlimited != "0" && *unlimited != "1") {
      write_dashboard_error(socket, auth, incoming, 400, "The access value was unreadable.", head);
      return;
    }
    const bool on = *unlimited == "1";
    const auth::GrantCode granted = auth::grant_unlimited(*auth.db, who->subject, *subject, on);
    if (granted == auth::GrantCode::forbidden) {
      write_dashboard_error(socket, auth, incoming, 403, "You cannot change that access.", head);
      return;
    }
    if (granted == auth::GrantCode::missing) {
      write_dashboard_error(socket, auth, incoming, 404, "That embedder is not on file.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, true, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, true);
      const std::string paragraph = std::string("<p id=\"grant-result\">grant_bit=") + (on ? "1" : "0") + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.push_back({"Cache-Control", "no-store"});
    append_cors_headers(auth, incoming.headers, extra);
    write_http(socket, 200, "application/json; charset=utf-8", extra, response_body, head);
    return;
  }
  write_http(socket, 200, "text/html; charset=utf-8", {}, response_body, head);
}

void handle_user_remaining(Socket socket, AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming.headers)) {
    write_dashboard_error(socket, auth, incoming, 403, "Origin not allowed.", head);
    return;
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    write_dashboard_error(socket, auth, incoming, 400, "The form was unreadable.", head);
    return;
  }
  const std::string* user = form_field(fields, "user");
  const std::string* remaining_text = form_field(fields, "remaining");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    if (user == nullptr || user->empty() || remaining_text == nullptr || csrf == nullptr) {
      write_dashboard_error(socket, auth, incoming, 400, "The form was incomplete.", head);
      return;
    }
    if (*csrf != session->csrf) {
      write_dashboard_error(socket, auth, incoming, 403, "The form token does not match.", head);
      return;
    }
    if (!auth::is_admin(*auth.db, who->subject)) {
      write_dashboard_error(socket, auth, incoming, 403, "You cannot change that access.", head);
      return;
    }
    std::int64_t remaining = 0;
    if (!parse_i64(*remaining_text, remaining)) {
      write_dashboard_error(socket, auth, incoming, 400, "The remaining value was unreadable.", head);
      return;
    }
    if (!auth.db->set_user_remaining(*user, remaining)) {
      write_dashboard_error(socket, auth, incoming, 404, "That user is not on file.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, true, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, true);
      const std::string paragraph =
          "<p id=\"user-result\">user=" + html_escape(*user) + " remaining=" + std::to_string(remaining) + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.push_back({"Cache-Control", "no-store"});
    append_cors_headers(auth, incoming.headers, extra);
    write_http(socket, 200, "application/json; charset=utf-8", extra, response_body, head);
    return;
  }
  write_http(socket, 200, "text/html; charset=utf-8", {}, response_body, head);
}

void handle_admin(Socket socket, AuthContext& auth, const Incoming& incoming, bool head) {
  if (!origin_allowed_for_post(auth, incoming.headers)) {
    write_dashboard_error(socket, auth, incoming, 403, "Origin not allowed.", head);
    return;
  }
  std::vector<std::pair<std::string, std::string>> fields;
  if (!parse_form(incoming.body, fields)) {
    write_dashboard_error(socket, auth, incoming, 400, "The form was unreadable.", head);
    return;
  }
  const std::string* subject = form_field(fields, "subject");
  const std::string* admin_text = form_field(fields, "admin");
  const std::string* csrf = form_field(fields, "csrf");
  const bool json = wants_json(incoming.headers);
  std::string response_body;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::DashboardSession> session = dashboard_session_locked(*auth.db, incoming.headers);
    if (!session) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> who = auth.db->get_embedder(session->embedder_id);
    if (!who) {
      write_dashboard_error(socket, auth, incoming, 403, "Sign in required.", head);
      return;
    }
    if (subject == nullptr || subject->empty() || admin_text == nullptr || csrf == nullptr) {
      write_dashboard_error(socket, auth, incoming, 400, "The form was incomplete.", head);
      return;
    }
    if (*csrf != session->csrf) {
      write_dashboard_error(socket, auth, incoming, 403, "The form token does not match.", head);
      return;
    }
    if (*admin_text != "0" && *admin_text != "1") {
      write_dashboard_error(socket, auth, incoming, 400, "The access value was unreadable.", head);
      return;
    }
    const bool on = *admin_text == "1";
    const auth::GrantCode granted = auth::grant_admin(*auth.db, who->subject, *subject, on);
    if (granted == auth::GrantCode::forbidden) {
      write_dashboard_error(socket, auth, incoming, 403, "You cannot change that access.", head);
      return;
    }
    if (granted == auth::GrantCode::missing) {
      write_dashboard_error(socket, auth, incoming, 404, "That embedder is not on file.", head);
      return;
    }
    const std::optional<store::EmbedderIdentity> fresh = auth.db->get_embedder(who->subject);
    const bool still = fresh && fresh->admin;
    if (json) {
      response_body = signed_in_json_locked(auth, fresh ? *fresh : *who, session->csrf, still, true);
    } else {
      response_body = signed_in_page_locked(auth, fresh ? *fresh : *who, session->csrf, still);
      const std::string paragraph = std::string("<p id=\"admin-result\">admin_bit=") + (on ? "1" : "0") + "</p>";
      insert_before_body(response_body, paragraph);
    }
  }
  if (json) {
    proxy::Headers extra;
    extra.push_back({"Cache-Control", "no-store"});
    append_cors_headers(auth, incoming.headers, extra);
    write_http(socket, 200, "application/json; charset=utf-8", extra, response_body, head);
    return;
  }
  write_http(socket, 200, "text/html; charset=utf-8", {}, response_body, head);
}

void serve_client(Socket raw, proxy::Service& service, const std::filesystem::path& web_root, const std::string& origin,
                  AuthContext* auth) {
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
  const bool read_method = incoming.method == "GET" || incoming.method == "HEAD";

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

  if (auth != nullptr && incoming.method == "OPTIONS" && dashboard_api_path(path)) {
    handle_dashboard_options(client.socket, *auth, incoming);
    return;
  }
  if (auth != nullptr && path == "/auth/google") {
    if (!read_method) {
      write_http(client.socket, 405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      return;
    }
    handle_google_start(client.socket, *auth, query, head);
    return;
  }
  if (auth != nullptr && path == "/auth/google/callback") {
    if (!read_method) {
      write_http(client.socket, 405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      return;
    }
    handle_google_callback(client.socket, *auth, incoming, query, head);
    return;
  }
  if (auth != nullptr && path == "/dashboard/session") {
    if (!read_method) {
      write_dashboard_error(client.socket, *auth, incoming, 405, "Method not allowed.", false);
      return;
    }
    handle_dashboard_session(client.socket, *auth, incoming, head);
    return;
  }
  if (auth != nullptr && path == "/dashboard/logout") {
    if (incoming.method != "POST") {
      write_dashboard_error(client.socket, *auth, incoming, 405, "Method not allowed.", false);
      return;
    }
    handle_dashboard_logout(client.socket, *auth, incoming, false);
    return;
  }
  if (auth != nullptr && path == "/dashboard/grant") {
    if (incoming.method != "POST") {
      write_dashboard_error(client.socket, *auth, incoming, 405, "Method not allowed.", false);
      return;
    }
    handle_grant(client.socket, *auth, incoming, false);
    return;
  }
  if (auth != nullptr && path == "/dashboard/users") {
    if (incoming.method != "POST") {
      write_dashboard_error(client.socket, *auth, incoming, 405, "Method not allowed.", false);
      return;
    }
    handle_user_remaining(client.socket, *auth, incoming, false);
    return;
  }
  if (auth != nullptr && path == "/dashboard/admin") {
    if (incoming.method != "POST") {
      write_dashboard_error(client.socket, *auth, incoming, 405, "Method not allowed.", false);
      return;
    }
    handle_admin(client.socket, *auth, incoming, false);
    return;
  }
  if (auth != nullptr && dashboard_path(path)) {
    if (!read_method) {
      write_http(client.socket, 405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      return;
    }
    handle_dashboard(client.socket, *auth, incoming, web_root, path, head);
    return;
  }

  if (!read_method) {
    write_http(client.socket, 405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    return;
  }
  if (path == "/status") {
    proxy::Headers extra;
    extra.push_back({"Cache-Control", "no-store"});
    extra.push_back({"Access-Control-Allow-Origin", "*"});
    const std::string body = "{\"ok\":true,\"version\":" + js_quote(k_version) + "}\n";
    write_http(client.socket, 200, "application/json; charset=utf-8", extra, body, head);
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
    // Auth uses its own connection so a token fetch never shares the proxy lock.
    store::Db auth_db(options.db_path);
    jar::Jar jar = load_jar(options.jar_path);
    Bound bound = bind_listen(options.listen);
    if (requested_port == 0) rewrite_origin_port(options.public_origin, bound.port);

    AuthContext auth_context;
    auth_context.db = &auth_db;
    auth_context.config.client_id = options.google_client_id;
    auth_context.config.client_secret = options.google_client_secret;
    auth_context.config.redirect_uri = options.public_origin + "/auth/google/callback";
    auth_context.config.issuer = options.oauth_issuer;
    auth_context.public_origin = options.public_origin;
    auth_context.dashboard_origin = options.dashboard_origin;
    auth_context.token_url = options.oauth_token_url;
    auth_context.jwks_url = options.oauth_jwks_url;
    auth_context.jwks_file = options.oauth_jwks_file;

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
        std::thread(serve_client, accepted, std::ref(service), web_root, origin, &auth_context).detach();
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
