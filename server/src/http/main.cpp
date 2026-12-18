#include "api_http.hpp"
#include "config.hpp"
#include "dashboard_http.hpp"
#include "egress.hpp"
#include "http_wire.hpp"
#include "remote_chromium.hpp"
#include "remote_http.hpp"
#include "tunnel_http.hpp"
#include "upstream.hpp"
#include "version.hpp"

#include <openssl/evp.h>
#include <zlib.h>

#include "proxy/custom_domain.hpp"
#include "proxy/forwarded.hpp"
#include "proxy/proxy.hpp"
#include "proxy/remote_browser.hpp"
#include "store/db.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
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
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

namespace wormhole::http {

// --- Shared wire & static-file helpers (declared in http_wire.hpp) ---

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

std::string html_page(std::string_view text) {
  std::string out;
  out.reserve(108 + text.size());
  out += "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body><p>";
  out += text;
  out += "</p></body></html>";
  return out;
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
  std::string out;
  out.reserve(text.size() + 2);
  out.push_back('"');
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

namespace {

int hex_value(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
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
  if (ext == ".wasm") return "application/wasm";
  if (ext == ".svg") return "image/svg+xml";
  if (ext == ".json" || ext == ".map") return "application/json";
  if (ext == ".png") return "image/png";
  if (ext == ".ico") return "image/x-icon";
  if (ext == ".txt") return "text/plain; charset=utf-8";
  if (ext == ".pem" || ext == ".crt") return "application/x-pem-file";
  if (ext == ".woff2") return "font/woff2";
  return "application/octet-stream";
}

bool is_custom_domain_static_path(std::string_view path);

// Only called on bounded static cache fills, outside the cache lock. Never
// compress a target response, a session-specific page or a live tunnel here.
std::shared_ptr<const std::string> gzip_asset(const std::string& input) {
  std::string output(input.size(), '\0');
  z_stream stream{};
  if (deflateInit2(&stream, 6, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return {};
  stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
  stream.avail_in = static_cast<uInt>(input.size());
  stream.next_out = reinterpret_cast<Bytef*>(output.data());
  stream.avail_out = static_cast<uInt>(output.size());
  const int result = deflate(&stream, Z_FINISH);
  deflateEnd(&stream);
  if (result != Z_STREAM_END || stream.total_out >= input.size()) return {};
  return std::make_shared<const std::string>(output.data(), stream.total_out);
}

bool read_file_fast(const std::filesystem::path& path, std::string& out) {
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in) return false;
  const std::streampos end = in.tellg();
  if (end < 0) return false;
  const std::size_t size = static_cast<std::size_t>(end);
  out.resize(size);
  in.seekg(0, std::ios::beg);
  if (size > 0 && !in.read(out.data(), static_cast<std::streamsize>(size))) {
    out.clear();
    return false;
  }
  return true;
}

}  // namespace

bool percent_decode(std::string_view in, std::string& out) {
  out.clear();
  out.reserve(in.size());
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

StaticCache::StaticCache(const std::filesystem::path& web_root) {
  std::error_code error;
  root_canon_ = std::filesystem::weakly_canonical(web_root, error);
  if (error) root_canon_ = web_root;
}

std::optional<StaticHit> StaticCache::try_get_cached(std::string_view url_path) const {
  const auto now = std::chrono::steady_clock::now();
  std::shared_lock lock(mu_);
  const auto it = entries_.find(url_path);
  if (it == entries_.end() || it->second.expires <= now) return std::nullopt;
  StaticHit hit;
  hit.status = 200;
  hit.content_type = it->second.content_type;
  hit.shared_body = it->second.body;
  hit.gzip_body = it->second.gzip_body;
  return hit;
}

StaticHit StaticCache::serve(std::string_view url_path, std::string_view query) {
  if (auto cached = try_get_cached(url_path)) {
    return *cached;
  }

  constexpr auto k_cache_ttl = std::chrono::seconds(30);
  {
    std::filesystem::path disk_path;
    std::filesystem::file_time_type prev_mtime{};
    std::uintmax_t prev_size = 0;
    std::shared_ptr<const std::string> prev_body;
    std::shared_ptr<const std::string> prev_gzip;
    std::string prev_ct;
    {
      std::shared_lock lock(mu_);
      const auto it = entries_.find(url_path);
      if (it != entries_.end()) {
        disk_path = it->second.disk_path;
        prev_mtime = it->second.mtime;
        prev_size = it->second.file_size;
        prev_body = it->second.body;
        prev_gzip = it->second.gzip_body;
        prev_ct = it->second.content_type;
      }
    }
    if (!disk_path.empty() && prev_body) {
      std::error_code ec;
      const auto cur_mtime = std::filesystem::last_write_time(disk_path, ec);
      if (!ec) {
        const auto cur_size = std::filesystem::file_size(disk_path, ec);
        if (!ec && cur_mtime == prev_mtime && cur_size == prev_size) {
          const auto now = std::chrono::steady_clock::now();
          std::unique_lock lock(mu_);
          const auto it = entries_.find(url_path);
          if (it != entries_.end() && it->second.disk_path == disk_path && it->second.mtime == prev_mtime &&
              it->second.file_size == prev_size) {
            it->second.expires = now + k_cache_ttl;
          }
          StaticHit hit;
          hit.status = 200;
          hit.content_type = std::move(prev_ct);
          hit.shared_body = std::move(prev_body);
          hit.gzip_body = std::move(prev_gzip);
          return hit;
        }
      }
    }
  }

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
  std::filesystem::path candidate = root_canon_ / relative;
  const std::filesystem::path canon = std::filesystem::weakly_canonical(candidate, error);
  if (error || !under_root(root_canon_, canon)) {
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

  if (url_path == "/" && !std::filesystem::is_regular_file(candidate, dir_error)) {
    hit.status = 200;
    hit.body =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Wormhole</title></head><body>"
        "<p><a href=\"/demo/\">Static demo</a></p><p><a href=\"/react/\">React demo</a></p>"
        "<p><a href=\"/dashboard/\">Embedder dashboard</a></p></body></html>";
    return hit;
  }

  std::string body;
  if (!read_file_fast(candidate, body)) {
    hit.status = 404;
    hit.body = html_page("Not found.");
    return hit;
  }
  hit.status = 200;
  hit.content_type = content_type_for(candidate);
  const auto disk_size = body.size();
  if (url_path.ends_with("/frame/sw.js")) {
    constexpr std::string_view token = "{{WORMHOLE_VERSION}}";
    const auto ver = server_version();
    for (auto at = body.find(token); at != std::string::npos; at = body.find(token, at + ver.size())) {
      body.replace(at, token.size(), ver);
    }
  }
  auto shared = std::make_shared<const std::string>(std::move(body));
  hit.shared_body = shared;

  // Cache static assets using mtime + longer TTL to eliminate repeated disk I/O and copies.
  constexpr std::size_t k_max_cache_entries = 256;
  constexpr std::size_t k_max_cache_file_bytes = 2 * 1024 * 1024;
  if (shared->size() <= k_max_cache_file_bytes) {
    std::error_code st_err;
    const auto mtime = std::filesystem::last_write_time(candidate, st_err);
    if (shared->size() >= 1024 && is_custom_domain_static_path(url_path)) {
      hit.gzip_body = gzip_asset(*shared);
    }
    std::unique_lock lock(mu_);
    if (entries_.size() < k_max_cache_entries || entries_.find(url_path) != entries_.end()) {
      entries_.insert_or_assign(std::string(url_path), Entry{
          hit.content_type,
          std::move(shared),
          hit.gzip_body,
          candidate,
          st_err ? std::filesystem::file_time_type{} : mtime,
          disk_size,
          std::chrono::steady_clock::now() + k_cache_ttl,
      });
    }
  }
  return hit;
}

namespace {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket k_bad = INVALID_SOCKET;
void close_socket(Socket socket) {
  if (socket != k_bad) closesocket(socket);
}
bool set_nonblocking(Socket socket) {
  u_long mode = 1;
  return ioctlsocket(socket, FIONBIO, &mode) == 0;
}
bool is_would_block() {
  const int err = WSAGetLastError();
  return err == WSAEWOULDBLOCK;
}
bool shutting_down() { return false; }
int g_drain_seconds = 10;
#else
using Socket = int;
constexpr Socket k_bad = -1;
void close_socket(Socket socket) {
  if (socket != k_bad) ::close(socket);
}
bool set_nonblocking(Socket socket) {
  const int flags = fcntl(socket, F_GETFL, 0);
  if (flags < 0) return false;
  return fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
}
bool is_would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }

volatile std::sig_atomic_t g_stop = 0;
volatile std::sig_atomic_t g_reload = 0;
int g_signal_wake_fd = -1;

void handle_stop_signal(int) {
  g_stop = 1;
  if (g_signal_wake_fd >= 0) {
    const std::uint64_t one = 1;
    if (::write(g_signal_wake_fd, &one, sizeof one) < 0) {
    }
  }
}
void handle_reload_signal(int) {
  g_reload = 1;
  if (g_signal_wake_fd >= 0) {
    const std::uint64_t one = 1;
    if (::write(g_signal_wake_fd, &one, sizeof one) < 0) {
    }
  }
}
// True once SIGTERM/SIGINT arrived: /status reports draining so a load balancer stops sending new work.
bool shutting_down() { return g_stop != 0; }
int g_drain_seconds = 10;
#endif

void set_tcp_nodelay(Socket socket) {
  const int one = 1;
  setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
}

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

using Options = ServerConfig;

void fail(const std::string& message) { throw std::runtime_error(message); }

void usage() {
  std::cerr
      << "wormhole [--config FILE.json] --listen HOST:PORT --public-origin ORIGIN --db FILE|postgres://URL --web DIR\n"
      << "  --config FILE.json      load reproducible JSON config (CLI flags override JSON values)\n"
      << "  --demo                  fixture allowlist (demo token capped at 1 in-flight, 256 KiB, 1 MiB balance)\n"
      << "  --allow URL             repeatable; required unless --demo adds one\n"
      << "  --session TOK,USER,EMB,BYTES\n"
      << "  --session TOK,USER,EMB,USERBYTES,EMBEDDERBYTES\n"
      << "  --fixture-upstream URL  dial this http origin instead of an allowlisted target\n"
      << "  --max-body BYTES\n"
      << "  --inflight N\n"
      << "  --drain-seconds N       on SIGTERM, /status returns 503 and the process waits up to N s (default 10) for in-flight requests\n"
      << "  --trust-proxy CIDR|IP   repeatable (or comma-separated) trusted reverse-proxy CIDRs/IPs for X-Forwarded-* headers\n"
      << "  --egress-ip SPEC        repeatable (or comma-separated) local IPv4, IPv6, or IPv6 CIDR (e.g. 2001:db8::/64) source pool\n"
      << "  --egress-peer URL       repeatable (or comma-separated) egress peer (http[s]:// or socks5[h]://[user:pass@]host[:port])\n"
      << "  --egress-peer-file FILE hot-reloaded newline-separated egress peer list (mtime + SIGHUP)\n"
      << "  --egress-policy MODE    sticky (per-session, default), per-request, or per-host\n"
      << "  --egress-cooldown SEC   cooldown seconds after connect error or 429 (default 60)\n"
      << "  --egress-max-failures N consecutive failures before cooling down an egress entry (default 1)\n"
      << "  --egress-freebind       set IP_FREEBIND/IPV6_FREEBIND when binding local IPv4/IPv6 source addresses\n"
      << "  --tls-profile MODE      browser (default: modern TLS 1.2/1.3 + ALPN + session reuse) or default\n"
      << "  --no-http2              disable HTTP/2 ALPN negotiation (use HTTP/1.1 only)\n"
      << "  --free-demo-bytes BYTES           default 5242880 (5 MiB / 24h)\n"
      << "  --free-demo-requests N            default 60 / 24h\n"
      << "  --free-demo-rpm N                 default 15 / min\n"
      << "  --free-demo-max-body BYTES        default 524288 (512 KiB)\n"
      << "  --free-demo-ttl SECONDS           default 600 (10 min)\n"
      << "  --free-demo-inflight N            default 2\n"
      << "  --jar FILE              deprecated no-op (cookies are stored in --db)\n"
      << "  --google-client-id ID       optional; defaults to GOOGLE_CLIENT_ID\n"
      << "  --google-client-secret SECRET  optional; defaults to GOOGLE_CLIENT_SECRET\n"
      << "  --dashboard-origin ORIGIN         optional main-site origin for /dashboard (self disables auto-detect)\n"
      << "  --oauth-issuer ISSUER             empty means https://accounts.google.com\n"
      << "  --oauth-token-url URL             default https://oauth2.googleapis.com/token\n"
      << "  --oauth-jwks-url URL              default https://www.googleapis.com/oauth2/v3/certs\n"
      << "  --oauth-jwks-file FILE            optional; skips the JWKS fetch\n"
      << "  --verify-dns-file FILE            optional; local TXT fixture file for custom-domain DNS verification\n"
      << "  --verify-http-origin URL          optional; local HTTP origin for custom-domain challenge verification\n"
      << "  --tls-check-token TOKEN           optional; bearer/query token authorizing /internal/tls-check\n"
      << "  --x402-network NET                x402 CAIP-2 network (default eip155:84532; env WORMHOLE_X402_NETWORK)\n"
      << "  --x402-asset ADDR                 x402 ERC-20 token address (env WORMHOLE_X402_ASSET)\n"
      << "  --x402-asset-name NAME            EIP-712 token name (default USDC)\n"
      << "  --x402-asset-version VER          EIP-712 token version (default 2)\n"
      << "  --x402-pay-to ADDR                payee EVM address (env WORMHOLE_X402_PAY_TO)\n"
      << "  --x402-amount UNITS               operator invoice atomic units (default 12000000 = $12 USDC)\n"
      << "  --x402-bytes-per-unit BYTES       bytes credited per unit (default 16667 -> ~200 GB)\n"
      << "  --x402-overage-amount UNITS       overage atomic units per GB (default 30000 = $0.03 USDC)\n"
      << "  --x402-overage-bytes-per-unit B   bytes credited per overage unit (default 33334 -> ~1 GB)\n"
      << "  --x402-max-timeout SEC            quote authorization validity window in seconds (default 300)\n"
      << "  --x402-facilitator-url URL        remote facilitator base URL (empty = in-process dev facilitator; env WORMHOLE_X402_FACILITATOR_URL)\n"
      << "  --x402-facilitator-auth HEADER    Authorization header for remote facilitator (env WORMHOLE_X402_FACILITATOR_AUTH)\n"
      << "  --x402-dev-force-settle-fail      force in-process facilitator settle failure (for rollback testing)\n"
      << "  --no-x402-dev-signer              hide local dev signer option in dashboard session metadata\n"
      << "  --topup                           explicitly enable POST /v1/topup on non-loopback origins without a remote facilitator\n"
      << "  --no-topup                        disable POST /v1/topup (return 404)\n"
      << "  --trial-duration-seconds SEC      trial duration cap in seconds (default 600 = 10 min)\n"
      << "  --trial-bytes BYTES               trial byte cap (default 40000000 = 40 MB)\n"
      << "  --trial-media-blocked             block audio/video content types on v1 during trial (default)\n"
      << "  --no-trial-media-blocked          allow audio/video content types on v1 during trial\n"
      << "  --remote-chromium                 enable on-demand Hybrid Remote Chromium viewport\n"
      << "  --remote-chromium-bin PATH        Chromium/Chrome executable path or 'auto' (env WORMHOLE_REMOTE_CHROMIUM_BIN)\n"
      << "  --remote-chromium-cdp-url URL     optional pre-launched/test CDP endpoint (http:// or ws://)\n"
      << "  --remote-chromium-origin HOST     repeatable/comma-separated auto-handoff trigger host (default accounts.google.com)\n"
      << "  --remote-chromium-stay-origin H   repeatable/comma-separated host kept in Remote Chromium\n"
      << "  --remote-chromium-max-sessions N  max concurrent Remote Chromium sessions (default 8)\n"
      << "  --remote-chromium-idle-seconds N  idle timeout seconds per Remote Chromium session (default 120)\n"
      << "  --remote-chromium-fps N           screencast target FPS (default 20)\n"
      << "  --remote-chromium-arg ARG         repeatable extra CLI flag passed to Chromium\n"
      << "  --no-remote-chromium-headless     disable --headless=new when launching Chromium\n";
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
  auto env_str = [](const char* name) -> std::string {
    const char* v = std::getenv(name);
    return (v != nullptr && *v != '\0') ? std::string(v) : std::string();
  };
  if (std::string v = env_str("WORMHOLE_X402_ENABLED"); !v.empty()) {
    if (v == "1" || v == "true" || v == "TRUE" || v == "yes") {
      options.billing.enabled = true;
      options.billing_enabled_set = true;
    } else if (v == "0" || v == "false" || v == "FALSE" || v == "no") {
      options.billing.enabled = false;
      options.billing_enabled_set = true;
    } else {
      fail("WORMHOLE_X402_ENABLED must be true/false or 1/0");
    }
  }
  if (std::string v = env_str("WORMHOLE_X402_NETWORK"); !v.empty()) options.billing.network = std::move(v);
  if (std::string v = env_str("WORMHOLE_X402_ASSET"); !v.empty()) options.billing.asset = std::move(v);
  if (std::string v = env_str("WORMHOLE_X402_PAY_TO"); !v.empty()) options.billing.pay_to = std::move(v);
  if (std::string v = env_str("WORMHOLE_X402_FACILITATOR_URL"); !v.empty()) options.billing.facilitator_url = std::move(v);
  if (std::string v = env_str("WORMHOLE_X402_FACILITATOR_AUTH"); !v.empty()) {
    options.billing.facilitator_auth_header = std::move(v);
  }
  if (std::string v = env_str("WORMHOLE_X402_AMOUNT"); !v.empty()) {
    std::int64_t parsed = 0;
    if (!parse_i64(v, parsed) || parsed <= 0) fail("WORMHOLE_X402_AMOUNT must be a positive integer");
    options.billing.amount = static_cast<std::uint64_t>(parsed);
  }
  if (std::string v = env_str("WORMHOLE_X402_BYTES_PER_UNIT"); !v.empty()) {
    std::int64_t parsed = 0;
    if (!parse_i64(v, parsed) || parsed <= 0) fail("WORMHOLE_X402_BYTES_PER_UNIT must be a positive integer");
    options.billing.bytes_per_unit = static_cast<std::uint64_t>(parsed);
  }
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--config") {
      if (i + 1 >= argc) fail("--config needs a file path");
      std::string err;
      if (!load_server_config_file(argv[++i], options, err)) fail(err);
    }
  }
  bool saw_google_client_id = false;
  bool saw_google_client_secret = false;
  bool saw_remote_origin = false;
  bool saw_remote_stay_origin = false;
  auto append_csv = [](std::vector<std::string>& dst, std::string_view spec) {
    std::size_t pos = 0;
    while (pos <= spec.size()) {
      const auto comma = spec.find(',', pos);
      std::string_view part = comma == std::string_view::npos ? spec.substr(pos) : spec.substr(pos, comma - pos);
      while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
      while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
      if (!part.empty()) dst.emplace_back(part);
      if (comma == std::string_view::npos) break;
      pos = comma + 1;
    }
  };
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    auto need = [&](std::string_view flag) {
      if (i + 1 >= argc) fail(std::string(flag) + " needs a value");
      return std::string(argv[++i]);
    };
    auto optional_credential = [&]() {
      if (i + 1 >= argc) return std::string();
      const std::string_view next = argv[i + 1];
      if (next.empty() || next.rfind("--", 0) == 0) return std::string();
      return std::string(argv[++i]);
    };
    if (arg == "--help" || arg == "-h") {
      usage();
      std::exit(0);
    } else if (arg == "--config") {
      (void)need(arg);
    } else if (arg == "--listen") {
      options.listen = need(arg);
    } else if (arg == "--public-origin") {
      options.public_origin = need(arg);
    } else if (arg == "--db") {
      options.db_path = need(arg);
    } else if (arg == "--web") {
      options.web = need(arg);
    } else if (arg == "--jar") {
      // Deprecated no-op: cookies are stored in the shared SQLite/PostgreSQL database.
      (void)need(arg);
    } else if (arg == "--trust-proxy") {
      const std::string spec = need(arg);
      if (!options.trusted_proxies.add(spec)) {
        fail("--trust-proxy must be a valid IPv4/IPv6 address or CIDR (comma-separated allowed): " + spec);
      }
    } else if (arg == "--egress-ip") {
      const std::string spec = need(arg);
      EgressPool probe;
      if (!probe.add_ip_spec(spec)) {
        fail("--egress-ip must be valid IPv4, IPv6, or IPv6 CIDR addresses (comma-separated allowed): " + spec);
      }
      options.egress_ip_specs.push_back(spec);
    } else if (arg == "--egress-peer") {
      const std::string spec = need(arg);
      EgressPool probe;
      if (!probe.add_peer_spec(spec)) {
        fail("--egress-peer must be valid http[s]:// or socks5[h]://[user:pass@]host[:port] URLs: " + spec);
      }
      options.egress_peer_specs.push_back(spec);
    } else if (arg == "--egress-peer-file") {
      options.egress_peer_file = need(arg);
    } else if (arg == "--egress-policy") {
      const std::string spec = need(arg);
      if (!parse_egress_policy(spec, options.egress_config.policy)) {
        fail("--egress-policy must be sticky, per-request, or per-host");
      }
    } else if (arg == "--tls-profile") {
      const std::string spec = need(arg);
      if (spec != "browser" && spec != "default") {
        fail("--tls-profile must be browser or default");
      }
      options.tls_profile = spec;
    } else if (arg == "--http2") {
      options.http2_enabled = true;
    } else if (arg == "--no-http2") {
      options.http2_enabled = false;
    } else if (arg == "--egress-cooldown") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 1 || value > 3600) {
        fail("--egress-cooldown must be 1..3600");
      }
      options.egress_config.cooldown_seconds = static_cast<int>(value);
    } else if (arg == "--egress-max-failures") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 1 || value > 1000) {
        fail("--egress-max-failures must be 1..1000");
      }
      options.egress_config.max_failures = static_cast<int>(value);
    } else if (arg == "--egress-freebind") {
      options.egress_config.freebind = true;
    } else if (arg == "--fixture-upstream") {
      options.fixture_upstream = need(arg);
    } else if (arg == "--allow") {
      options.allow.push_back(need(arg));
    } else if (arg == "--max-body") {
      if (!parse_i64(need(arg), options.max_body)) fail("--max-body must be a non-negative integer");
      options.max_body_set = true;
    } else if (arg == "--drain-seconds") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 3600) fail("--drain-seconds must be 0..3600");
      options.drain_seconds = static_cast<int>(value);
    } else if (arg == "--inflight") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 1000000) fail("--inflight must be a non-negative integer");
      options.inflight = static_cast<int>(value);
      options.inflight_set = true;
    } else if (arg == "--free-demo-bytes") {
      if (!parse_i64(need(arg), options.free_demo_bytes)) fail("--free-demo-bytes must be a non-negative integer");
    } else if (arg == "--free-demo-requests") {
      if (!parse_i64(need(arg), options.free_demo_requests)) fail("--free-demo-requests must be a non-negative integer");
    } else if (arg == "--free-demo-rpm") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 1000000) fail("--free-demo-rpm must be a non-negative integer");
      options.free_demo_rpm = static_cast<int>(value);
    } else if (arg == "--free-demo-max-body") {
      if (!parse_i64(need(arg), options.free_demo_max_body)) fail("--free-demo-max-body must be a non-negative integer");
    } else if (arg == "--free-demo-ttl") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 100000000) fail("--free-demo-ttl must be a non-negative integer");
      options.free_demo_ttl = static_cast<int>(value);
    } else if (arg == "--free-demo-inflight") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 1000000) fail("--free-demo-inflight must be a non-negative integer");
      options.free_demo_inflight = static_cast<int>(value);
    } else if (arg == "--session") {
      const std::string raw = need(arg);
      Options::Seed seed;
      std::vector<std::string_view> parts;
      std::size_t pos = 0;
      while (pos <= raw.size()) {
        const auto comma = raw.find(',', pos);
        if (comma == std::string::npos) {
          parts.push_back(std::string_view(raw).substr(pos));
          break;
        }
        parts.push_back(std::string_view(raw).substr(pos, comma - pos));
        pos = comma + 1;
      }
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
      seed.token = std::string(parts[0]);
      seed.user = std::string(parts[1]);
      seed.embedder = std::string(parts[2]);
      options.sessions.push_back(std::move(seed));
    } else if (arg == "--google-client-id") {
      saw_google_client_id = true;
      options.google_client_id = optional_credential();
    } else if (arg == "--google-client-secret") {
      saw_google_client_secret = true;
      options.google_client_secret = optional_credential();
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
    } else if (arg == "--verify-dns-file") {
      options.verify_dns_file = need(arg);
    } else if (arg == "--verify-http-origin") {
      options.verify_http_origin = need(arg);
    } else if (arg == "--tls-check-token") {
      options.tls_check_token = need(arg);
    } else if (arg == "--x402-network") {
      options.billing.network = need(arg);
    } else if (arg == "--x402-asset") {
      options.billing.asset = need(arg);
    } else if (arg == "--x402-asset-name") {
      options.billing.asset_name = need(arg);
    } else if (arg == "--x402-asset-version") {
      options.billing.asset_version = need(arg);
    } else if (arg == "--x402-pay-to") {
      options.billing.pay_to = need(arg);
    } else if (arg == "--x402-amount") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value <= 0) fail("--x402-amount must be a positive integer");
      options.billing.amount = static_cast<std::uint64_t>(value);
    } else if (arg == "--x402-bytes-per-unit") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value <= 0) fail("--x402-bytes-per-unit must be a positive integer");
      options.billing.bytes_per_unit = static_cast<std::uint64_t>(value);
    } else if (arg == "--x402-overage-amount") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value <= 0) fail("--x402-overage-amount must be a positive integer");
      options.billing.overage_amount = static_cast<std::uint64_t>(value);
    } else if (arg == "--x402-overage-bytes-per-unit") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value <= 0) fail("--x402-overage-bytes-per-unit must be a positive integer");
      options.billing.overage_bytes_per_unit = static_cast<std::uint64_t>(value);
    } else if (arg == "--x402-max-timeout") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 10 || value > 86400) fail("--x402-max-timeout must be 10..86400");
      options.billing.max_timeout_seconds = static_cast<int>(value);
    } else if (arg == "--x402-facilitator-url") {
      options.billing.facilitator_url = need(arg);
    } else if (arg == "--x402-facilitator-auth") {
      options.billing.facilitator_auth_header = need(arg);
    } else if (arg == "--x402-dev-force-settle-fail") {
      options.billing.dev_force_settle_fail = true;
    } else if (arg == "--no-x402-dev-signer") {
      options.billing.dev_signer_enabled = false;
      options.billing_dev_signer_set = true;
    } else if (arg == "--topup") {
      options.billing.enabled = true;
      options.billing_enabled_set = true;
    } else if (arg == "--no-topup") {
      options.billing.enabled = false;
      options.billing_enabled_set = true;
    } else if (arg == "--trial-duration-seconds") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value > 86400) fail("--trial-duration-seconds must be 0..86400");
      options.billing.trial_duration_seconds = static_cast<int>(value);
    } else if (arg == "--trial-bytes") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value)) fail("--trial-bytes must be a non-negative integer");
      options.billing.trial_bytes = value;
    } else if (arg == "--trial-media-blocked") {
      options.billing.trial_media_blocked = true;
    } else if (arg == "--no-trial-media-blocked") {
      options.billing.trial_media_blocked = false;
    } else if (arg == "--remote-chromium") {
      options.remote_chromium.enabled = true;
    } else if (arg == "--no-remote-chromium") {
      options.remote_chromium.enabled = false;
    } else if (arg == "--remote-chromium-bin") {
      options.remote_chromium.binary_path = need(arg);
    } else if (arg == "--remote-chromium-cdp-url") {
      options.remote_chromium.cdp_url = need(arg);
    } else if (arg == "--remote-chromium-origin") {
      if (!saw_remote_origin) {
        options.remote_chromium.origins.clear();
        saw_remote_origin = true;
      }
      append_csv(options.remote_chromium.origins, need(arg));
    } else if (arg == "--remote-chromium-stay-origin") {
      if (!saw_remote_stay_origin) {
        options.remote_chromium.stay_origins.clear();
        saw_remote_stay_origin = true;
      }
      append_csv(options.remote_chromium.stay_origins, need(arg));
    } else if (arg == "--remote-chromium-max-sessions") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 1 || value > 1024) {
        fail("--remote-chromium-max-sessions must be 1..1024");
      }
      options.remote_chromium.max_sessions = static_cast<int>(value);
    } else if (arg == "--remote-chromium-idle-seconds") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 1 || value > 86400) {
        fail("--remote-chromium-idle-seconds must be 1..86400");
      }
      options.remote_chromium.idle_seconds = static_cast<int>(value);
    } else if (arg == "--remote-chromium-fps") {
      std::int64_t value = 0;
      if (!parse_i64(need(arg), value) || value < 1 || value > 60) {
        fail("--remote-chromium-fps must be 1..60");
      }
      options.remote_chromium.fps = static_cast<int>(value);
    } else if (arg == "--remote-chromium-arg") {
      options.remote_chromium.extra_args.push_back(need(arg));
    } else if (arg == "--no-remote-chromium-headless") {
      options.remote_chromium.headless = false;
    } else if (arg == "--demo") {
      options.demo = true;
    } else {
      fail("unknown argument " + std::string(arg));
    }
  }
  if (options.demo) {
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
  if (options.db_path == "wormhole.sqlite") {
    // Keep database passwords out of the process list: WORMHOLE_DB_URL supplies a postgres:// URL.
    if (const char* env_db = std::getenv("WORMHOLE_DB_URL"); env_db != nullptr && *env_db != '\0') options.db_path = env_db;
  }
  auto fill_oauth = [](std::string& slot, const char* env_name) {
    if (!slot.empty()) return;
    const char* env = std::getenv(env_name);
    if (env != nullptr && *env != '\0' && std::string_view(env).rfind("--", 0) != 0) slot = env;
  };
  fill_oauth(options.google_client_id, "GOOGLE_CLIENT_ID");
  fill_oauth(options.google_client_secret, "GOOGLE_CLIENT_SECRET");
  if (options.remote_chromium.binary_path.empty()) {
    if (const char* env_rc_bin = std::getenv("WORMHOLE_REMOTE_CHROMIUM_BIN");
        env_rc_bin != nullptr && *env_rc_bin != '\0') {
      options.remote_chromium.binary_path = env_rc_bin;
    }
  }
  if (saw_google_client_id && options.google_client_id.empty()) {
    fail("--google-client-id needs a value, or set GOOGLE_CLIENT_ID. Do not put an empty ${GOOGLE_CLIENT_ID} on a systemd ExecStart line; the next flag is sent to Google as client_id.");
  }
  if (saw_google_client_secret && options.google_client_secret.empty()) {
    fail("--google-client-secret needs a value, or set GOOGLE_CLIENT_SECRET.");
  }
  const bool is_local_origin = proxy::is_loopback_host(proxy::origin_host(options.public_origin));
  if (!options.billing_enabled_set && options.billing.facilitator_url.empty() && !is_local_origin) {
    // Production safety guard: keep POST /v1/topup disabled on non-loopback origins unless a remote
    // facilitator is configured or the operator explicitly opts in with --topup / WORMHOLE_X402_ENABLED=1.
    options.billing.enabled = false;
  }
  if ((!options.billing.facilitator_url.empty() || !is_local_origin) && !options.billing_dev_signer_set) {
    options.billing.dev_signer_enabled = false;
  }
  if (options.billing.enabled) {
    std::string billing_err;
    if (!x402::validate_billing_config(options.billing, billing_err)) {
      fail("invalid x402 billing config: " + billing_err);
    }
  }
  std::string host;
  int port = 0;
  if (!parse_host_port(options.listen, host, port)) fail("--listen must be host:port or [ipv6]:port");
  return options;
}

bool constraint_error(const std::exception& ex) {
  const std::string message = ex.what();
  return message.find("UNIQUE") != std::string::npos || message.find("duplicate key") != std::string::npos || message.find("constraint") != std::string::npos;
}

void seed_sessions(store::Db& db, const std::vector<Options::Seed>& sessions) {
  const auto now = std::chrono::system_clock::now();
  const auto expiry = now + std::chrono::hours(24 * 365 * 10);
  for (const Options::Seed& seed : sessions) {
    if (db.lookup_session(seed.token, now)) continue;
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
      db.insert_session(seed.token, seed.embedder, seed.user, expiry, false, now);
    } catch (const std::exception& ex) {
      if (!constraint_error(ex)) throw;
    }
  }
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
#ifdef _WIN32
#ifdef SOMAXCONN_HINT
    const int backlog = SOMAXCONN_HINT(4096);
#else
    const int backlog = SOMAXCONN;
#endif
#else
    const int backlog = 4096;
#endif
    if (::listen(owned.socket, backlog) != 0) continue;
    sockaddr_storage storage{};
    socklen_t length = sizeof storage;
    if (::getsockname(owned.socket, reinterpret_cast<sockaddr*>(&storage), &length) != 0) continue;
    int port = requested;
    if (storage.ss_family == AF_INET) {
      port = ntohs(reinterpret_cast<sockaddr_in*>(&storage)->sin_port);
    } else if (storage.ss_family == AF_INET6) {
      port = ntohs(reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port);
    }
    if (!set_nonblocking(owned.socket)) continue;
    bound.socket.socket = owned.release();
    bound.port = port;
    break;
  }
  freeaddrinfo(info);
  if (bound.socket.socket == k_bad) fail("could not listen on " + spec);
  return bound;
}

const char* reason_phrase(int status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 415: return "Unsupported Media Type";
    case 422: return "Unprocessable Content";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Error";
  }
}

bool header_has_token(std::string_view value, std::string_view token) {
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

bool accepts_gzip(const proxy::Headers& headers) {
  auto trim = [](std::string_view text) {
    const auto first = text.find_first_not_of(" \t");
    if (first == std::string_view::npos) return std::string_view{};
    return text.substr(first, text.find_last_not_of(" \t") - first + 1);
  };
  bool wildcard = false;
  for (const auto& [key, value] : headers) {
    if (!ascii_iequal(key, "accept-encoding")) continue;
    std::string_view remaining(value);
    while (!remaining.empty()) {
      const auto comma = remaining.find(',');
      const auto item = remaining.substr(0, comma);
      remaining = comma == std::string_view::npos ? std::string_view{} : remaining.substr(comma + 1);
      const auto semi = item.find(';');
      const auto coding = trim(item.substr(0, semi));
      if (!ascii_iequal(coding, "gzip") && coding != "*") continue;
      bool positive = true;
      if (semi != std::string_view::npos) {
        const auto parameter = trim(item.substr(semi + 1));
        const auto eq = parameter.find('=');
        if (eq == std::string_view::npos || !ascii_iequal(trim(parameter.substr(0, eq)), "q")) continue;
        const auto q = trim(parameter.substr(eq + 1));
        if (q.empty() || (q[0] != '0' && q[0] != '1')) continue;
        const auto fraction = q.size() > 1 ? q.substr(2) : std::string_view{};
        if (q.size() > 1 && (q[1] != '.' || fraction.size() > 3 ||
            fraction.find_first_not_of(q[0] == '1' ? "0" : "0123456789") != std::string_view::npos)) continue;
        positive = q[0] == '1' || fraction.find_first_not_of('0') != std::string_view::npos;
      }
      if (coding != "*") return positive;
      wildcard = positive;
    }
  }
  return wildcard;
}

bool parse_request_headers(std::string_view header_block, Incoming& incoming, std::int64_t& content_length,
                           std::string& error_body) {
  incoming = Incoming{};
  content_length = 0;
  std::string_view version;
  std::size_t line_start = 0;
  bool first = true;
  while (line_start < header_block.size()) {
    auto line_end = header_block.find("\r\n", line_start);
    if (line_end == std::string_view::npos) line_end = header_block.size();
    const std::string_view line = header_block.substr(line_start, line_end - line_start);
    if (first) {
      const auto method_end = line.find(' ');
      const auto target_end = method_end == std::string_view::npos ? std::string_view::npos : line.find(' ', method_end + 1);
      if (method_end == std::string_view::npos || target_end == std::string_view::npos) {
        error_body = html_page("The request line is unreadable.");
        return false;
      }
      incoming.method.assign(line.substr(0, method_end));
      incoming.target.assign(line.substr(method_end + 1, target_end - method_end - 1));
      version = line.substr(target_end + 1);
      if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        error_body = html_page("The request version is not supported.");
        return false;
      }
      first = false;
    } else if (!line.empty()) {
      const auto colon = line.find(':');
      if (colon == std::string_view::npos) {
        error_body = html_page("A request header is unreadable.");
        return false;
      }
      std::string_view name = line.substr(0, colon);
      std::string_view value = line.substr(colon + 1);
      while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
      while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
      incoming.headers.emplace_back(std::string(name), std::string(value));
    }
    if (line_end == header_block.size()) break;
    line_start = line_end + 2;
  }
  if (incoming.target.empty() || incoming.target.front() != '/') {
    error_body = html_page("The request target must be a path.");
    return false;
  }

  bool saw_length = false;
  bool conn_close = false;
  bool conn_keep_alive = false;
  for (const auto& header : incoming.headers) {
    if (ascii_iequal(header.first, "transfer-encoding")) {
      error_body = html_page("Chunked requests are not accepted.");
      return false;
    }
    if (ascii_iequal(header.first, "content-length")) {
      std::int64_t value = 0;
      if (!parse_i64(header.second, value)) {
        error_body = html_page("Content-Length is unreadable.");
        return false;
      }
      content_length = value;
      saw_length = true;
    } else if (ascii_iequal(header.first, "connection")) {
      if (header_has_token(header.second, "close")) conn_close = true;
      if (header_has_token(header.second, "keep-alive")) conn_keep_alive = true;
    }
  }
  if (saw_length && content_length > 1024 * 1024) {
    error_body = html_page("The request body is too large.");
    return false;
  }
  if (!saw_length) content_length = 0;
  incoming.keep_alive = (version == "HTTP/1.1") ? !conn_close : (!conn_close && conn_keep_alive);
  return true;
}

struct ServerResources {
  proxy::Service& service;
  StaticCache& static_cache;
  AuthContext* auth = nullptr;
  std::string public_origin;
  std::string primary_host;
  std::string dashboard_origin;
  bool dashboard_origin_explicit = false;
  proxy::TrustedProxyList trusted_proxies;
  std::string status_body;
  std::string status_draining_body;
  EgressPool* egress = nullptr;
  std::string tls_profile = "browser";
  bool http2_enabled = true;
  RemoteChromiumManager* remote_chromium = nullptr;
};

HttpResponse make_simple_response(int status, std::string content_type, proxy::Headers extra, std::string body,
                                  bool head, bool close_conn = false) {
  HttpResponse res;
  res.status = status;
  res.content_type = std::move(content_type);
  res.headers = std::move(extra);
  res.body = std::move(body);
  res.head_only = head;
  res.close_connection = close_conn;
  return res;
}

bool engine_asset_path(std::string_view path) {
  return path == "/rewriter-wasm.wasm" || path == "/net-wasm.wasm" || path == "/net-wasm-simd.wasm" ||
         path == "/proto-wasm.wasm" || path == "/frame/v2-runtime.js";
}

std::string strong_etag(std::string_view bytes) {
  unsigned char dig[32];
  unsigned int len = 0;
  if (EVP_Digest(bytes.data(), bytes.size(), dig, &len, EVP_sha256(), nullptr) != 1 || len != 32) return {};
  static constexpr char kHex[] = "0123456789abcdef";
  std::string hex(64, '0');
  for (unsigned i = 0; i < 32; ++i) {
    hex[i * 2] = kHex[dig[i] >> 4];
    hex[i * 2 + 1] = kHex[dig[i] & 0x0f];
  }
  return "\"" + hex + "\"";
}

HttpResponse make_static_response(StaticHit file, proxy::Headers extra, bool head);

HttpResponse finish_static(std::string_view path, StaticHit file, const Incoming& incoming, bool head) {
  proxy::Headers extra;
  if (file.gzip_body) {
    extra.emplace_back("Vary", "Accept-Encoding");
    if (accepts_gzip(incoming.headers)) {
      file.shared_body = std::move(file.gzip_body);
      extra.emplace_back("Content-Encoding", "gzip");
    }
  }
  if (file.status == 200 && engine_asset_path(path)) {
    const std::string& body = file.shared_body ? *file.shared_body : file.body;
    const std::string etag = strong_etag(body);
    if (!etag.empty()) {
      extra.emplace_back("ETag", etag);
      extra.emplace_back("Cache-Control", "no-cache");
      const std::string inm = header_value(incoming.headers, "if-none-match");
      if (!inm.empty() && inm == etag) {
        file.body.clear();
        file.shared_body.reset();
        file.status = 304;
      }
    }
  }
  if (!file.location.empty()) extra.emplace_back("Location", std::move(file.location));
  return make_static_response(std::move(file), std::move(extra), head);
}

HttpResponse make_static_response(StaticHit file, proxy::Headers extra, bool head) {
  HttpResponse res;
  res.status = file.status;
  res.content_type = std::move(file.content_type);
  res.headers = std::move(extra);
  res.body = std::move(file.body);
  res.shared_body = std::move(file.shared_body);
  res.head_only = head;
  return res;
}

bool is_custom_domain_static_path(std::string_view path) {
  return path == "/frame/frame.css" || path == "/frame/frame.js" || path == "/frame/sw.js" ||
         path == "/frame/clients.js" || path == "/frame/v2-runtime.js" ||
         path == "/url.js" || path == "/rewriter.js" || path == "/js-rewriter.js" ||
         path == "/js-runtime.js" || path == "/runtime-bundle.js" || path == "/tunnel.js" ||
         path == "/ws-client.js" || path == "/remote-client.js" ||
         path == "/x509.js" || path == "/ca-roots.pem" || path == "/tls.js" || path == "/cookie-jar.js" || path == "/http-client.js" || path == "/h2-client.js" ||
         path == "/rewriter-wasm.js" || path == "/rewriter-wasm.wasm" ||
         path == "/mux.js" ||
         path == "/net-wasm.js" || path == "/net-wasm.wasm" || path == "/net-wasm-simd.wasm" ||
         path == "/proto-wasm.js" || path == "/proto-wasm.wasm";
}

std::string query_param(std::string_view query, std::string_view key) {
  std::size_t pos = 0;
  while (pos < query.size()) {
    auto amp = query.find('&', pos);
    if (amp == std::string_view::npos) amp = query.size();
    const std::string_view part = query.substr(pos, amp - pos);
    const auto eq = part.find('=');
    const std::string_view k = eq == std::string_view::npos ? part : part.substr(0, eq);
    const std::string_view v = eq == std::string_view::npos ? std::string_view{} : part.substr(eq + 1);
    std::string k_dec;
    if (percent_decode(k, k_dec) && k_dec == key) {
      std::string v_dec;
      if (percent_decode(v, v_dec)) return v_dec;
      return {};
    }
    if (amp == query.size()) break;
    pos = amp + 1;
  }
  return {};
}

bool is_loopback_ip(std::string_view ip) {
  return ip == "127.0.0.1" || ip.rfind("127.", 0) == 0 || ip == "::1";
}

bool path_has_prefix_segment(std::string_view path, std::string_view prefix) {
  if (prefix.empty()) return false;
  if (path == prefix) return true;
  return path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 && path[prefix.size()] == '/';
}

HttpResponse handle_tls_check(AuthContext& auth, const Incoming& incoming, std::string_view query,
                              const ServerResources& res, bool head) {
  proxy::Headers extra;
  extra.emplace_back("Cache-Control", "no-store");
  if (incoming.method != "GET" && incoming.method != "HEAD") {
    extra.emplace_back("Allow", "GET, HEAD");
    return make_simple_response(405, "application/json; charset=utf-8", std::move(extra),
                                "{\"allowed\":false,\"error\":\"method not allowed\"}\n", false);
  }
  const bool direct_loopback = is_loopback_ip(incoming.peer_ip) && is_loopback_ip(incoming.client_ip) &&
                               !incoming.has_forwarded_host &&
                               header_value(incoming.headers, "x-forwarded-for").empty();
  bool token_ok = false;
  if (!auth.tls_check_token.empty()) {
    const std::string auth_hdr = header_value(incoming.headers, "authorization");
    if (auth_hdr.size() > 7 && ascii_iequal(std::string_view(auth_hdr).substr(0, 7), "bearer ") &&
        std::string_view(auth_hdr).substr(7) == auth.tls_check_token) {
      token_ok = true;
    } else if (query_param(query, "token") == auth.tls_check_token) {
      token_ok = true;
    }
  }
  if (!direct_loopback && !token_ok) {
    return make_simple_response(403, "application/json; charset=utf-8", std::move(extra),
                                "{\"allowed\":false,\"error\":\"forbidden\"}\n", head);
  }

  const std::string raw_domain = query_param(query, "domain");
  std::string normalized;
  if (!proxy::normalize_host_port(raw_domain, normalized)) {
    return make_simple_response(400, "application/json; charset=utf-8", std::move(extra),
                                "{\"allowed\":false,\"error\":\"invalid domain\"}\n", head);
  }
  const std::string domain = proxy::bare_hostname(normalized);
  bool allowed = (domain == proxy::bare_hostname(res.primary_host));
  if (!allowed && auth.db != nullptr) {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    allowed = auth.db->is_verified_subdomain_host(domain);
  }
  if (!allowed) {
    return make_simple_response(403, "application/json; charset=utf-8", std::move(extra),
                                "{\"allowed\":false}\n", head);
  }
  return make_simple_response(200, "application/json; charset=utf-8", std::move(extra),
                              "{\"allowed\":true,\"domain\":" + js_quote(domain) + "}\n", head);
}

// Handles immutable/cached read-only endpoints directly on the reactor thread with zero context switches.
std::optional<HttpResponse> try_fast_path(const Incoming& incoming, const ServerResources& res) {
  const bool head = incoming.method == "HEAD";
  if (!head && incoming.method != "GET") return std::nullopt;
  const auto query_at = incoming.target.find('?');
  std::string_view path =
      query_at == std::string::npos ? std::string_view(incoming.target) : std::string_view(incoming.target).substr(0, query_at);

  if (!incoming.request_host.empty() && incoming.request_host != res.primary_host) {
    if (res.auth == nullptr) return std::nullopt;
    std::optional<store::EmbedderIdentity> owner;
    if (!res.auth->try_lookup_custom_domain_cached(incoming.request_host, owner)) {
      return std::nullopt;
    }
    if (!owner || !owner->custom_domain.active()) return std::nullopt;
    const store::CustomDomain& cd = owner->custom_domain;
    if (!cd.prefix.empty() && path_has_prefix_segment(path, cd.prefix)) {
      path.remove_prefix(cd.prefix.size());
      if (path.empty()) path = "/";
    }
    if (path == "/backend.js") {
      return make_simple_response(200, "text/javascript; charset=utf-8", {},
                                  "export const backendOrigin = " + js_quote(cd.public_base()) + ";\n", head);
    }
    if (is_custom_domain_static_path(path)) {
      if (auto cached = res.static_cache.try_get_cached(path)) {
        return finish_static(path, std::move(*cached), incoming, head);
      }
    }
    return std::nullopt;
  }

  if (path == "/status") {
    proxy::Headers extra;
    extra.reserve(2);
    extra.emplace_back("Cache-Control", "no-store");
    extra.emplace_back("Access-Control-Allow-Origin", "*");
    if (shutting_down()) {
      return make_simple_response(503, "application/json; charset=utf-8", std::move(extra), res.status_draining_body, head);
    }
    return make_simple_response(200, "application/json; charset=utf-8", std::move(extra), res.status_body, head);
  }
  if (path == "/backend.js") {
    const std::string& origin = incoming.effective_origin.empty() ? res.public_origin : incoming.effective_origin;
    return make_simple_response(200, "text/javascript; charset=utf-8", {},
                                "export const backendOrigin = " + js_quote(origin) + ";\n", head);
  }
  if (path.rfind("/p/", 0) == 0 || path.rfind("/t/", 0) == 0 || path.rfind("/r/", 0) == 0 ||
      path.rfind("/auth/", 0) == 0 || path == "/frame" || path == "/frame/" ||
      path == "/frame/index.html" || path == "/internal/tls-check" || api_v1_path(path) ||
      dashboard_path(path) || dashboard_api_path(path)) {
    return std::nullopt;
  }
  if (auto cached = res.static_cache.try_get_cached(path)) {
    return finish_static(path, std::move(*cached), incoming, head);
  }
  return std::nullopt;
}

HttpResponse dispatch_proxy(Incoming incoming, const ServerResources& res, const std::string& primary_host, bool head) {
  proxy::Request request;
  request.method = std::move(incoming.method);
  request.target = std::move(incoming.target);
  request.headers = std::move(incoming.headers);
  request.body = std::move(incoming.body);
  request.public_origin = incoming.effective_origin.empty() ? res.public_origin : incoming.effective_origin;
  request.dashboard_origin = res.dashboard_origin_explicit
                                 ? res.dashboard_origin
                                 : (request.public_origin == res.public_origin
                                        ? res.dashboard_origin
                                        : derive_dashboard_origin(request.public_origin));
  request.client_ip = std::move(incoming.client_ip);
  request.request_host = std::move(incoming.request_host);
  request.primary_host = primary_host;
  proxy::Response response;
  try {
    const UpstreamOptions opts{res.egress, res.tls_profile, res.http2_enabled};
    auto upstream_fn = [&opts](const proxy::UpstreamCall& call) {
      return fetch_upstream(call, opts);
    };
    response = res.service.handle(request, upstream_fn);
  } catch (const std::exception& ex) {
    response.status = 500;
    response.content_type = "text/html; charset=utf-8";
    response.headers.clear();
    response.body = html_page(ex.what());
  }
  return make_simple_response(response.status, std::move(response.content_type), std::move(response.headers),
                              std::move(response.body), head);
}

HttpResponse handle_request(Incoming incoming, const ServerResources& res) {
  const bool head = incoming.method == "HEAD";
  const bool read_method = incoming.method == "GET" || head;
  auto split_target = [&]() -> std::pair<std::string_view, std::string_view> {
    const auto q = incoming.target.find('?');
    if (q == std::string::npos) return {std::string_view(incoming.target), std::string_view{}};
    return {std::string_view(incoming.target).substr(0, q), std::string_view(incoming.target).substr(q + 1)};
  };
  auto [path, query] = split_target();
  AuthContext* auth = res.auth;

  // Internal Caddy on-demand TLS check (loopback-only or --tls-check-token).
  if (auth != nullptr && path == "/internal/tls-check") {
    return handle_tls_check(*auth, incoming, query, res, head);
  }

  // Check whether this request targets a registered embedder custom domain.
  std::optional<store::EmbedderIdentity> custom_owner;
  if (auth != nullptr && !incoming.request_host.empty() && incoming.request_host != res.primary_host) {
    custom_owner = auth->lookup_custom_domain(incoming.request_host);
  }

  if (custom_owner) {
    if (!custom_owner->custom_domain.active()) {
      return make_simple_response(403, "text/html; charset=utf-8", {},
                                  html_page("Custom domain is not verified."), head);
    }
    const store::CustomDomain& cd = custom_owner->custom_domain;
    if (!cd.prefix.empty() && path_has_prefix_segment(path, cd.prefix)) {
      incoming.target.erase(0, cd.prefix.size());
      if (incoming.target.empty() || incoming.target.front() == '?') {
        incoming.target.insert(incoming.target.begin(), '/');
      }
      std::tie(path, query) = split_target();
    }

    if (path.rfind("/p/", 0) == 0) {
      return dispatch_proxy(std::move(incoming), res, res.primary_host, head);
    }
    if (std::string remote_tok;
        res.remote_chromium != nullptr && proxy::parse_remote_capabilities_target(path, remote_tok)) {
      return handle_remote_capabilities(incoming, res.service, *res.remote_chromium, cd.prefix, res.primary_host, head);
    }
    if (path == "/frame") {
      if (!read_method) {
        return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      }
      std::string loc = cd.prefix + "/frame/";
      if (!query.empty()) {
        loc.push_back('?');
        loc.append(query);
      }
      proxy::Headers extra;
      extra.emplace_back("Location", std::move(loc));
      return make_simple_response(302, "text/html; charset=utf-8", std::move(extra), html_page("Moved."), head);
    }
    if (path == "/frame/" || path == "/frame/index.html") {
      if (!read_method) {
        return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      }
      const std::string tok = query_param(query, "token");
      bool allowed_session = false;
      if (!tok.empty() && tok != "demo" && auth != nullptr) {
        std::lock_guard<std::mutex> lock(auth->db_mutex);
        const auto sess = auth->db->lookup_session(tok, std::chrono::system_clock::now());
        allowed_session =
            sess.has_value() && sess->embedder_id == custom_owner->subject && !sess->custom_domain_host.empty() &&
            proxy::canonical_host(sess->custom_domain_host, cd.scheme) == proxy::canonical_host(cd.host, cd.scheme);
      }
      if (!allowed_session) {
        return make_simple_response(403, "text/html; charset=utf-8", {},
                                    html_page("Host does not match this browse session."), head);
      }
      StaticHit file = res.static_cache.serve("/frame/index.html", query);
      return make_static_response(std::move(file), {}, head);
    }
    if (is_custom_domain_static_path(path)) {
      if (!read_method) {
        return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      }
      StaticHit file = res.static_cache.serve(path, query);
      return finish_static(path, std::move(file), incoming, head);
    }
    if (path == "/backend.js") {
      if (!read_method) {
        return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
      }
      return make_simple_response(200, "text/javascript; charset=utf-8", {},
                                  "export const backendOrigin = " + js_quote(cd.public_base()) + ";\n", head);
    }
    if (api_v1_path(path)) {
      proxy::Headers extra;
      extra.emplace_back("Cache-Control", "no-store");
      return make_simple_response(
          403, "application/json; charset=utf-8", std::move(extra),
          "{\"error\":\"forbidden\",\"code\":\"CUSTOM_DOMAIN_FORBIDDEN\","
          "\"message\":\"Custom domains serve only the iframe shell and proxy routes.\","
          "\"hint\":\"Call /v1/* endpoints on Wormhole's primary API origin instead.\","
          "\"status\":403,\"docs\":\"https://wormhole.internetbowser.com/docs/api\"}\n",
          head);
    }
    return make_simple_response(403, "text/html; charset=utf-8", {},
                                html_page("Custom domains serve only the iframe shell and proxy routes."), head);
  }

  const std::string effective_primary_host = incoming.has_forwarded_host ? incoming.effective_host : res.primary_host;
  if ((path == "/v1/feedback" || path == "/v1/feedback/mcp") && incoming.request_host != effective_primary_host) {
    return make_simple_response(403, "text/html; charset=utf-8", {},
                                html_page("Feedback is only available on Wormhole's primary origin."), head);
  }

  // Reject direct access to dashboard/admin/OAuth/frame/v2-static routes when Host is an unregistered non-primary domain.
  if (!incoming.has_forwarded_host && !incoming.request_host.empty() && incoming.request_host != res.primary_host &&
      !proxy::is_loopback_host(incoming.request_host)) {
    if (dashboard_path(path) || dashboard_api_path(path) || path == "/admin" || path.rfind("/admin/", 0) == 0 ||
        path.rfind("/auth/", 0) == 0 || path == "/frame" || path == "/frame/" || path == "/frame/index.html" ||
        is_custom_domain_static_path(path)) {
      return make_simple_response(403, "text/html; charset=utf-8", {},
                                  html_page("This route is only available on Wormhole's primary origin."), head);
    }
  }

  if (path.rfind("/p/", 0) == 0) {
    return dispatch_proxy(std::move(incoming), res, effective_primary_host, head);
  }
  if (std::string remote_tok;
      res.remote_chromium != nullptr && proxy::parse_remote_capabilities_target(path, remote_tok)) {
    return handle_remote_capabilities(incoming, res.service, *res.remote_chromium, "", effective_primary_host, head);
  }

  if (auth != nullptr && api_v1_path(path)) {
    return handle_api_v1(*auth, incoming, path, head);
  }
  if (auth != nullptr && incoming.method == "OPTIONS" && dashboard_api_path(path)) {
    return handle_dashboard_options(*auth, incoming);
  }
  if (auth != nullptr && path == "/auth/google") {
    if (!read_method) {
      return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    }
    return handle_google_start(*auth, incoming, query, head);
  }
  if (auth != nullptr && path == "/auth/google/callback") {
    if (!read_method) {
      return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    }
    return handle_google_callback(*auth, incoming, query, head);
  }
  if (auth != nullptr && path == "/dashboard/session") {
    if (!read_method) {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_dashboard_session(*auth, incoming, head);
  }
  if (auth != nullptr && path == "/dashboard/feedback") {
    return handle_feedback_triage(*auth, incoming, query, head);
  }
  if (auth != nullptr && path == "/dashboard/logout") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_dashboard_logout(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/grant") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_grant(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/users") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_user_remaining(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/admin") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_admin(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/balance") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_balance(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/trial") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_trial(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/secret") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_secret(*auth, incoming, false);
  }
  if (auth != nullptr && (path == "/dashboard/domain" || path == "/dashboard/domains")) {
    if (incoming.method != "POST" && incoming.method != "DELETE") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_domain(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/domain/verify") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_domain_verify(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/domain/default") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_embedder_domain_default(*auth, incoming, false);
  }
  if (auth != nullptr && path == "/dashboard/demo/status") {
    if (!read_method) {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_demo_status(*auth, incoming, head);
  }
  if (auth != nullptr && path == "/dashboard/demo/session") {
    if (incoming.method != "POST") {
      return make_dashboard_error(*auth, incoming, 405, "Method not allowed.", false);
    }
    return handle_demo_session(*auth, incoming, false);
  }
  if (auth != nullptr && dashboard_path(path)) {
    if (!read_method) {
      return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    }
    return handle_dashboard(*auth, incoming, res.static_cache, path, head);
  }

  if (path == "/frame/" || path == "/frame/index.html") {
    if (!read_method) {
      return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
    }
    const std::string tok = query_param(query, "token");
    if (!tok.empty() && tok != "demo" && auth != nullptr) {
      std::optional<store::Db::SessionWithBudgets> found;
      std::optional<store::Db::FreeDemoSession> demo_found;
      {
        std::lock_guard<std::mutex> lock(auth->db_mutex);
        const auto now = std::chrono::system_clock::now();
        found = auth->db->lookup_session_with_budgets(tok, now);
        if (!found) {
          demo_found = auth->db->lookup_free_demo_session(tok, now);
        }
      }
      if (found && (!found->session.custom_domain_host.empty() || found->custom_domain.active())) {
        return make_simple_response(403, "text/html; charset=utf-8", {},
                                    html_page("Host does not match this browse session."), head);
      }
      if ((found || demo_found) && !incoming.request_host.empty() && !effective_primary_host.empty() &&
          incoming.request_host != effective_primary_host) {
        return make_simple_response(403, "text/html; charset=utf-8", {},
                                    html_page("Host does not match this browse session."), head);
      }
    }
  }

  if (path == "/status") {
    proxy::Headers extra;
    extra.emplace_back("Cache-Control", "no-store");
    extra.emplace_back("Access-Control-Allow-Origin", "*");
    if (!read_method) {
      extra.emplace_back("Allow", "GET, HEAD");
      return make_simple_response(
          405, "application/json; charset=utf-8", std::move(extra),
          "{\"error\":\"method not allowed\",\"code\":\"METHOD_NOT_ALLOWED\","
          "\"message\":\"/status only accepts GET and HEAD requests.\","
          "\"hint\":\"Use GET /status or HEAD /status to check server health and version.\","
          "\"status\":405,\"docs\":\"https://wormhole.internetbowser.com/docs/api\"}\n",
          false);
    }
    if (shutting_down()) {
      return make_simple_response(503, "application/json; charset=utf-8", std::move(extra), res.status_draining_body, head);
    }
    return make_simple_response(200, "application/json; charset=utf-8", std::move(extra), res.status_body, head);
  }
  if (!read_method) {
    return make_simple_response(405, "text/html; charset=utf-8", {}, html_page("Method not allowed."), false);
  }
  if (path == "/backend.js") {
    const std::string& origin = incoming.effective_origin.empty() ? res.public_origin : incoming.effective_origin;
    return make_simple_response(200, "text/javascript; charset=utf-8", {},
                                "export const backendOrigin = " + js_quote(origin) + ";\n", head);
  }
  StaticHit file = res.static_cache.serve(path, query);
  return finish_static(path, std::move(file), incoming, head);
}

class WorkerPool {
 public:
  explicit WorkerPool(std::size_t count) {
    workers_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
      workers_.emplace_back([this] { run_loop(); });
    }
  }

  ~WorkerPool() { shutdown(); }

  WorkerPool(const WorkerPool&) = delete;
  WorkerPool& operator=(const WorkerPool&) = delete;

  void enqueue(std::function<void()> task) {
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (stop_) return;
      tasks_.push_back(std::move(task));
    }
    cv_.notify_one();
  }

  void shutdown() {
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (stop_) return;
      stop_ = true;
    }
    cv_.notify_all();
    for (std::thread& worker : workers_) {
      if (worker.joinable()) worker.join();
    }
    workers_.clear();
  }

 private:
  void run_loop() {
    for (;;) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [this] { return stop_ || !tasks_.empty(); });
        if (stop_ && tasks_.empty()) return;
        task = std::move(tasks_.front());
        tasks_.pop_front();
      }
      task();
    }
  }

  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::function<void()>> tasks_;
  std::vector<std::thread> workers_;
  bool stop_ = false;
};

#ifdef _WIN32
struct WakeChannel {
  OwnedSocket rx;
  OwnedSocket tx;
  std::atomic<bool> pending{false};

  WakeChannel() {
    OwnedSocket listener(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (listener.socket == k_bad) fail("could not create wakeup socket");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listener.socket, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0) {
      fail("could not bind wakeup socket");
    }
    if (::listen(listener.socket, 1) != 0) fail("could not listen on wakeup socket");
    socklen_t len = sizeof addr;
    if (::getsockname(listener.socket, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
      fail("could not inspect wakeup socket");
    }
    tx.socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tx.socket == k_bad) fail("could not create wakeup sender");
    if (::connect(tx.socket, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0) {
      fail("could not connect wakeup sender");
    }
    rx.socket = ::accept(listener.socket, nullptr, nullptr);
    if (rx.socket == k_bad) fail("could not accept wakeup receiver");
    set_tcp_nodelay(tx.socket);
    set_tcp_nodelay(rx.socket);
    set_nonblocking(tx.socket);
    set_nonblocking(rx.socket);
  }

  Socket wait_fd() const { return rx.socket; }

  void notify() {
    if (!pending.exchange(true, std::memory_order_acq_rel)) {
      const char byte = 1;
      ::send(tx.socket, &byte, 1, 0);
    }
  }

  void drain() {
    char buf[256];
    while (::recv(rx.socket, buf, sizeof buf, 0) > 0) {
    }
    pending.store(false, std::memory_order_seq_cst);
  }
};
#else
struct WakeChannel {
  int fd = -1;
  std::atomic<bool> pending{false};

  WakeChannel() {
    fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) fail("could not create eventfd");
  }

  ~WakeChannel() {
    if (fd >= 0) ::close(fd);
  }

  WakeChannel(const WakeChannel&) = delete;
  WakeChannel& operator=(const WakeChannel&) = delete;

  Socket wait_fd() const { return fd; }

  void notify() {
    if (!pending.exchange(true, std::memory_order_acq_rel)) {
      const std::uint64_t one = 1;
      if (::write(fd, &one, sizeof one) < 0) {
      }
    }
  }

  void drain() {
    std::uint64_t val = 0;
    while (::read(fd, &val, sizeof val) > 0) {
    }
    pending.store(false, std::memory_order_seq_cst);
  }
};
#endif

constexpr std::uint32_t k_max_keepalive_requests = 1000;
constexpr auto k_idle_timeout = std::chrono::seconds(15);

struct Connection {
  enum class State { Reading, Processing, Writing };

  Socket fd = k_bad;
  std::uint64_t id = 0;
  std::string peer_ip;
  State state = State::Reading;
  std::string read_buf;
  std::size_t read_off = 0;
  std::size_t header_scan_pos = 0;
  std::size_t header_end = std::string::npos;
  bool headers_parsed = false;
  Incoming incoming;
  std::int64_t content_length = 0;
  std::string write_head;
  std::string write_body;
  std::shared_ptr<const std::string> write_shared_body;
  std::size_t write_head_off = 0;
  std::size_t write_body_off = 0;
  bool keep_alive = false;
  bool close_after_write = false;
  std::uint32_t requests_handled = 0;
  std::chrono::steady_clock::time_point last_active = std::chrono::steady_clock::now();
#ifndef _WIN32
  std::uint32_t epoll_events = 0;
#endif
};

struct Completion {
  Socket fd = k_bad;
  std::uint64_t id = 0;
  HttpResponse response;
};

class Reactor {
 public:
  Reactor(Socket listen_fd, const ServerResources& resources, std::size_t worker_count, std::size_t max_connections)
      : listen_fd_(listen_fd),
        resources_(resources),
        pool_(worker_count),
        max_connections_(max_connections) {
#ifndef _WIN32
    epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) fail("epoll_create1 failed");
    add_epoll(listen_fd_, EPOLLIN);
    add_epoll(wake_.wait_fd(), EPOLLIN);
    g_signal_wake_fd = wake_.wait_fd();
#endif
  }

  ~Reactor() {
    stop_tunnels_.store(true, std::memory_order_release);
    if (resources_.remote_chromium != nullptr) {
      resources_.remote_chromium->request_shutdown();
    }
    pool_.shutdown();
    for (auto& [fd, conn] : conns_) {
      close_socket(fd);
    }
    conns_.clear();
    const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (active_tunnels_.load(std::memory_order_acquire) > 0 &&
           std::chrono::steady_clock::now() < wait_deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (resources_.remote_chromium != nullptr) {
      resources_.remote_chromium->wait_until_empty(2000);
    }
#ifndef _WIN32
    g_signal_wake_fd = -1;
    if (epoll_fd_ >= 0) ::close(epoll_fd_);
#endif
  }

  void run() {
    auto last_sweep = std::chrono::steady_clock::now();
#ifdef _WIN32
    std::vector<WSAPOLLFD> pollfds;
    std::vector<Socket> active_fds;
    while (true) {
      pollfds.clear();
      active_fds.clear();
      pollfds.reserve(conns_.size() + 2);
      active_fds.reserve(conns_.size());

      WSAPOLLFD lfd{};
      lfd.fd = listen_fd_;
      lfd.events = POLLIN;
      pollfds.push_back(lfd);

      WSAPOLLFD wfd{};
      wfd.fd = wake_.wait_fd();
      wfd.events = POLLIN;
      pollfds.push_back(wfd);

      for (const auto& [fd, conn] : conns_) {
        if (conn->state == Connection::State::Processing) continue;
        WSAPOLLFD pfd{};
        pfd.fd = fd;
        pfd.events = (conn->state == Connection::State::Writing) ? POLLOUT : POLLIN;
        pollfds.push_back(pfd);
        active_fds.push_back(fd);
      }

      const int ready = WSAPoll(pollfds.data(), static_cast<ULONG>(pollfds.size()), 500);
      if (ready > 0) {
        if (pollfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
          accept_available();
        }
        if (pollfds[1].revents & POLLIN) {
          drain_completions();
        }
        for (std::size_t i = 0; i < active_fds.size(); ++i) {
          const SHORT rev = pollfds[i + 2].revents;
          if (rev == 0) continue;
          const Socket fd = active_fds[i];
          auto it = conns_.find(fd);
          if (it == conns_.end()) continue;
          handle_socket_event(*it->second, (rev & (POLLIN | POLLHUP | POLLERR)) != 0,
                              (rev & (POLLOUT | POLLHUP | POLLERR)) != 0);
        }
      }
      const auto now = std::chrono::steady_clock::now();
      if (now - last_sweep >= std::chrono::seconds(1)) {
        sweep_timeouts(now);
        last_sweep = now;
      }
    }
#else
    std::vector<epoll_event> events(256);
    bool draining = false;
    std::chrono::steady_clock::time_point drain_deadline{};
    while (true) {
      if (g_reload) {
        g_reload = 0;
        if (resources_.egress != nullptr && !resources_.egress->peer_file().empty()) {
          resources_.egress->reload_peer_file(true);
        }
      }
      if (g_stop && !draining) {
        // Graceful shutdown: /status answers 503 so the load balancer pulls this host, while the listener stays up
        // until in-flight requests finish (or --drain-seconds elapses).
        draining = true;
        drain_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(g_drain_seconds);
      }
      if (draining) {
        std::vector<Socket> idle;
        bool busy = active_tunnels_.load(std::memory_order_acquire) > 0;
        for (const auto& [fd, conn] : conns_) {
          if (conn->state == Connection::State::Reading && conn->read_off >= conn->read_buf.size() &&
              conn->requests_handled > 0) {
            idle.push_back(fd);
          } else {
            busy = true;
          }
        }
        for (const Socket fd : idle) close_connection(fd);
        if (!busy || std::chrono::steady_clock::now() >= drain_deadline) break;
      }
      const int n = epoll_wait(epoll_fd_, events.data(), static_cast<int>(events.size()), draining ? 100 : 500);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      for (int i = 0; i < n; ++i) {
        const Socket fd = events[i].data.fd;
        const std::uint32_t ev = events[i].events;
        if (fd == listen_fd_) {
          accept_available();
        } else if (fd == wake_.wait_fd()) {
          drain_completions();
        } else {
          auto it = conns_.find(fd);
          if (it == conns_.end()) continue;
          handle_socket_event(*it->second, (ev & (EPOLLIN | EPOLLHUP | EPOLLERR | EPOLLRDHUP)) != 0,
                              (ev & (EPOLLOUT | EPOLLHUP | EPOLLERR)) != 0);
        }
      }
      const auto now = std::chrono::steady_clock::now();
      if (now - last_sweep >= std::chrono::seconds(1)) {
        sweep_timeouts(now);
        last_sweep = now;
      }
    }
#endif
  }

 private:
#ifndef _WIN32
  void add_epoll(Socket fd, std::uint32_t events) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev);
  }

  void set_epoll(Connection& conn, std::uint32_t events) {
    if (conn.epoll_events == events) return;
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = conn.fd;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, conn.fd, &ev) == 0) {
      conn.epoll_events = events;
    }
  }
#endif

  void close_connection(Socket fd) {
    auto it = conns_.find(fd);
    if (it == conns_.end()) return;
#ifndef _WIN32
    epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
#endif
    close_socket(fd);
    conns_.erase(it);
  }

  bool evict_idle_connection() {
    Socket victim = k_bad;
    std::chrono::steady_clock::time_point oldest = std::chrono::steady_clock::time_point::max();
    for (const auto& [fd, conn] : conns_) {
      if (conn->state == Connection::State::Reading && conn->read_off >= conn->read_buf.size() &&
          conn->requests_handled > 0) {
        if (conn->last_active < oldest) {
          oldest = conn->last_active;
          victim = fd;
        }
      }
    }
    if (victim == k_bad) return false;
    close_connection(victim);
    return true;
  }

  static std::string format_peer_ip(const sockaddr_storage& addr) {
    char numeric[INET6_ADDRSTRLEN] = {};
    if (addr.ss_family == AF_INET) {
      const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr);
      if (inet_ntop(AF_INET, &sin->sin_addr, numeric, sizeof numeric) != nullptr) {
        return std::string(numeric);
      }
    } else if (addr.ss_family == AF_INET6) {
      const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr);
      if (inet_ntop(AF_INET6, &sin6->sin6_addr, numeric, sizeof numeric) != nullptr) {
        return std::string(numeric);
      }
    }
    return {};
  }

  void accept_available() {
    for (int batch = 0; batch < 256; ++batch) {
      sockaddr_storage peer{};
      socklen_t peer_len = sizeof peer;
      const Socket accepted = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &peer_len);
      if (accepted == k_bad) {
#ifndef _WIN32
        if (errno == EINTR) continue;
        if (errno == EMFILE || errno == ENFILE) {
          evict_idle_connection();
        }
#endif
        break;
      }
      if (conns_.size() >= max_connections_ && !evict_idle_connection()) {
        close_socket(accepted);
        continue;
      }
      if (!set_nonblocking(accepted)) {
        close_socket(accepted);
        continue;
      }
      set_tcp_nodelay(accepted);
      auto conn = std::make_unique<Connection>();
      conn->fd = accepted;
      conn->id = ++next_conn_id_;
      conn->peer_ip = format_peer_ip(peer);
      conn->last_active = std::chrono::steady_clock::now();
#ifndef _WIN32
      conn->epoll_events = EPOLLIN;
      add_epoll(accepted, EPOLLIN);
#endif
      conns_.emplace(accepted, std::move(conn));
    }
  }

  void handle_socket_event(Connection& conn, bool can_read, bool can_write) {
    if (conn.state == Connection::State::Reading && can_read) {
      do_read(conn);
    } else if (conn.state == Connection::State::Writing && can_write) {
      const Socket fd = conn.fd;
      do_write(conn);
      advance_read_buffer(fd);
    }
  }

  void begin_write(Connection& conn, HttpResponse res) {
    const bool keep =
        conn.keep_alive && !res.close_connection && conn.requests_handled < k_max_keepalive_requests;
    conn.close_after_write = !keep;

    const std::size_t body_len = res.shared_body ? res.shared_body->size() : res.body.size();
    conn.write_head.clear();
    conn.write_head.reserve(256 + res.headers.size() * 48);
    conn.write_head += "HTTP/1.1 ";
    conn.write_head += std::to_string(res.status);
    conn.write_head += ' ';
    conn.write_head += reason_phrase(res.status);
    conn.write_head += "\r\n";
    if (res.status != 204) {
      conn.write_head += "Content-Type: ";
      conn.write_head += res.content_type;
      conn.write_head += "\r\nContent-Length: ";
      conn.write_head += std::to_string(body_len);
      conn.write_head += "\r\n";
    }
    if (keep) {
      conn.write_head += "Connection: keep-alive\r\nKeep-Alive: timeout=15, max=1000\r\n";
    } else {
      conn.write_head += "Connection: close\r\n";
    }
    for (const auto& header : res.headers) {
      conn.write_head += header.first;
      conn.write_head += ": ";
      conn.write_head += header.second;
      conn.write_head += "\r\n";
    }
    conn.write_head += "\r\n";

    if (!res.head_only && res.status != 204) {
      if (res.shared_body) {
        conn.write_shared_body = std::move(res.shared_body);
        conn.write_body.clear();
      } else {
        conn.write_shared_body.reset();
        conn.write_body = std::move(res.body);
      }
    } else {
      conn.write_shared_body.reset();
      conn.write_body.clear();
    }
    conn.write_head_off = 0;
    conn.write_body_off = 0;
    conn.state = Connection::State::Writing;
    conn.last_active = std::chrono::steady_clock::now();
    do_write(conn);
  }

  void send_error_and_close(Connection& conn, int status, std::string body) {
    conn.keep_alive = false;
    begin_write(conn, make_simple_response(status, "text/html; charset=utf-8", {}, std::move(body), false, true));
  }

  // Advances parsing of buffered bytes iteratively (handles HTTP/1.1 pipelining without recursion).
  void advance_read_buffer(Socket fd) {
    for (;;) {
      auto it = conns_.find(fd);
      if (it == conns_.end()) return;
      Connection& conn = *it->second;
      if (conn.state != Connection::State::Reading) return;
      const std::size_t avail = conn.read_buf.size() - conn.read_off;
      if (avail == 0) {
        conn.read_buf.clear();
        conn.read_off = 0;
        return;
      }

      if (!conn.headers_parsed) {
        const auto found_end = conn.read_buf.find("\r\n\r\n", conn.read_off + conn.header_scan_pos);
        if (found_end == std::string::npos) {
          if (avail > 64 * 1024) {
            send_error_and_close(conn, 400, html_page("The request headers are too large."));
            return;
          }
          conn.header_scan_pos = avail >= 3 ? avail - 3 : 0;
          return;
        }
        conn.header_end = found_end - conn.read_off;
        if (conn.header_end > 64 * 1024) {
          send_error_and_close(conn, 400, html_page("The request headers are too large."));
          return;
        }
        std::string error_body;
        const std::string_view header_block(conn.read_buf.data() + conn.read_off, conn.header_end);
        if (!parse_request_headers(header_block, conn.incoming, conn.content_length, error_body)) {
          send_error_and_close(conn, 400, std::move(error_body));
          return;
        }
        conn.headers_parsed = true;
        conn.keep_alive = conn.incoming.keep_alive;
      }

      const std::size_t total_needed = conn.header_end + 4 + static_cast<std::size_t>(conn.content_length);
      if (avail < total_needed) {
        return;
      }

      if (conn.content_length > 0) {
        conn.incoming.body.assign(conn.read_buf.data() + conn.read_off + conn.header_end + 4,
                                  static_cast<std::size_t>(conn.content_length));
      } else {
        conn.incoming.body.clear();
      }
      conn.read_off += total_needed;
      if (conn.read_off >= conn.read_buf.size()) {
        conn.read_buf.clear();
        conn.read_off = 0;
      } else if (conn.read_off >= 32768) {
        conn.read_buf.erase(0, conn.read_off);
        conn.read_off = 0;
      }
      conn.headers_parsed = false;
      conn.header_scan_pos = 0;
      conn.header_end = std::string::npos;
      conn.content_length = 0;
      ++conn.requests_handled;

      Incoming req = std::move(conn.incoming);
      conn.incoming = Incoming{};
      req.peer_ip = conn.peer_ip;

      bool bad_host = false;
      int host_count = 0;
      std::string raw_host;
      for (const auto& h : req.headers) {
        if (ascii_iequal(h.first, "host")) {
          ++host_count;
          std::string normalized;
          if (host_count > 1 || !proxy::normalize_host_port(h.second, normalized)) {
            bad_host = true;
            break;
          }
          raw_host = std::move(normalized);
        }
      }
      if (bad_host) {
        send_error_and_close(conn, 400, html_page("Invalid Host header."));
        return;
      }

      proxy::ForwardedResult fwd =
          proxy::resolve_forwarded(req.peer_ip, req.headers, resources_.trusted_proxies, resources_.public_origin);
      if (fwd.bad_forwarded_header) {
        send_error_and_close(conn, 400, html_page("Invalid forwarded header."));
        return;
      }
      req.trusted_proxy = fwd.trusted_peer;
      req.has_forwarded_host = fwd.has_forwarded_host;
      req.raw_host = std::move(raw_host);
      req.client_ip = std::move(fwd.client_ip);
      req.effective_origin = std::move(fwd.effective_origin);
      req.effective_host = std::move(fwd.host);
      req.effective_proto = std::move(fwd.proto);
      if (req.has_forwarded_host) {
        req.request_host = req.effective_host;
      } else if (!req.raw_host.empty()) {
        req.request_host = proxy::canonical_host(req.raw_host, req.effective_proto);
      } else {
        req.request_host = req.effective_host;
      }

      if (is_tunnel_path(req.target, resources_.auth, req.request_host, resources_.primary_host)) {
        std::string initial_bytes =
            conn.read_off < conn.read_buf.size() ? conn.read_buf.substr(conn.read_off) : std::string();
        conn.read_buf.clear();
        conn.read_off = 0;
#ifndef _WIN32
        epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
#endif
        conns_.erase(fd);
        active_tunnels_.fetch_add(1, std::memory_order_acq_rel);
        std::thread([this, fd, req = std::move(req), initial = std::move(initial_bytes)]() mutable {
          serve_tunnel_connection(static_cast<std::intptr_t>(fd), std::move(req), std::move(initial),
                                  resources_.service, resources_.auth, resources_.egress,
                                  resources_.public_origin, resources_.primary_host, active_tunnels_,
                                  stop_tunnels_);
        }).detach();
        return;
      }

      if (resources_.remote_chromium != nullptr &&
          is_remote_ws_path(req.target, resources_.auth, req.request_host, resources_.primary_host)) {
        std::string initial_bytes =
            conn.read_off < conn.read_buf.size() ? conn.read_buf.substr(conn.read_off) : std::string();
        conn.read_buf.clear();
        conn.read_off = 0;
#ifndef _WIN32
        epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
#endif
        conns_.erase(fd);
        active_tunnels_.fetch_add(1, std::memory_order_acq_rel);
        std::thread([this, fd, req = std::move(req), initial = std::move(initial_bytes)]() mutable {
          serve_remote_ws_connection(static_cast<std::intptr_t>(fd), std::move(req), std::move(initial),
                                     resources_.service, resources_.auth, *resources_.remote_chromium,
                                     resources_.public_origin, resources_.primary_host, active_tunnels_,
                                     stop_tunnels_);
        }).detach();
        return;
      }

      if (auto fast = try_fast_path(req, resources_)) {
        begin_write(conn, std::move(*fast));
        continue;
      }

      conn.state = Connection::State::Processing;
#ifndef _WIN32
      set_epoll(conn, 0);
#endif
      const std::uint64_t id = conn.id;
      pool_.enqueue([this, fd, id, req = std::move(req)]() mutable {
        HttpResponse response = handle_request(std::move(req), resources_);
        {
          std::lock_guard<std::mutex> lock(comp_mu_);
          completions_.push_back(Completion{fd, id, std::move(response)});
        }
        wake_.notify();
      });
      return;
    }
  }

  void do_read(Connection& conn) {
    const Socket fd = conn.fd;
    char buf[8192];
    for (;;) {
      auto it = conns_.find(fd);
      if (it == conns_.end() || it->second->state != Connection::State::Reading) return;
      Connection& cur = *it->second;
      const int got = ::recv(fd, buf, sizeof buf, 0);
      if (got > 0) {
        if (cur.read_off >= cur.read_buf.size()) {
          cur.read_buf.clear();
          cur.read_off = 0;
        }
        cur.read_buf.append(buf, static_cast<std::size_t>(got));
        cur.last_active = std::chrono::steady_clock::now();
        advance_read_buffer(fd);
        continue;
      }
      if (got == 0) {
        if (cur.read_off >= cur.read_buf.size() && !cur.headers_parsed) {
          close_connection(fd);
        } else {
          send_error_and_close(cur, 400,
                               html_page(cur.headers_parsed ? "The request body was incomplete."
                                                            : "The request was incomplete."));
        }
        return;
      }
#ifndef _WIN32
      if (errno == EINTR) continue;
#endif
      if (is_would_block()) return;
      close_connection(fd);
      return;
    }
  }

  void do_write(Connection& conn) {
    const Socket fd = conn.fd;
    for (;;) {
      const std::string& active_body = conn.write_shared_body ? *conn.write_shared_body : conn.write_body;
      const std::size_t head_rem = conn.write_head.size() - conn.write_head_off;
      const std::size_t body_rem = active_body.size() - conn.write_body_off;
      if (head_rem == 0 && body_rem == 0) {
        if (conn.close_after_write) {
          close_connection(fd);
          return;
        }
        conn.write_head.clear();
        conn.write_body.clear();
        conn.write_shared_body.reset();
        conn.write_head_off = 0;
        conn.write_body_off = 0;
        conn.state = Connection::State::Reading;
        conn.last_active = std::chrono::steady_clock::now();
        if (conn.read_buf.capacity() > 65536 && conn.read_off >= conn.read_buf.size()) {
          conn.read_buf.clear();
          conn.read_off = 0;
          conn.read_buf.shrink_to_fit();
        }
#ifndef _WIN32
        set_epoll(conn, EPOLLIN);
#endif
        return;
      }

      std::size_t sent = 0;
#ifdef _WIN32
      WSABUF bufs[2];
      DWORD count = 0;
      if (head_rem > 0) {
        bufs[count].buf = const_cast<char*>(conn.write_head.data() + conn.write_head_off);
        bufs[count].len = static_cast<ULONG>(head_rem > 1048576 ? 1048576 : head_rem);
        ++count;
      }
      if (body_rem > 0) {
        bufs[count].buf = const_cast<char*>(active_body.data() + conn.write_body_off);
        bufs[count].len = static_cast<ULONG>(body_rem > 1048576 ? 1048576 : body_rem);
        ++count;
      }
      DWORD bytes_sent = 0;
      const int rc = WSASend(fd, bufs, count, &bytes_sent, 0, nullptr, nullptr);
      if (rc == SOCKET_ERROR) {
        if (is_would_block()) return;
        close_connection(fd);
        return;
      }
      if (bytes_sent == 0) {
        close_connection(fd);
        return;
      }
      sent = static_cast<std::size_t>(bytes_sent);
#else
      iovec iov[2];
      std::size_t count = 0;
      if (head_rem > 0) {
        iov[count].iov_base = const_cast<char*>(conn.write_head.data() + conn.write_head_off);
        iov[count].iov_len = head_rem > 1048576 ? 1048576 : head_rem;
        ++count;
      }
      if (body_rem > 0) {
        iov[count].iov_base = const_cast<char*>(active_body.data() + conn.write_body_off);
        iov[count].iov_len = body_rem > 1048576 ? 1048576 : body_rem;
        ++count;
      }
      msghdr msg{};
      msg.msg_iov = iov;
      msg.msg_iovlen = count;
      const ssize_t rc = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
      if (rc < 0) {
        if (errno == EINTR) continue;
        if (is_would_block()) {
          set_epoll(conn, EPOLLOUT);
          return;
        }
        close_connection(fd);
        return;
      }
      if (rc == 0) {
        close_connection(fd);
        return;
      }
      sent = static_cast<std::size_t>(rc);
#endif
      conn.last_active = std::chrono::steady_clock::now();
      if (sent <= head_rem) {
        conn.write_head_off += sent;
      } else {
        conn.write_head_off = conn.write_head.size();
        conn.write_body_off += (sent - head_rem);
      }
    }
  }

  void drain_completions() {
    wake_.drain();
    std::vector<Completion> ready;
    {
      std::lock_guard<std::mutex> lock(comp_mu_);
      ready.swap(completions_);
    }
    for (Completion& item : ready) {
      auto it = conns_.find(item.fd);
      if (it == conns_.end() || it->second->id != item.id) continue;
      const Socket fd = item.fd;
      begin_write(*it->second, std::move(item.response));
      // If the response flushed synchronously on a keep-alive connection with pipelined bytes,
      // advance those bytes immediately instead of waiting for another POLLIN/EPOLLIN.
      advance_read_buffer(fd);
    }
  }

  void sweep_timeouts(std::chrono::steady_clock::time_point now) {
    std::vector<Socket> expired;
    for (const auto& [fd, conn] : conns_) {
      if (conn->state == Connection::State::Processing) continue;
      if (now - conn->last_active >= k_idle_timeout) {
        expired.push_back(fd);
      }
    }
    for (Socket fd : expired) {
      close_connection(fd);
    }
  }

  Socket listen_fd_ = k_bad;
  const ServerResources& resources_;
  WorkerPool pool_;
  WakeChannel wake_;
  std::mutex comp_mu_;
  std::vector<Completion> completions_;
  std::unordered_map<Socket, std::unique_ptr<Connection>> conns_;
  std::uint64_t next_conn_id_ = 0;
  std::size_t max_connections_ = 4096;
  std::atomic<int> active_tunnels_{0};
  std::atomic<bool> stop_tunnels_{false};
#ifndef _WIN32
  int epoll_fd_ = -1;
#endif
};

std::size_t configure_process_limits() {
#ifndef _WIN32
  std::signal(SIGPIPE, SIG_IGN);
  std::signal(SIGTERM, handle_stop_signal);
  std::signal(SIGINT, handle_stop_signal);
  std::signal(SIGHUP, handle_reload_signal);
  rlimit rl{};
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
    const rlim_t target = 65536;
    rlim_t desired = rl.rlim_max == RLIM_INFINITY ? target : std::min(rl.rlim_max, target);
    if (desired > rl.rlim_cur) {
      rl.rlim_cur = desired;
      setrlimit(RLIMIT_NOFILE, &rl);
    }
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 128) {
      const std::size_t cap = static_cast<std::size_t>(rl.rlim_cur - 128);
      return std::clamp<std::size_t>(cap, 64, 16384);
    }
  }
  return 4096;
#else
  return 4096;
#endif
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
    const std::size_t max_connections = configure_process_limits();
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
    auth_context.dashboard_origin_explicit = options.dashboard_origin_set;
    auth_context.token_url = options.oauth_token_url;
    auth_context.jwks_url = options.oauth_jwks_url;
    auth_context.jwks_file = options.oauth_jwks_file;
    auth_context.domain_verify.verify_dns_file = options.verify_dns_file;
    auth_context.domain_verify.verify_http_origin = options.verify_http_origin;
    auth_context.resolver = resolve_name;
    auth_context.tls_check_token = options.tls_check_token;
    auth_context.billing = options.billing;

    proxy::Settings settings;
    settings.public_origin = options.public_origin;
    settings.dashboard_origin = options.dashboard_origin;
    settings.dashboard_origin_explicit = options.dashboard_origin_set;
    settings.allow = options.allow;
    settings.fixture_upstream = options.fixture_upstream;
    settings.max_body = options.max_body;
    settings.inflight_cap = options.inflight;
    settings.demo_mode = options.demo;
    settings.max_body_set = options.max_body_set;
    settings.inflight_set = options.inflight_set;
    settings.free_demo.daily_bytes = options.free_demo_bytes;
    settings.free_demo.daily_requests = options.free_demo_requests;
    settings.free_demo.requests_per_minute = options.free_demo_rpm;
    settings.free_demo.max_body = options.free_demo_max_body;
    settings.free_demo.session_ttl_seconds = options.free_demo_ttl;
    settings.free_demo.inflight_cap = options.free_demo_inflight;
    settings.trial_duration_seconds = options.billing.trial_duration_seconds;
    settings.trial_bytes = options.billing.trial_bytes;
    settings.trial_media_blocked = options.billing.trial_media_blocked;
    const bool remote_chromium_ready =
        options.remote_chromium.enabled &&
        (!options.remote_chromium.cdp_url.empty() ||
         !discover_chromium_binary(options.remote_chromium.binary_path).empty());
    settings.remote_chromium_enabled = remote_chromium_ready;
    settings.remote_chromium_origins = options.remote_chromium.origins;
    proxy::Service service(db, std::move(settings), resolve_name);
    auth_context.service = &service;
    StaticCache static_cache(std::filesystem::path(options.web));

    EgressPool egress_pool(options.egress_config);
    for (const std::string& spec : options.egress_ip_specs) {
      if (!egress_pool.add_ip_spec(spec)) fail("invalid --egress-ip specification");
    }
    for (const std::string& spec : options.egress_peer_specs) {
      if (!egress_pool.add_peer_spec(spec)) fail("invalid --egress-peer specification");
    }
    if (!options.egress_peer_file.empty()) {
      if (!egress_pool.set_peer_file(options.egress_peer_file)) {
        fail("could not load egress peer file: " + options.egress_peer_file);
      }
    }

    RemoteChromiumOptions remote_opts;
    remote_opts.enabled = options.remote_chromium.enabled;
    remote_opts.binary_path = options.remote_chromium.binary_path;
    remote_opts.cdp_url = options.remote_chromium.cdp_url;
    remote_opts.origins = options.remote_chromium.origins;
    remote_opts.stay_origins = options.remote_chromium.stay_origins;
    remote_opts.max_sessions = options.remote_chromium.max_sessions;
    remote_opts.idle_seconds = options.remote_chromium.idle_seconds;
    remote_opts.max_width = options.remote_chromium.max_width;
    remote_opts.max_height = options.remote_chromium.max_height;
    remote_opts.fps = options.remote_chromium.fps;
    remote_opts.jpeg_quality = options.remote_chromium.jpeg_quality;
    remote_opts.headless = options.remote_chromium.headless;
    remote_opts.extra_args = options.remote_chromium.extra_args;
    remote_opts.service = &service;
    remote_opts.egress = &egress_pool;
    remote_opts.resolver = resolve_name;
    remote_opts.allow = options.allow;
    remote_opts.fixture_upstream = options.fixture_upstream;
    RemoteChromiumManager remote_chromium_manager(std::move(remote_opts));
    const bool remote_chromium_status =
        remote_chromium_manager.options().enabled && remote_chromium_manager.is_available();

    ServerResources resources{
        service,
        static_cache,
        &auth_context,
        options.public_origin,
        proxy::origin_host(options.public_origin),
        options.dashboard_origin,
        options.dashboard_origin_set,
        options.trusted_proxies,
        "{\"ok\":true,\"version\":" + js_quote(server_version()) +
            ",\"remoteChromium\":" + (remote_chromium_status ? "true" : "false") + "}\n",
        "{\"ok\":false,\"status\":\"draining\",\"version\":" + js_quote(server_version()) +
            ",\"remoteChromium\":" + (remote_chromium_status ? "true" : "false") + "}\n",
        &egress_pool,
        options.tls_profile,
        options.http2_enabled,
        &remote_chromium_manager,
    };

    // Optional in-process C++20 egress peer feed sync & prober (no Python runtime required).
    std::atomic<bool> stop_feed{false};
    std::mutex feed_mu;
    std::condition_variable feed_cv;
    struct FeedThreadGuard {
      std::atomic<bool>& stop;
      std::mutex& mu;
      std::condition_variable& cv;
      std::thread worker;
      ~FeedThreadGuard() {
        if (worker.joinable()) {
          {
            std::lock_guard<std::mutex> lock(mu);
            stop.store(true);
          }
          cv.notify_all();
          worker.join();
        }
      }
    } feed_guard{stop_feed, feed_mu, feed_cv, {}};

    if (!options.egress_peer_feed_url.empty()) {
      auto run_feed_sync = [&]() {
        proxy::UpstreamCall call;
        call.method = "GET";
        call.connect_url = options.egress_peer_feed_url;
        const auto scheme_end = call.connect_url.find("://");
        if (scheme_end != std::string::npos) {
          const auto slash = call.connect_url.find('/', scheme_end + 3);
          if (slash != std::string::npos) {
            call.path_and_query = call.connect_url.substr(slash);
            call.connect_url.resize(slash);
          } else {
            call.path_and_query = "/";
          }
          call.host_header = call.connect_url.substr(scheme_end + 3);
        }
        call.max_body = 512 * 1024;
        if (!options.egress_peer_feed_auth_header.empty()) {
          call.headers.emplace_back("Authorization", options.egress_peer_feed_auth_header);
        }
        const proxy::UpstreamReply feed_reply = fetch_upstream(call);
        if (!feed_reply.error.empty() || feed_reply.status < 200 || feed_reply.status >= 300) return;

        std::vector<std::string> candidates;
        std::size_t pos = 0;
        while (pos <= feed_reply.body.size()) {
          auto nl = feed_reply.body.find('\n', pos);
          if (nl == std::string::npos) nl = feed_reply.body.size();
          std::string line = feed_reply.body.substr(pos, nl - pos);
          while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t' ||
                                   line.back() == ',')) {
            line.pop_back();
          }
          std::size_t lead = 0;
          while (lead < line.size() && (line[lead] == ' ' || line[lead] == '\t')) ++lead;
          if (lead > 0) line.erase(0, lead);
          if (line.size() >= 2 && line.front() == '"' && line.back() == '"') {
            line = line.substr(1, line.size() - 2);
          }
          if (!line.empty() && line.front() != '#' && line.front() != '[' && line.front() != ']') {
            candidates.push_back(std::move(line));
          }
          if (nl == feed_reply.body.size()) break;
          pos = nl + 1;
        }
        if (options.egress_peer_feed_probe) {
          std::vector<std::string> healthy;
          healthy.reserve(candidates.size());
          for (std::string& c : candidates) {
            if (probe_egress_peer(c, 2000)) healthy.push_back(std::move(c));
          }
          egress_pool.set_dynamic_peers(healthy);
        } else {
          egress_pool.set_dynamic_peers(candidates);
        }
      };
      run_feed_sync();
      const int interval_s = std::clamp(options.egress_peer_feed_interval_seconds, 5, 86400);
      feed_guard.worker = std::thread([&]() {
        std::unique_lock<std::mutex> lock(feed_mu);
        while (!stop_feed.load()) {
          if (feed_cv.wait_for(lock, std::chrono::seconds(interval_s), [&]() { return stop_feed.load(); })) {
            break;
          }
          lock.unlock();
          run_feed_sync();
          lock.lock();
        }
      });
    }

    const std::size_t hw = std::thread::hardware_concurrency();
    const std::size_t desired_workers =
        std::max<std::size_t>(hw * 2, static_cast<std::size_t>(options.inflight) + 8);
    const std::size_t worker_count = std::clamp<std::size_t>(desired_workers, 16, 128);

    g_drain_seconds = options.drain_seconds;
    Reactor reactor(bound.socket.socket, resources, worker_count, max_connections);

    std::cout << "listening " << bound.host << " " << bound.port << std::endl;

    reactor.run();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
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
