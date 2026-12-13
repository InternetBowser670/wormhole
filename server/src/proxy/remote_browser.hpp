#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::proxy {

inline constexpr std::string_view k_remote_subprotocol = "wormhole-remote-v1";
inline constexpr std::size_t k_remote_frame_header_bytes = 12;
inline constexpr std::uint8_t k_remote_frame_version = 0x01;

enum class RemoteFrameFormat : std::uint8_t {
  Jpeg = 1,
  Png = 2,
  Webp = 3,
};

struct RemoteFrameHeader {
  RemoteFrameFormat format = RemoteFrameFormat::Jpeg;
  std::uint32_t frame_id = 0;
  std::uint16_t width = 0;
  std::uint16_t height = 0;
};

struct RemoteCookie {
  std::string name;
  std::string value;
  std::string domain;
  std::string path = "/";
  bool secure = false;
  bool http_only = false;
  std::string same_site;
  std::int64_t expires_epoch_s = 0;  // <= 0 denotes a session cookie
};

// Parses "/r/<token>/ws" (ignoring any trailing "?query").
bool parse_remote_ws_target(std::string_view request_target, std::string& token_out);

// Parses "/r/<token>/capabilities" (ignoring any trailing "?query").
bool parse_remote_capabilities_target(std::string_view request_target, std::string& token_out);

// Encodes a binary remote viewport frame:
// 12-byte big-endian header ['W', 'H', 0x01, format, u32 frame_id, u16 width, u16 height] + payload.
std::string encode_remote_frame(RemoteFrameFormat format, std::uint32_t frame_id,
                                std::uint16_t width, std::uint16_t height,
                                std::string_view payload);

std::string encode_remote_frame(const RemoteFrameHeader& header, std::string_view payload);

// Decodes a binary remote viewport frame into header_out and a zero-copy payload_out view.
bool decode_remote_frame(std::string_view packet, RemoteFrameHeader& header_out,
                         std::string_view& payload_out);

// Validates and normalizes a single RemoteCookie (rejecting control chars, invalid names/domains,
// RFC 6265bis __Secure-/__Host- violations, or cookies expired relative to now_epoch_s > 0).
bool sanitize_remote_cookie(const RemoteCookie& in, RemoteCookie& out,
                            std::int64_t now_epoch_s = 0);

// Sanitizes and deduplicates cookies supplied by the client for CDP Network.setCookies hydration.
std::vector<RemoteCookie> sanitize_cookies_for_hydration(const std::vector<RemoteCookie>& cookies,
                                                         std::int64_t now_epoch_s = 0,
                                                         std::size_t max_cookies = 512);

// Sanitizes, deduplicates, and strips Google auth/app cookies before returning cookies to v2 on handoff.
std::vector<RemoteCookie> sanitize_cookies_for_export(const std::vector<RemoteCookie>& cookies,
                                                      std::int64_t now_epoch_s = 0,
                                                      std::size_t max_cookies = 512);

// Target-aware variant: strips Google auth/app cookies for non-Google handoffs (like app.example.com),
// while preserving Google/YouTube session cookies (still excluding accounts.google.com /
// accounts.youtube.com login-endpoint host cookies) when handing off to a Google/YouTube site.
std::vector<RemoteCookie> sanitize_cookies_for_export_for_target(
    const std::vector<RemoteCookie>& cookies, std::string_view handoff_target_url,
    std::int64_t now_epoch_s = 0, std::size_t max_cookies = 512);

// True if host matches an entry in stay_origins (case-insensitive exact host or "*.suffix" pattern).
bool is_remote_stay_host(std::string_view host, const std::vector<std::string>& stay_origins);

// True if domain belongs to Google auth or Google app/infrastructure domains whose cookies
// must remain isolated inside Remote Chromium and never sync back to v2.
bool is_google_auth_or_app_cookie_domain(std::string_view domain);

// True for http/https URLs whose host does not match stay_origins; false for about:blank,
// chrome-error:, other non-http(s) URLs, or hosts matching stay_origins.
bool should_handoff_to_v2(std::string_view url, const std::vector<std::string>& stay_origins);

}  // namespace wormhole::proxy
