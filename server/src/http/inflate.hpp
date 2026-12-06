#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace wormhole::http {

/// Result of gzip or deflate/zlib decompression.
struct InflateResult {
  bool ok = false;
  bool too_big = false;
  std::string body;
  std::string error;
};

/// Decompress an RFC 1952 gzip payload (supports concatenated members).
InflateResult decompress_gzip(std::string_view input, std::int64_t max_output_bytes);

/// Decompress an RFC 1950 zlib or raw RFC 1951 DEFLATE payload.
InflateResult decompress_deflate(std::string_view input, std::int64_t max_output_bytes);

}  // namespace wormhole::http
