#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>

namespace wormhole::session {

// Cryptographically random lowercase hex string representing num_bytes bytes (2 * num_bytes chars).
// Uses OpenSSL RAND_bytes; throws std::runtime_error on failure.
std::string random_hex(std::size_t num_bytes);

// Embedder API secret: "whk_" + 24 random bytes (192 bits) in lowercase hex.
std::string generate_embedder_secret();

// Non-sensitive display prefix: first 12 characters of raw_secret (e.g. "whk_a1b2c3d4").
std::string secret_prefix(std::string_view raw_secret);

// End-user identifier: "usr_" + 16 random bytes (128 bits) in lowercase hex.
std::string generate_user_id();

// Browse session token: 32 random bytes (256 bits) in lowercase URL-safe hex.
std::string generate_browse_token();

// Custom-domain verification token: "whv_" + 16 random bytes (128 bits) in lowercase hex.
std::string generate_domain_verify_token();

// SHA-256 digest of input encoded as 64 lowercase hex characters (via OpenSSL EVP).
std::string sha256_hex(std::string_view input);

// UTC ISO-8601 timestamp formatted as "YYYY-MM-DDTHH:MM:SSZ".
std::string format_iso8601_utc(std::chrono::system_clock::time_point tp);

// Strips trailing '/' from public_base and returns "<public_base>/frame/?token=<raw_token>"
// (or "...&enc=1" when encode_targets is true).
std::string build_iframe_url(std::string_view public_base, std::string_view raw_token,
                             bool encode_targets = false);

}  // namespace wormhole::session
