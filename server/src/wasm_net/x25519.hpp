#pragma once

#include <cstdint>

namespace wormhole::wasm_net {

/// RFC 7748 X25519 scalar multiplication: out = scalar * u_coord (all 32 bytes, little-endian).
void x25519_scalarmult(const std::uint8_t* scalar, const std::uint8_t* u_coord, std::uint8_t* out) noexcept;

}  // namespace wormhole::wasm_net
