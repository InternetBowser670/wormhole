#pragma once

#include <cstddef>
#include <cstdint>

namespace wormhole::wasm_net {

enum class InflateMode : std::uint32_t {
  Raw = 0,
  Zlib = 1,
  Gzip = 2,
  DeflateAuto = 3,  // Try zlib, fall back to raw deflate on non-size-limit failure
};

enum class InflateStatus : std::int32_t {
  Ok = 0,
  TooBig = 1,
  Invalid = 2,
};

/// Inflate input according to mode, enforcing max_bytes.
/// On Ok, allocates *out_ptr via malloc() and sets *out_len; caller owns *out_ptr and must free() it.
/// On TooBig or Invalid, *out_ptr is nullptr and *out_len is 0.
InflateStatus inflate_bytes(InflateMode mode,
                            const std::uint8_t* src,
                            std::size_t src_len,
                            std::uint32_t max_bytes,
                            std::uint8_t** out_ptr,
                            std::uint32_t* out_len) noexcept;

}  // namespace wormhole::wasm_net
