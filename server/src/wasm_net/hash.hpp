#pragma once

#include <cstddef>
#include <cstdint>

namespace wormhole::wasm_net {

enum class HashAlg : std::uint32_t {
  Sha256 = 0,
  Sha384 = 1,
};

void hash_digest(HashAlg alg, const std::uint8_t* data, std::size_t len, std::uint8_t* out) noexcept;

void hmac_sign(HashAlg alg,
               const std::uint8_t* key,
               std::size_t key_len,
               const std::uint8_t* data,
               std::size_t data_len,
               std::uint8_t* out) noexcept;

void hkdf_extract(HashAlg alg,
                  const std::uint8_t* salt,
                  std::size_t salt_len,
                  const std::uint8_t* ikm,
                  std::size_t ikm_len,
                  std::uint8_t* out) noexcept;

void hkdf_expand(HashAlg alg,
                 const std::uint8_t* prk,
                 std::size_t prk_len,
                 const std::uint8_t* info,
                 std::size_t info_len,
                 std::uint8_t* out,
                 std::size_t out_len) noexcept;

void hkdf_expand_label(HashAlg alg,
                       const std::uint8_t* secret,
                       std::size_t secret_len,
                       const std::uint8_t* label,
                       std::size_t label_len,
                       const std::uint8_t* context,
                       std::size_t context_len,
                       std::uint8_t* out,
                       std::size_t out_len) noexcept;

void derive_secret(HashAlg alg,
                   const std::uint8_t* secret,
                   std::size_t secret_len,
                   const std::uint8_t* label,
                   std::size_t label_len,
                   const std::uint8_t* transcript,
                   std::size_t transcript_len,
                   std::uint8_t* out) noexcept;

void tls12_prf(HashAlg alg,
               const std::uint8_t* secret,
               std::size_t secret_len,
               const std::uint8_t* label,
               std::size_t label_len,
               const std::uint8_t* seed,
               std::size_t seed_len,
               std::uint8_t* out,
               std::size_t out_len) noexcept;

}  // namespace wormhole::wasm_net
