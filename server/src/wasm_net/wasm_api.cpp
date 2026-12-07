#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "aes_gcm.hpp"
#include "hash.hpp"
#include "inflate.hpp"
#include "x25519.hpp"

using wormhole::wasm_net::HashAlg;
using wormhole::wasm_net::InflateMode;
using wormhole::wasm_net::InflateStatus;

extern "C" {

void* wh_alloc(std::size_t n) noexcept {
  return std::malloc(n == 0 ? 1 : n);
}

void wh_free(void* p) noexcept {
  if (p) std::free(p);
}

void wh_x25519(const std::uint8_t* scalar, const std::uint8_t* u_coord, std::uint8_t* out) noexcept {
  wormhole::wasm_net::x25519_scalarmult(scalar, u_coord, out);
}

void wh_hash(std::uint32_t alg, const std::uint8_t* data, std::size_t len, std::uint8_t* out) noexcept {
  wormhole::wasm_net::hash_digest(static_cast<HashAlg>(alg), data, len, out);
}

void wh_hmac(std::uint32_t alg,
             const std::uint8_t* key,
             std::size_t key_len,
             const std::uint8_t* data,
             std::size_t data_len,
             std::uint8_t* out) noexcept {
  wormhole::wasm_net::hmac_sign(static_cast<HashAlg>(alg), key, key_len, data, data_len, out);
}

void wh_hkdf_extract(std::uint32_t alg,
                     const std::uint8_t* salt,
                     std::size_t salt_len,
                     const std::uint8_t* ikm,
                     std::size_t ikm_len,
                     std::uint8_t* out) noexcept {
  wormhole::wasm_net::hkdf_extract(static_cast<HashAlg>(alg), salt, salt_len, ikm, ikm_len, out);
}

void wh_hkdf_expand(std::uint32_t alg,
                    const std::uint8_t* prk,
                    std::size_t prk_len,
                    const std::uint8_t* info,
                    std::size_t info_len,
                    std::uint8_t* out,
                    std::size_t out_len) noexcept {
  wormhole::wasm_net::hkdf_expand(static_cast<HashAlg>(alg), prk, prk_len, info, info_len, out, out_len);
}

void wh_hkdf_expand_label(std::uint32_t alg,
                          const std::uint8_t* secret,
                          std::size_t secret_len,
                          const std::uint8_t* label,
                          std::size_t label_len,
                          const std::uint8_t* context,
                          std::size_t context_len,
                          std::uint8_t* out,
                          std::size_t out_len) noexcept {
  wormhole::wasm_net::hkdf_expand_label(
      static_cast<HashAlg>(alg), secret, secret_len, label, label_len, context, context_len, out, out_len);
}

void wh_derive_secret(std::uint32_t alg,
                      const std::uint8_t* secret,
                      std::size_t secret_len,
                      const std::uint8_t* label,
                      std::size_t label_len,
                      const std::uint8_t* transcript,
                      std::size_t transcript_len,
                      std::uint8_t* out) noexcept {
  wormhole::wasm_net::derive_secret(
      static_cast<HashAlg>(alg), secret, secret_len, label, label_len, transcript, transcript_len, out);
}

void wh_tls12_prf(std::uint32_t alg,
                  const std::uint8_t* secret,
                  std::size_t secret_len,
                  const std::uint8_t* label,
                  std::size_t label_len,
                  const std::uint8_t* seed,
                  std::size_t seed_len,
                  std::uint8_t* out,
                  std::size_t out_len) noexcept {
  wormhole::wasm_net::tls12_prf(
      static_cast<HashAlg>(alg), secret, secret_len, label, label_len, seed, seed_len, out, out_len);
}

std::int32_t wh_inflate(std::uint32_t mode,
                        const std::uint8_t* src,
                        std::size_t src_len,
                        std::uint32_t max_bytes,
                        std::uint8_t** out_ptr,
                        std::uint32_t* out_len) noexcept {
  const InflateStatus st = wormhole::wasm_net::inflate_bytes(
      static_cast<InflateMode>(mode), src, src_len, max_bytes, out_ptr, out_len);
  return static_cast<std::int32_t>(st);
}

std::int32_t wh_aes_gcm_open(const std::uint8_t* key, std::size_t key_len) noexcept {
  return wormhole::wasm_net::aes_gcm_open(key, key_len);
}

void wh_aes_gcm_close(std::int32_t ctx) noexcept {
  wormhole::wasm_net::aes_gcm_close(ctx);
}

std::int32_t wh_aes_gcm_encrypt(std::int32_t ctx,
                                const std::uint8_t* nonce,
                                std::size_t nonce_len,
                                const std::uint8_t* aad,
                                std::size_t aad_len,
                                const std::uint8_t* pt,
                                std::size_t pt_len,
                                std::uint8_t* out) noexcept {
  return wormhole::wasm_net::aes_gcm_encrypt(ctx, nonce, nonce_len, aad, aad_len, pt, pt_len, out);
}

std::int32_t wh_aes_gcm_decrypt(std::int32_t ctx,
                                const std::uint8_t* nonce,
                                std::size_t nonce_len,
                                const std::uint8_t* aad,
                                std::size_t aad_len,
                                const std::uint8_t* in,
                                std::size_t in_len,
                                std::uint8_t* out) noexcept {
  return wormhole::wasm_net::aes_gcm_decrypt(ctx, nonce, nonce_len, aad, aad_len, in, in_len, out);
}

std::int32_t wh_tls13_seal_app(std::int32_t ctx,
                               const std::uint8_t* iv,
                               std::uint32_t* seq_io,
                               const std::uint8_t* pt,
                               std::size_t pt_len,
                               std::uint8_t* out,
                               std::size_t out_cap,
                               std::uint32_t* out_len) noexcept {
  return wormhole::wasm_net::tls13_seal_app(ctx, iv, seq_io, pt, pt_len, out, out_cap, out_len);
}

std::int32_t wh_tls12_seal_app(std::int32_t ctx,
                               const std::uint8_t* implicit_iv,
                               std::uint32_t* seq_io,
                               const std::uint8_t* pt,
                               std::size_t pt_len,
                               std::uint8_t* out,
                               std::size_t out_cap,
                               std::uint32_t* out_len) noexcept {
  return wormhole::wasm_net::tls12_seal_app(ctx, implicit_iv, seq_io, pt, pt_len, out, out_cap, out_len);
}

std::int32_t wh_tls13_open_records(std::int32_t ctx,
                                   const std::uint8_t* iv,
                                   std::uint32_t* seq_io,
                                   const std::uint8_t* in,
                                   std::size_t in_len,
                                   std::uint8_t* out,
                                   std::size_t out_cap,
                                   std::uint32_t* meta,
                                   std::uint32_t max_records,
                                   std::uint32_t* consumed) noexcept {
  return wormhole::wasm_net::tls13_open_records(
      ctx, iv, seq_io, in, in_len, out, out_cap, meta, max_records, consumed);
}

std::int32_t wh_tls12_open_records(std::int32_t ctx,
                                   const std::uint8_t* implicit_iv,
                                   std::uint32_t* seq_io,
                                   const std::uint8_t* in,
                                   std::size_t in_len,
                                   std::uint8_t* out,
                                   std::size_t out_cap,
                                   std::uint32_t* meta,
                                   std::uint32_t max_records,
                                   std::uint32_t* consumed) noexcept {
  return wormhole::wasm_net::tls12_open_records(
      ctx, implicit_iv, seq_io, in, in_len, out, out_cap, meta, max_records, consumed);
}

}  // extern "C"
