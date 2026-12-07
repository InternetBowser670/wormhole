#pragma once

#include <cstddef>
#include <cstdint>

namespace wormhole::wasm_net {

// AES-GCM context. 0 means allocation failed. The context holds the expanded
// key and GHASH tables so later records do not repeat that work.
std::int32_t aes_gcm_open(const std::uint8_t* key, std::size_t key_len) noexcept;
void aes_gcm_close(std::int32_t ctx) noexcept;

// Encrypt: out length is pt_len + 16 (ciphertext || tag). Decrypt: in length
// includes the tag and out length is in_len - 16. Returns 0 on success.
std::int32_t aes_gcm_encrypt(std::int32_t ctx,
                             const std::uint8_t* nonce,
                             std::size_t nonce_len,
                             const std::uint8_t* aad,
                             std::size_t aad_len,
                             const std::uint8_t* pt,
                             std::size_t pt_len,
                             std::uint8_t* out) noexcept;

std::int32_t aes_gcm_decrypt(std::int32_t ctx,
                             const std::uint8_t* nonce,
                             std::size_t nonce_len,
                             const std::uint8_t* aad,
                             std::size_t aad_len,
                             const std::uint8_t* in,
                             std::size_t in_len,
                             std::uint8_t* out) noexcept;

// Seal an entire TLS application-data buffer as consecutive records in one call.
// seq_io is {hi, lo} big-endian sequence, updated in place. out_len receives
// the wire size. Returns 0 on success.
std::int32_t tls13_seal_app(std::int32_t ctx,
                            const std::uint8_t* iv,
                            std::uint32_t* seq_io,
                            const std::uint8_t* pt,
                            std::size_t pt_len,
                            std::uint8_t* out,
                            std::size_t out_cap,
                            std::uint32_t* out_len) noexcept;

std::int32_t tls12_seal_app(std::int32_t ctx,
                            const std::uint8_t* implicit_iv,
                            std::uint32_t* seq_io,
                            const std::uint8_t* pt,
                            std::size_t pt_len,
                            std::uint8_t* out,
                            std::size_t out_cap,
                            std::uint32_t* out_len) noexcept;

// Open every complete record in `in`. Stops after a handshake record so the
// caller can apply KeyUpdate before the next record. meta is pairs of
// (content_type, plaintext_length). Returns the record count, -1 on a bad
// tag, or -2 on a record that is too large.
std::int32_t tls13_open_records(std::int32_t ctx,
                                const std::uint8_t* iv,
                                std::uint32_t* seq_io,
                                const std::uint8_t* in,
                                std::size_t in_len,
                                std::uint8_t* out,
                                std::size_t out_cap,
                                std::uint32_t* meta,
                                std::uint32_t max_records,
                                std::uint32_t* consumed) noexcept;

std::int32_t tls12_open_records(std::int32_t ctx,
                                const std::uint8_t* implicit_iv,
                                std::uint32_t* seq_io,
                                const std::uint8_t* in,
                                std::size_t in_len,
                                std::uint8_t* out,
                                std::size_t out_cap,
                                std::uint32_t* meta,
                                std::uint32_t max_records,
                                std::uint32_t* consumed) noexcept;

}  // namespace wormhole::wasm_net
