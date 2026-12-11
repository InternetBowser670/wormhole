#pragma once

#include <cstdint>

namespace wormhole::wasm_proto {

struct Chunked;

Chunked* chunked_create(std::uint32_t max_bytes);
void chunked_free(Chunked* dec);
void chunked_reset(Chunked* dec);
int chunked_feed(Chunked* dec, const std::uint8_t* data, std::uint32_t len, std::uint32_t* consumed);
int chunked_eof(Chunked* dec);
void chunked_body(Chunked* dec, std::uint8_t** out_ptr, std::uint32_t* out_len);
void chunked_err(Chunked* dec, std::uint8_t** out_ptr, std::uint32_t* out_len, std::int32_t* kind);
std::int32_t content_length_status(double length, double available, std::uint32_t max_bytes);

}  // namespace wormhole::wasm_proto
