#pragma once

#include <cstdint>

namespace wormhole::wasm_proto {

struct WsDecoder;

WsDecoder* ws_decoder_create(std::uint32_t max_message);
void ws_decoder_free(WsDecoder* dec);
void ws_decoder_fail(WsDecoder* dec);
int ws_decoder_plain(const WsDecoder* dec);
int ws_feed(WsDecoder* dec, const std::uint8_t* data, std::uint32_t len, std::uint8_t** out_ptr, std::uint32_t* out_len);
int ws_encode(std::uint32_t opcode,
              const std::uint8_t* data,
              std::uint32_t len,
              int fin,
              int masked,
              const std::uint8_t* mask,
              std::uint8_t** out_ptr,
              std::uint32_t* out_len);

}  // namespace wormhole::wasm_proto
