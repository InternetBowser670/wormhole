#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::proxy {

using Headers = std::vector<std::pair<std::string, std::string>>;

inline constexpr std::string_view k_tunnel_subprotocol = "wormhole-tunnel-v2";
inline constexpr std::string_view k_mux_subprotocol = "wormhole-tunnel-mux-v1";
inline constexpr std::uint32_t k_mux_initial_window = 256 * 1024;
inline constexpr std::uint32_t k_mux_max_data = 64 * 1024;
inline constexpr std::size_t k_mux_max_host = 300;
inline constexpr int k_mux_idle_seconds = 60;

enum class MuxType : std::uint8_t {
  Open = 1,
  OpenOk = 2,
  OpenErr = 3,
  Data = 4,
  Window = 5,
  Close = 6,
  Reset = 7,
};

struct MuxRecord {
  MuxType type = MuxType::Data;
  std::uint32_t stream_id = 0;
  std::string payload;
};

// Parses "/t/<token>/<host:port>" or "/t/<token>/e/<base64url>" (ignoring any trailing "?query").
bool parse_tunnel_request_target(std::string_view request_target, std::string& token_out,
                                 std::string& host_port_out);

// Parses "/t/<token>/mux" (ignoring any trailing "?query").
bool parse_mux_request_target(std::string_view request_target, std::string& token_out);

// Parses raw "host:port" or "[ipv6]:port" (port must be 1..65535). Does not check SSRF ranges.
bool parse_tunnel_host_port(std::string_view spec, std::string& host_out, int& port_out);

// Computes RFC 6455 Sec-WebSocket-Accept = Base64(SHA1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")).
std::string compute_websocket_accept(std::string_view sec_websocket_key);

// Validates RFC 6455 upgrade headers. Returns true on a valid upgrade and populates
// accept_out (Sec-WebSocket-Accept value) and protocol_out ("wormhole-tunnel-v2" if offered).
// When required_protocol is set, that exact token must be offered and is echoed back.
bool validate_websocket_upgrade(const Headers& headers, std::string& accept_out, std::string& protocol_out,
                                std::string_view required_protocol = {});

// One mux record is one WebSocket binary payload: type byte, big-endian u32 stream id, payload.
std::string encode_mux_record(MuxType type, std::uint32_t stream_id, std::string_view payload);
bool decode_mux_record(std::string_view bytes, MuxRecord& out);

std::string encode_mux_open(std::uint32_t stream_id, int port, std::string_view host);
bool parse_mux_open_payload(std::string_view payload, std::string& host_out, int& port_out);
std::string encode_mux_open_err(std::uint32_t stream_id, int http_status, std::string_view reason);
bool parse_mux_open_err(std::string_view payload, int& http_status_out, std::string& reason_out);
std::string encode_mux_window(std::uint32_t stream_id, std::uint32_t credit);
bool parse_mux_window(std::string_view payload, std::uint32_t& credit_out);
std::string encode_mux_reset(std::uint32_t stream_id, std::uint16_t code, std::string_view reason);
bool parse_mux_reset(std::string_view payload, std::uint16_t& code_out, std::string& reason_out);

enum class WsOpcode : std::uint8_t {
  Continuation = 0x0,
  Text = 0x1,
  Binary = 0x2,
  Close = 0x8,
  Ping = 0x9,
  Pong = 0xA,
};

struct WsEvent {
  enum class Kind { Data, Ping, Pong, Close, Error };
  Kind kind = Kind::Data;
  std::string payload;
  std::uint16_t close_code = 1000;
};

// Incremental RFC 6455 frame decoder for client -> server tunnel traffic.
// Enforces client masking, binary-only data frames (rejecting text with 1003),
// control-frame rules (<=125 bytes, unfragmented), and configurable max frame size.
class WsFrameDecoder {
 public:
  explicit WsFrameDecoder(std::size_t max_frame_bytes = 1024 * 1024) : max_frame_bytes_(max_frame_bytes) {}

  void feed(std::string_view chunk, std::vector<WsEvent>& out);
  bool failed() const noexcept { return failed_; }

 private:
  std::size_t max_frame_bytes_ = 1024 * 1024;
  std::string buf_;
  std::size_t buf_off_ = 0;
  bool in_binary_message_ = false;
  bool failed_ = false;
};

// Writes an unmasked server -> client frame header at dest. Returns 2, 4, or 10.
std::size_t write_unmasked_ws_header(char* dest, WsOpcode opcode, std::size_t payload_len, bool fin = true);

// Appends an unmasked server -> client RFC 6455 frame to an existing buffer.
void append_ws_frame(std::string& out, WsOpcode opcode, std::string_view payload, bool fin = true);

// Encodes an unmasked server -> client RFC 6455 frame.
std::string encode_ws_frame(WsOpcode opcode, std::string_view payload, bool fin = true);

// Encodes an unmasked server -> client RFC 6455 Close frame (code + optional UTF-8 reason <= 123 bytes).
std::string encode_ws_close(std::uint16_t code, std::string_view reason = {});

}  // namespace wormhole::proxy
