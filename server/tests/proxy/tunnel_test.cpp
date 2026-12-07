#include "proxy/tunnel.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace wormhole::proxy;

int g_failed = 0;

void expect(bool cond, const char* name) {
  if (!cond) {
    std::cerr << "FAIL: " << name << "\n";
    ++g_failed;
  }
}

std::string make_masked_client_frame(std::uint8_t b0, std::string_view payload, const std::uint8_t mask[4]) {
  std::string out;
  out.push_back(static_cast<char>(b0));
  const std::size_t len = payload.size();
  if (len <= 125) {
    out.push_back(static_cast<char>(0x80u | len));
  } else if (len <= 65535) {
    out.push_back(static_cast<char>(0x80u | 126u));
    out.push_back(static_cast<char>((len >> 8) & 0xffu));
    out.push_back(static_cast<char>(len & 0xffu));
  } else {
    out.push_back(static_cast<char>(0x80u | 127u));
    const std::uint64_t u64 = static_cast<std::uint64_t>(len);
    for (int i = 7; i >= 0; --i) {
      out.push_back(static_cast<char>((u64 >> (i * 8)) & 0xffu));
    }
  }
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>(mask[i]));
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(static_cast<char>(static_cast<unsigned char>(payload[i]) ^ mask[i & 3u]));
  }
  return out;
}

}  // namespace

int main() {
  // 1. Target parsing: cleartext, IPv6, percent-encoded, base64url encoded, and rejections.
  {
    std::string tok, hp;
    expect(parse_tunnel_request_target("/t/abc123/example.com:443", tok, hp) && tok == "abc123" &&
               hp == "example.com:443",
           "cleartext host:port");
    expect(parse_tunnel_request_target("/t/tok%2F1/%5B2606%3A4700%3A%3A1%5D%3A443?x=1", tok, hp) &&
               tok == "tok/1" && hp == "[2606:4700::1]:443",
           "percent-decoded ipv6 and query ignored");
    // Base64url("fixture.local:443") = "Zml4dHVyZS5sb2NhbDo0NDM"
    expect(parse_tunnel_request_target("/t/sess1/e/Zml4dHVyZS5sb2NhbDo0NDM", tok, hp) && tok == "sess1" &&
               hp == "fixture.local:443",
           "base64url encoded host:port");
    expect(!parse_tunnel_request_target("/p/abc/example.com:443", tok, hp), "wrong prefix rejected");
    expect(!parse_tunnel_request_target("/t//example.com:443", tok, hp), "empty token rejected");
    expect(!parse_tunnel_request_target("/t/abc/", tok, hp), "empty target rejected");
    expect(!parse_tunnel_request_target("/t/abc/e/!!!bad!!!", tok, hp), "invalid base64url rejected");
    expect(!parse_tunnel_request_target("/t/abc/example.com:443/extra", tok, hp), "extra path rejected");
  }

  // 2. Host:port literal parser.
  {
    std::string host;
    int port = 0;
    expect(parse_tunnel_host_port("Example.COM:443", host, port) && host == "example.com" && port == 443,
           "normal host:port");
    expect(parse_tunnel_host_port("[2606:4700::1]:8443", host, port) && host == "2606:4700::1" && port == 8443,
           "ipv6 host:port");
    expect(!parse_tunnel_host_port("example.com:0", host, port), "port 0 rejected");
    expect(!parse_tunnel_host_port("example.com:70000", host, port), "port >65535 rejected");
    expect(!parse_tunnel_host_port("example.com", host, port), "missing port rejected");
  }

  // 3. RFC 6455 §1.3 Sec-WebSocket-Accept exact test vector & upgrade validation.
  {
    const std::string accept = compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==");
    expect(accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455 Sec-WebSocket-Accept vector");

    Headers ok_hdrs = {
        {"Upgrade", "WebSocket"},
        {"Connection", "keep-alive, Upgrade"},
        {"Sec-WebSocket-Version", "13"},
        {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
        {"Sec-WebSocket-Protocol", "other, wormhole-tunnel-v2"},
    };
    std::string out_accept, out_proto;
    expect(validate_websocket_upgrade(ok_hdrs, out_accept, out_proto) &&
               out_accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" && out_proto == "wormhole-tunnel-v2",
           "valid websocket upgrade with subprotocol");

    Headers missing_ver = ok_hdrs;
    missing_ver[2].second = "12";
    expect(!validate_websocket_upgrade(missing_ver, out_accept, out_proto), "bad ws version rejected");

    Headers bad_key = ok_hdrs;
    bad_key[3].second = "short";
    expect(!validate_websocket_upgrade(bad_key, out_accept, out_proto), "bad ws key rejected");
  }

  // 4. WsFrameDecoder: fragmented binary, interleaved ping, medium (126) frame, close, and protocol errors.
  {
    WsFrameDecoder dec(1024 * 1024);
    const std::uint8_t m1[4] = {0x12, 0x34, 0x56, 0x78};
    std::string stream;
    stream += make_masked_client_frame(0x02, "hello ", m1);  // FIN=0 Binary
    stream += make_masked_client_frame(0x89, "ping!", m1);   // Interleaved Ping
    stream += make_masked_client_frame(0x80, "world", m1);   // FIN=1 Continuation
    const std::string med(300, 'X');
    stream += make_masked_client_frame(0x82, med, m1);       // 16-bit extended length
    std::string close_body;
    close_body.push_back(static_cast<char>(1000 >> 8));
    close_body.push_back(static_cast<char>(1000 & 0xff));
    close_body += "bye";
    stream += make_masked_client_frame(0x88, close_body, m1);

    std::vector<WsEvent> events;
    // Feed byte-by-byte to exercise partial frame reassembly.
    for (char ch : stream) {
      dec.feed(std::string_view(&ch, 1), events);
    }
    expect(!dec.failed(), "valid stream did not fail");
    expect(events.size() == 5, "decoded 5 events");
    expect(events[0].kind == WsEvent::Kind::Data && events[0].payload == "hello ", "first fragment");
    expect(events[1].kind == WsEvent::Kind::Ping && events[1].payload == "ping!", "interleaved ping");
    expect(events[2].kind == WsEvent::Kind::Data && events[2].payload == "world", "continuation fragment");
    expect(events[3].kind == WsEvent::Kind::Data && events[3].payload == med, "300-byte binary frame");
    expect(events[4].kind == WsEvent::Kind::Close && events[4].close_code == 1000 && events[4].payload == "bye",
           "close frame");
  }

  {
    // Unmasked frame -> 1002 protocol error.
    WsFrameDecoder dec;
    std::vector<WsEvent> events;
    const std::string unmasked = encode_ws_frame(WsOpcode::Binary, "nope");
    dec.feed(unmasked, events);
    expect(dec.failed() && events.size() == 1 && events[0].kind == WsEvent::Kind::Error &&
               events[0].close_code == 1002,
           "unmasked client frame rejected");
  }

  {
    // Text frame -> 1003 unsupported data.
    WsFrameDecoder dec;
    std::vector<WsEvent> events;
    const std::uint8_t m[4] = {1, 2, 3, 4};
    dec.feed(make_masked_client_frame(0x81, "text", m), events);
    expect(dec.failed() && events.size() == 1 && events[0].kind == WsEvent::Kind::Error &&
               events[0].close_code == 1003,
           "text frame rejected with 1003");
  }

  {
    // Server close encoding round-trip check.
    const std::string frame = encode_ws_close(1008, "byte limit");
    expect(static_cast<unsigned char>(frame[0]) == 0x88u &&
               static_cast<unsigned char>(frame[1]) == 12u &&
               frame.substr(4) == "byte limit",
           "encode_ws_close format");
  }

  {
    std::string tok;
    expect(parse_mux_request_target("/t/abc/mux", tok) && tok == "abc", "mux path");
    expect(parse_mux_request_target("/t/abc/mux?x=1", tok) && tok == "abc", "mux path ignores query");
    expect(!parse_mux_request_target("/t/abc/example.com:443", tok), "host path is not mux");
    const std::string open = encode_mux_open(7, 443, "Example.COM");
    MuxRecord rec;
    expect(decode_mux_record(open, rec) && rec.type == MuxType::Open && rec.stream_id == 7, "decode open");
    std::string host;
    int port = 0;
    expect(parse_mux_open_payload(rec.payload, host, port) && host == "example.com" && port == 443, "open host lowered");
    expect(!parse_mux_open_payload(std::string("\x00\x00\x00\x01X", 5), host, port), "truncated open rejected");
    const std::string err = encode_mux_open_err(3, 403, "byte limit");
    expect(decode_mux_record(err, rec) && rec.type == MuxType::OpenErr && rec.stream_id == 3, "decode open err");
    int status = 0;
    std::string reason;
    expect(parse_mux_open_err(rec.payload, status, reason) && status == 403 && reason == "byte limit", "open err fields");
    std::uint32_t credit = 0;
    const std::string window = encode_mux_window(9, 1024);
    expect(decode_mux_record(window, rec) && parse_mux_window(rec.payload, credit) && credit == 1024, "window credit");
    std::uint16_t code = 0;
    const std::string reset = encode_mux_reset(4, 1008, "byte limit");
    expect(decode_mux_record(reset, rec) && parse_mux_reset(rec.payload, code, reason) && code == 1008 &&
               reason == "byte limit",
           "reset code");
    expect(!decode_mux_record(std::string("\x01\x00", 2), rec), "short record rejected");
    Headers mux_hdrs = {
        {"Upgrade", "websocket"},
        {"Connection", "Upgrade"},
        {"Sec-WebSocket-Version", "13"},
        {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
        {"Sec-WebSocket-Protocol", "wormhole-tunnel-mux-v1"},
    };
    std::string accept, proto;
    expect(validate_websocket_upgrade(mux_hdrs, accept, proto, k_mux_subprotocol) && proto == k_mux_subprotocol,
           "mux subprotocol required");
    expect(validate_websocket_upgrade(mux_hdrs, accept, proto) && proto.empty(), "mux token is not echoed as v2");
  }

  if (g_failed != 0) {
    std::cerr << g_failed << " tunnel_test checks failed\n";
    return 1;
  }
  std::cout << "tunnel_test: PASS\n";
  return 0;
}
