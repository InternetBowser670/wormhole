#pragma once

#include "proxy/proxy.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>

namespace wormhole::http {

/// Abstract bidirectional byte stream for HTTP/2 client exchanges (e.g. TLS socket or mock).
class H2Stream {
 public:
  virtual ~H2Stream() = default;
  virtual int read_some(char* dest, int cap) = 0;
  virtual bool write_all(std::string_view data) = 0;
};

/// Parameters for a single HTTP/2 client request on stream 1.
struct H2Request {
  std::string method;
  std::string scheme;
  std::string authority;
  std::string path_and_query;
  proxy::Headers headers;
  std::string body;
  std::int64_t max_body = -1;
};

/// RFC 7541 HPACK stateful decoder (static table, dynamic table, and Appendix B Huffman).
class HpackDecoder {
 public:
  explicit HpackDecoder(std::size_t max_allowed_table_size = 65536,
                        std::size_t initial_max_table_size = 4096);

  void set_max_allowed_table_size(std::size_t size);
  std::size_t current_table_size() const { return current_size_; }
  std::size_t max_table_size() const { return current_max_size_; }
  std::size_t dynamic_entry_count() const { return dyn_table_.size(); }

  bool decode_block(std::string_view block, proxy::Headers& out_headers, std::string& out_error);

  static bool decode_huffman(std::string_view encoded, std::string& out, std::string& out_error);

 private:
  struct Entry {
    std::string name;
    std::string value;
    std::size_t size() const { return name.size() + value.size() + 32; }
  };

  bool lookup(std::size_t index, std::string& out_name, std::string* out_value) const;
  void insert_dynamic(std::string name, std::string value);
  void evict_to(std::size_t limit);

  std::size_t max_allowed_table_size_ = 65536;
  std::size_t current_max_size_ = 4096;
  std::size_t current_size_ = 0;
  std::deque<Entry> dyn_table_;
};

/// Encode a canonical HTTP/2 request header list into an RFC 7541 HPACK header block.
std::string hpack_encode_headers(const proxy::Headers& headers);

/// Perform an RFC 9113 HTTP/2 client request/response exchange on stream 1.
proxy::UpstreamReply fetch_h2(H2Stream& stream, const H2Request& req);

}  // namespace wormhole::http
