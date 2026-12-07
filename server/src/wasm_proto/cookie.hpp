#pragma once

#include <cstddef>
#include <cstdint>

namespace wormhole::wasm_proto {

struct Jar;

Jar* jar_create(std::uint32_t max_cookies);
void jar_free(Jar* jar);
void jar_clear(Jar* jar);
int jar_set_many(Jar* jar,
                 const std::uint8_t* host,
                 std::uint32_t host_len,
                 const std::uint8_t* path,
                 std::uint32_t path_len,
                 int secure,
                 const std::uint8_t* blob,
                 std::uint32_t blob_len,
                 double now_ms);
int jar_consume_dirty(Jar* jar);
int jar_header(Jar* jar,
               const std::uint8_t* host,
               std::uint32_t host_len,
               const std::uint8_t* path,
               std::uint32_t path_len,
               int secure,
               double now_ms,
               int include_http_only,
               std::uint8_t** out_ptr,
               std::uint32_t* out_len);
int jar_match(Jar* jar,
              const std::uint8_t* host,
              std::uint32_t host_len,
              const std::uint8_t* path,
              std::uint32_t path_len,
              int secure,
              double now_ms,
              int include_http_only,
              std::uint8_t** out_ptr,
              std::uint32_t* out_len);
int jar_dump(Jar* jar, double now_ms, std::uint8_t** out_ptr, std::uint32_t* out_len);
std::uint32_t jar_size(const Jar* jar);
void jar_load(Jar* jar,
              const std::uint8_t* name,
              std::uint32_t name_len,
              const std::uint8_t* value,
              std::uint32_t value_len,
              const std::uint8_t* domain,
              std::uint32_t domain_len,
              const std::uint8_t* path,
              std::uint32_t path_len,
              const std::uint8_t* same_site,
              std::uint32_t same_len,
              std::uint32_t flags,
              double expires_at,
              double creation_time);

}  // namespace wormhole::wasm_proto
