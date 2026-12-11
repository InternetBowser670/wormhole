#include "cookie.hpp"
#include "http_framing.hpp"
#include "ws_frame.hpp"

#include <cstdint>
#include <cstdlib>
#include <vector>

namespace {

template <typename T>
struct Table {
  std::vector<T*> slots;
  std::vector<std::int32_t> free_ids;

  std::int32_t add(T* obj) {
    if (!free_ids.empty()) {
      const std::int32_t index = free_ids.back();
      free_ids.pop_back();
      slots[static_cast<std::size_t>(index)] = obj;
      return index + 1;
    }
    slots.push_back(obj);
    return static_cast<std::int32_t>(slots.size());
  }

  T* get(std::int32_t id) const {
    if (id <= 0) return nullptr;
    const std::size_t index = static_cast<std::size_t>(id - 1);
    if (index >= slots.size()) return nullptr;
    return slots[index];
  }

  T* take(std::int32_t id) {
    T* obj = get(id);
    if (!obj) return nullptr;
    slots[static_cast<std::size_t>(id - 1)] = nullptr;
    free_ids.push_back(id - 1);
    return obj;
  }
};

Table<wormhole::wasm_proto::Jar> g_jars;
Table<wormhole::wasm_proto::Chunked> g_chunked;
Table<wormhole::wasm_proto::WsDecoder> g_ws;

}  // namespace

extern "C" {

void* wh_alloc(std::uint32_t n) { return std::malloc(n == 0 ? 1 : n); }

void wh_free(void* p) {
  if (p) std::free(p);
}

std::int32_t wh_jar_create(std::uint32_t max_cookies) {
  return g_jars.add(wormhole::wasm_proto::jar_create(max_cookies));
}

void wh_jar_free(std::int32_t id) { wormhole::wasm_proto::jar_free(g_jars.take(id)); }

void wh_jar_clear(std::int32_t id) { wormhole::wasm_proto::jar_clear(g_jars.get(id)); }

std::int32_t wh_jar_set_many(std::int32_t id,
                             const std::uint8_t* host,
                             std::uint32_t host_len,
                             const std::uint8_t* path,
                             std::uint32_t path_len,
                             std::int32_t secure,
                             const std::uint8_t* blob,
                             std::uint32_t blob_len,
                             double now_ms) {
  auto* jar = g_jars.get(id);
  if (!jar) return -1;
  return wormhole::wasm_proto::jar_set_many(jar, host, host_len, path, path_len, secure, blob, blob_len, now_ms);
}

std::int32_t wh_jar_consume_dirty(std::int32_t id) {
  return wormhole::wasm_proto::jar_consume_dirty(g_jars.get(id));
}

std::int32_t wh_jar_header(std::int32_t id,
                           const std::uint8_t* host,
                           std::uint32_t host_len,
                           const std::uint8_t* path,
                           std::uint32_t path_len,
                           std::int32_t secure,
                           double now_ms,
                           std::int32_t include_http_only,
                           std::uint32_t* out_ptr,
                           std::uint32_t* out_len) {
  auto* jar = g_jars.get(id);
  if (!jar || !out_ptr || !out_len) return -1;
  std::uint8_t* ptr = nullptr;
  std::uint32_t len = 0;
  const int rc = wormhole::wasm_proto::jar_header(
      jar, host, host_len, path, path_len, secure, now_ms, include_http_only, &ptr, &len);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = len;
  return rc;
}

std::int32_t wh_jar_match(std::int32_t id,
                          const std::uint8_t* host,
                          std::uint32_t host_len,
                          const std::uint8_t* path,
                          std::uint32_t path_len,
                          std::int32_t secure,
                          double now_ms,
                          std::int32_t include_http_only,
                          std::uint32_t* out_ptr,
                          std::uint32_t* out_len) {
  auto* jar = g_jars.get(id);
  if (!jar || !out_ptr || !out_len) return -1;
  std::uint8_t* ptr = nullptr;
  std::uint32_t len = 0;
  const int rc = wormhole::wasm_proto::jar_match(
      jar, host, host_len, path, path_len, secure, now_ms, include_http_only, &ptr, &len);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = len;
  return rc;
}

std::int32_t wh_jar_dump(std::int32_t id, double now_ms, std::uint32_t* out_ptr, std::uint32_t* out_len) {
  auto* jar = g_jars.get(id);
  if (!jar || !out_ptr || !out_len) return -1;
  std::uint8_t* ptr = nullptr;
  std::uint32_t len = 0;
  const int rc = wormhole::wasm_proto::jar_dump(jar, now_ms, &ptr, &len);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = len;
  return rc;
}

std::int32_t wh_jar_size(std::int32_t id) {
  return static_cast<std::int32_t>(wormhole::wasm_proto::jar_size(g_jars.get(id)));
}

void wh_jar_load(std::int32_t id,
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
                 double creation_time) {
  wormhole::wasm_proto::jar_load(g_jars.get(id),
                                 name,
                                 name_len,
                                 value,
                                 value_len,
                                 domain,
                                 domain_len,
                                 path,
                                 path_len,
                                 same_site,
                                 same_len,
                                 flags,
                                 expires_at,
                                 creation_time);
}

std::int32_t wh_chunked_create(std::uint32_t max_bytes) {
  return g_chunked.add(wormhole::wasm_proto::chunked_create(max_bytes));
}

void wh_chunked_free(std::int32_t id) { wormhole::wasm_proto::chunked_free(g_chunked.take(id)); }

void wh_chunked_reset(std::int32_t id) { wormhole::wasm_proto::chunked_reset(g_chunked.get(id)); }

std::int32_t wh_chunked_feed(std::int32_t id, const std::uint8_t* data, std::uint32_t len, std::uint32_t* consumed) {
  return wormhole::wasm_proto::chunked_feed(g_chunked.get(id), data, len, consumed);
}

std::int32_t wh_chunked_eof(std::int32_t id) { return wormhole::wasm_proto::chunked_eof(g_chunked.get(id)); }

void wh_chunked_body(std::int32_t id, std::uint32_t* out_ptr, std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return;
  std::uint8_t* ptr = nullptr;
  std::uint32_t n = 0;
  wormhole::wasm_proto::chunked_body(g_chunked.get(id), &ptr, &n);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = n;
}

void wh_chunked_err(std::int32_t id, std::uint32_t* out_ptr, std::uint32_t* out_len, std::int32_t* kind) {
  if (!out_ptr || !out_len || !kind) return;
  std::uint8_t* ptr = nullptr;
  std::uint32_t n = 0;
  std::int32_t k = 0;
  wormhole::wasm_proto::chunked_err(g_chunked.get(id), &ptr, &n, &k);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = n;
  *kind = k;
}

std::int32_t wh_content_length_status(double length, double available, std::uint32_t max_bytes) {
  return wormhole::wasm_proto::content_length_status(length, available, max_bytes);
}

std::int32_t wh_ws_decoder_create(std::uint32_t max_message) {
  return g_ws.add(wormhole::wasm_proto::ws_decoder_create(max_message));
}

void wh_ws_decoder_free(std::int32_t id) { wormhole::wasm_proto::ws_decoder_free(g_ws.take(id)); }

void wh_ws_decoder_fail(std::int32_t id) { wormhole::wasm_proto::ws_decoder_fail(g_ws.get(id)); }

std::int32_t wh_ws_decoder_plain(std::int32_t id) {
  return wormhole::wasm_proto::ws_decoder_plain(g_ws.get(id));
}

std::int32_t wh_ws_feed(std::int32_t id, const std::uint8_t* data, std::uint32_t len, std::uint32_t* out_ptr, std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return -1;
  std::uint8_t* ptr = nullptr;
  std::uint32_t n = 0;
  const int rc = wormhole::wasm_proto::ws_feed(g_ws.get(id), data, len, &ptr, &n);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = n;
  return rc;
}

std::int32_t wh_ws_encode(std::uint32_t opcode,
                          const std::uint8_t* data,
                          std::uint32_t len,
                          std::int32_t fin,
                          std::int32_t masked,
                          const std::uint8_t* mask,
                          std::uint32_t* out_ptr,
                          std::uint32_t* out_len) {
  if (!out_ptr || !out_len) return -1;
  std::uint8_t* ptr = nullptr;
  std::uint32_t n = 0;
  const int rc = wormhole::wasm_proto::ws_encode(opcode, data, len, fin, masked, mask, &ptr, &n);
  *out_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr));
  *out_len = n;
  return rc;
}

}  // extern "C"
