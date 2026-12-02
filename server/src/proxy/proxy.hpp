#pragma once

#include "guard/guard.hpp"
#include "jar/jar.hpp"
#include "meter/meter.hpp"
#include "store/db.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::proxy {

using Headers = std::vector<std::pair<std::string, std::string>>;

struct UpstreamCall {
  std::string method;
  std::string connect_url;
  std::string host_header;
  std::string path_and_query;
  Headers headers;
  std::string body;
  std::int64_t max_body = 0;
};

struct UpstreamReply {
  int status = 0;
  Headers headers;
  std::string body;
  std::int64_t bytes_read = 0;
  bool too_big = false;
  std::string error;
};

using Upstream = std::function<UpstreamReply(const UpstreamCall&)>;

struct Settings {
  std::string public_origin;
  std::vector<std::string> allow;
  std::string fixture_upstream;
  std::int64_t max_body = 256 * 1024;
  int inflight_cap = 16;
};

struct Request {
  std::string method;
  std::string target;
  Headers headers;
  std::string body;
};

struct Response {
  int status = 500;
  std::string content_type = "text/html; charset=utf-8";
  Headers headers;
  std::string body;
};

class Service {
 public:
  Service(store::Db& db, jar::Jar& jar, Settings settings, std::function<void()> persist_jar, guard::Resolver resolver);

  Response handle(const Request& request, const Upstream& fetch);

 private:
  store::Db& db_;
  jar::Jar& jar_;
  Settings settings_;
  meter::Inflight inflight_;
  std::function<void()> persist_jar_;
  guard::Resolver resolver_;
  std::mutex mu_;
};

}  // namespace wormhole::proxy
