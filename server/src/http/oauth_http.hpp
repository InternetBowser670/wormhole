#pragma once

#include <string>
#include <string_view>

namespace wormhole::http {

struct HttpResult {
  int status = 0;
  std::string body;
  std::string error;
};

// HTTP or HTTPS. HTTPS verifies the peer with the default trust store and the
// distro CA bundles when those files exist. The proxy upstream client stays HTTP-only.
HttpResult http_request(std::string_view url, std::string_view method, std::string_view content_type,
                        std::string_view body, std::string_view authorization = {});

}  // namespace wormhole::http
