#pragma once

#include "guard/guard.hpp"

#include <string>
#include <string_view>

namespace wormhole::http {

struct DomainVerifyConfig {
  // Optional test fixture file mapping "<record_name> <txt_value>" lines (skips live DNS queries).
  std::string verify_dns_file;
  // Optional test fixture origin "http://127.0.0.1:PORT" for HTTP challenge fetches.
  std::string verify_http_origin;
};

struct DomainVerifyResult {
  bool ok = false;
  std::string method_used;  // "dns" or "http"
  std::string detail;
};

// Verifies ownership of `host_port` via DNS TXT (_wormhole-verify.<bare_host>) and/or
// HTTP challenge (<scheme>://<host_port>/.well-known/wormhole-verify.txt).
// `method` is "auto" (try DNS then HTTP), "dns", or "http".
DomainVerifyResult verify_custom_domain_ownership(std::string_view scheme, std::string_view host_port,
                                                  std::string_view verify_token, std::string_view method,
                                                  const DomainVerifyConfig& config,
                                                  const guard::Resolver& resolver);

}  // namespace wormhole::http
