#pragma once

#include "dashboard_http.hpp"
#include "http_wire.hpp"

#include <string_view>

namespace wormhole::http {

bool api_v1_path(std::string_view path);

HttpResponse handle_api_v1(AuthContext& auth, const Incoming& incoming, std::string_view path, bool head);

}  // namespace wormhole::http
