#pragma once

#include "proxy/proxy.hpp"

namespace wormhole::http {

proxy::UpstreamReply fetch_upstream(const proxy::UpstreamCall& call);

}  // namespace wormhole::http
