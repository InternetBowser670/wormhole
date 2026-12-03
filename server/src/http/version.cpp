#include "version.hpp"

#include <string_view>

namespace wormhole::http {

std::string_view server_version() noexcept { return k_version; }

}  // namespace wormhole::http
