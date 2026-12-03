#include "version.hpp"
#include "version_gen.hpp"

#include <string_view>

namespace wormhole::http {

std::string_view server_version() noexcept { return WORMHOLE_VERSION; }

}  // namespace wormhole::http
