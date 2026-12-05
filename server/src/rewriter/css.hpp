#pragma once

#include "url.hpp"

#include <string>
#include <string_view>

namespace wormhole::rewriter {

std::string rewrite_css(std::string_view css, const DocumentBase& base, std::string_view origin,
                        std::string_view token, std::string_view proxy_prefix = "/p",
                        bool encode_target = false);

}  // namespace wormhole::rewriter
