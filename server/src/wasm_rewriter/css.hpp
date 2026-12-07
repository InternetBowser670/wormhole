#pragma once
#include "url.hpp"

#include <string>
#include <string_view>

namespace wormhole::wasm_rewriter {

std::string rewrite_css(std::string_view css, const DocumentBase& base,
                        std::string_view proxy_base, std::string_view proxy_prefix,
                        std::string_view token, bool encode_target);

std::string rewrite_css(std::string_view css, const DocumentBase& base, const ProxyHead& head);

}  // namespace wormhole::wasm_rewriter
