#pragma once

#include <string>
#include <string_view>

namespace wormhole::rewriter {

std::string rewrite_html(std::string_view html, std::string_view document_url, std::string_view origin,
                         std::string_view token, bool xml, std::string_view proxy_prefix = "/p",
                         bool encode_target = false);

}  // namespace wormhole::rewriter
