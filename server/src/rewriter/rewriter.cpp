#include "rewriter.hpp"

#include "ascii.hpp"
#include "charset.hpp"
#include "css.hpp"
#include "html.hpp"
#include "url.hpp"

namespace wormhole::rewriter {
namespace {

enum class Kind { Html, Xhtml, Css, Other };

Kind classify(std::string_view content_type) {
  const std::string_view media = trim_ws(content_type);
  if (ascii_ieq(media, "text/html")) return Kind::Html;
  if (ascii_ieq(media, "application/xhtml+xml")) return Kind::Xhtml;
  if (ascii_ieq(media, "text/css")) return Kind::Css;
  return Kind::Other;
}

Result rewrite_checked(const Input& in) {
  Result result;
  const Kind kind = classify(in.content_type);
  if (kind == Kind::Other) {
    result.passthrough = true;
    return result;
  }
  const Encoding encoding = parse_encoding(in.charset);
  if (encoding == Encoding::Unsupported) {
    result.passthrough = true;
    return result;
  }
  auto decoded = decode_body(in.body, encoding);
  if (!decoded) {
    result.passthrough = true;
    return result;
  }
  std::string rewritten;
  if (kind == Kind::Css) {
    const DocumentBase base = parse_document_base(in.document_url);
    rewritten = rewrite_css(decoded->utf8, base, in.public_origin, in.browse_token, in.proxy_prefix,
                            in.encode_target);
  } else {
    rewritten = rewrite_html(decoded->utf8, in.document_url, in.public_origin, in.browse_token,
                             kind == Kind::Xhtml, in.proxy_prefix, in.encode_target);
  }
  result.passthrough = false;
  result.body = encode_body(std::move(rewritten), *decoded, kind == Kind::Css ? TextKind::Css : TextKind::Html);
  return result;
}

}  // namespace

Result rewrite(const Input& in) {
  try {
    return rewrite_checked(in);
  } catch (...) {
    Result result;
    result.passthrough = true;
    return result;
  }
}

}  // namespace wormhole::rewriter
