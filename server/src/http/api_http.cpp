#include "api_http.hpp"
#include "x402_facilitator.hpp"

#include "proxy/custom_domain.hpp"
#include "rewriter/charset.hpp"
#include "session/session.hpp"
#include "x402/store_ledger.hpp"
#include "x402/x402.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

HttpResponse make_json(int status, std::string body, bool head, proxy::Headers extra = {}) {
  extra.emplace_back("Cache-Control", "no-store");
  HttpResponse res;
  res.status = status;
  res.content_type = "application/json; charset=utf-8";
  res.headers = std::move(extra);
  res.body = std::move(body);
  res.head_only = head;
  return res;
}

constexpr std::string_view k_api_docs_url = "https://wormhole.internetbowser.com/docs/api";

HttpResponse make_json_error(int status, std::string_view error, std::string_view code,
                             std::string_view message, std::string_view hint, bool head,
                             proxy::Headers extra = {}) {
  std::string body = "{\"error\":";
  body += js_quote(error);
  body += ",\"code\":";
  body += js_quote(code);
  body += ",\"message\":";
  body += js_quote(message);
  body += ",\"hint\":";
  body += js_quote(hint);
  body += ",\"status\":";
  body += std::to_string(status);
  body += ",\"docs\":";
  body += js_quote(k_api_docs_url);
  body += "}\n";
  return make_json(status, std::move(body), head, std::move(extra));
}

std::string_view trim_ows(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r' || text.front() == '\n')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n')) {
    text.remove_suffix(1);
  }
  return text;
}

bool ascii_istarts_with(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) return false;
  return ascii_iequal(text.substr(0, prefix.size()), prefix);
}

std::string extract_secret(const proxy::Headers& headers) {
  for (const auto& header : headers) {
    if (ascii_iequal(header.first, "authorization")) {
      const std::string_view val = trim_ows(header.second);
      if (ascii_istarts_with(val, "bearer ")) {
        const std::string_view token = trim_ows(val.substr(7));
        if (!token.empty()) return std::string(token);
      }
    }
  }
  for (const auto& header : headers) {
    if (ascii_iequal(header.first, "x-wormhole-secret")) {
      const std::string_view token = trim_ows(header.second);
      if (!token.empty()) return std::string(token);
    }
  }
  return {};
}

std::string extract_cookie(const proxy::Headers& headers, std::string_view name) {
  const std::string raw = header_value(headers, "cookie");
  std::size_t i = 0;
  while (i < raw.size()) {
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == ';')) ++i;
    if (i >= raw.size()) break;
    const auto eq = raw.find('=', i);
    const auto semi = raw.find(';', i);
    if (eq == std::string::npos || (semi != std::string::npos && semi < eq)) {
      i = semi == std::string::npos ? raw.size() : semi + 1;
      continue;
    }
    std::string_view key(raw.data() + i, eq - i);
    while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.remove_suffix(1);
    const std::size_t value_end = semi == std::string::npos ? raw.size() : semi;
    if (key == name) return raw.substr(eq + 1, value_end - (eq + 1));
    i = value_end == raw.size() ? raw.size() : value_end + 1;
  }
  return {};
}

std::string effective_origin_for(const AuthContext& auth, const Incoming& incoming) {
  return incoming.effective_origin.empty() ? auth.public_origin : incoming.effective_origin;
}

std::string effective_dashboard_origin_for(const AuthContext& auth, const Incoming& incoming) {
  if (auth.dashboard_origin_explicit) return auth.dashboard_origin;
  const std::string pub = effective_origin_for(auth, incoming);
  if (pub == auth.public_origin) return auth.dashboard_origin;
  return derive_dashboard_origin(pub);
}

bool browser_origin_allowed(const AuthContext& auth, const Incoming& incoming, std::string_view req_origin) {
  if (req_origin.empty()) return false;
  const std::string dash = effective_dashboard_origin_for(auth, incoming);
  const std::string pub = effective_origin_for(auth, incoming);
  if (!dash.empty() && req_origin == dash) return true;
  if (!pub.empty() && req_origin == pub) return true;
  return false;
}

void append_topup_cors_headers(const AuthContext& auth, const Incoming& incoming, proxy::Headers& out) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (browser_origin_allowed(auth, incoming, req_origin)) {
    out.emplace_back("Access-Control-Allow-Origin", req_origin);
    out.emplace_back("Access-Control-Allow-Credentials", "true");
    out.emplace_back("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE");
    out.emplace_back("Vary", "Origin");
  }
}

struct Json {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;
  std::vector<Json> array;
  std::vector<std::pair<std::string, Json>> object;

  const Json* find(std::string_view key) const {
    const Json* found = nullptr;
    for (const auto& item : object) {
      if (item.first == key) found = &item.second;
    }
    return found;
  }
};

class JsonParser {
 public:
  explicit JsonParser(std::string_view input) : in_(input) {}

  bool parse(Json& out) {
    skip_ws();
    if (!parse_value(out, 0)) return false;
    skip_ws();
    return pos_ == in_.size();
  }

 private:
  static constexpr int k_max_depth = 16;

  void skip_ws() {
    while (pos_ < in_.size()) {
      const char ch = in_[pos_];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static int hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  }

  static void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7F) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4 > in_.size()) return false;
    std::uint32_t val = 0;
    for (int i = 0; i < 4; ++i) {
      const int d = hex_digit(in_[pos_++]);
      if (d < 0) return false;
      val = (val << 4) | static_cast<std::uint32_t>(d);
    }
    out = val;
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= in_.size() || in_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < in_.size()) {
      const unsigned char ch = static_cast<unsigned char>(in_[pos_++]);
      if (ch == '"') return true;
      if (ch < 0x20) return false;
      if (ch != '\\') {
        out.push_back(static_cast<char>(ch));
        continue;
      }
      if (pos_ >= in_.size()) return false;
      const char esc = in_[pos_++];
      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          std::uint32_t code = 0;
          if (!parse_hex4(code)) return false;
          if (code >= 0xD800 && code <= 0xDBFF) {
            if (pos_ + 2 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') return false;
            pos_ += 2;
            std::uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00 || low > 0xDFFF) return false;
            code = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
          } else if (code >= 0xDC00 && code <= 0xDFFF) {
            return false;
          }
          append_utf8(out, code);
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool parse_number(std::string& out) {
    const std::size_t start = pos_;
    if (pos_ < in_.size() && in_[pos_] == '-') ++pos_;
    if (pos_ >= in_.size()) return false;
    if (in_[pos_] == '0') {
      ++pos_;
    } else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    } else {
      return false;
    }
    if (pos_ < in_.size() && in_[pos_] == '.') {
      ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    if (pos_ < in_.size() && (in_[pos_] == 'e' || in_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < in_.size() && (in_[pos_] == '+' || in_[pos_] == '-')) ++pos_;
      if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return false;
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    }
    out.assign(in_.substr(start, pos_ - start));
    return true;
  }

  bool parse_value(Json& out, int depth) {
    if (depth > k_max_depth) return false;
    skip_ws();
    if (pos_ >= in_.size()) return false;
    const char ch = in_[pos_];
    if (ch == '{') {
      out = Json{};
      out.type = Json::Type::Object;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == '}') {
        ++pos_;
        return true;
      }
      for (;;) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return false;
        skip_ws();
        if (pos_ >= in_.size() || in_[pos_] != ':') return false;
        ++pos_;
        Json val;
        if (!parse_value(val, depth + 1)) return false;
        out.object.emplace_back(std::move(key), std::move(val));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == '}') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '[') {
      out = Json{};
      out.type = Json::Type::Array;
      ++pos_;
      skip_ws();
      if (pos_ < in_.size() && in_[pos_] == ']') {
        ++pos_;
        return true;
      }
      for (;;) {
        Json elem;
        if (!parse_value(elem, depth + 1)) return false;
        out.array.push_back(std::move(elem));
        skip_ws();
        if (pos_ >= in_.size()) return false;
        if (in_[pos_] == ']') {
          ++pos_;
          return true;
        }
        if (in_[pos_] != ',') return false;
        ++pos_;
      }
    }
    if (ch == '"') {
      out = Json{};
      out.type = Json::Type::String;
      return parse_string(out.text);
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
      out = Json{};
      out.type = Json::Type::Number;
      return parse_number(out.text);
    }
    if (in_.substr(pos_, 4) == "true") {
      pos_ += 4;
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = true;
      return true;
    }
    if (in_.substr(pos_, 5) == "false") {
      pos_ += 5;
      out = Json{};
      out.type = Json::Type::Bool;
      out.boolean = false;
      return true;
    }
    if (in_.substr(pos_, 4) == "null") {
      pos_ += 4;
      out = Json{};
      out.type = Json::Type::Null;
      return true;
    }
    return false;
  }

  std::string_view in_;
  std::size_t pos_ = 0;
};

bool parse_json_nonneg_int64(const Json& node, std::int64_t& out) {
  if (node.type != Json::Type::Number || node.text.empty()) return false;
  if (node.text.find_first_of("-.eE") != std::string::npos) return false;
  return parse_i64(node.text, out);
}

std::string_view json_text(const Json& node, std::string_view key) {
  const Json* value = node.find(key);
  return value && value->type == Json::Type::String ? std::string_view(value->text) : std::string_view{};
}

struct FeedbackReceipt {
  int status;
  std::string text;
};

FeedbackReceipt submit_feedback(AuthContext& auth, const Incoming& incoming, const Json& fields,
                                std::string_view source) {
  const auto category = json_text(fields, "category");
  const auto title = trim_ows(json_text(fields, "title"));
  const auto message = trim_ows(json_text(fields, "message"));
  const auto email = trim_ows(json_text(fields, "email"));
  const Json* email_field = fields.find("email");
  if (fields.type != Json::Type::Object || (email_field && email_field->type != Json::Type::String)) {
    return {400, "Provide feedback as an object with string fields."};
  }
  if (category != "bug" && category != "idea" && category != "other") {
    return {400, "Choose bug, idea, or other."};
  }
  if (title.empty() || title.size() > 160 || title.find_first_of("\r\n\t") != std::string_view::npos ||
      message.empty() || message.size() > 8000 ||
      title.find('\0') != std::string_view::npos || message.find('\0') != std::string_view::npos) {
    return {400, "Enter a single-line title up to 160 bytes and a message up to 8,000 bytes."};
  }
  if (!email.empty()) {
    const auto at = email.find('@');
    if (email.size() > 254 || at == 0 || at == std::string_view::npos || at + 1 == email.size() ||
        email.find('@', at + 1) != std::string_view::npos || email.find_first_of(" \t\r\n") != std::string_view::npos ||
        email.find('\0') != std::string_view::npos) {
      return {400, "Enter a valid email address or leave it blank."};
    }
  }
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const store::Feedback report{"fb_" + session::random_hex(16), std::string(category), std::string(title),
                               std::string(message), std::string(email), std::string(source), {}, {},
                               std::chrono::duration_cast<std::chrono::milliseconds>(now).count()};
  try {
    std::lock_guard lock(auth.db_mutex);
    if (!auth.db->submit_feedback(report, incoming.client_ip)) {
      return {429, "Too many submissions. Try again in a few minutes."};
    }
  } catch (const std::exception&) {
    return {503, "Feedback storage is temporarily unavailable. Try again."};
  }
  return {201, report.id};
}

constexpr std::string_view k_feedback_tool = R"json({"tools":[{
  "name":"submit_feedback",
  "description":"Send a Wormhole bug report, idea, or other feedback. Include an email only if the user wants a reply.",
  "inputSchema":{"type":"object","required":["category","title","message"],"properties":{
    "category":{"type":"string","enum":["bug","idea","other"]},
    "title":{"type":"string","maxLength":160,"description":"Single line, at most 160 UTF-8 bytes."},
    "message":{"type":"string","maxLength":8000,"description":"At most 8,000 UTF-8 bytes."},
    "email":{"type":"string","maxLength":254}
  }},
  "annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":true}
}]})json";

constexpr std::string_view k_mcp_version = "2025-11-25";

bool supported_mcp_version(std::string_view version) {
  return version == k_mcp_version || version == "2025-06-18" || version == "2025-03-26";
}

HttpResponse mcp_error(int status, std::string_view id, int code, std::string_view message) {
  return make_json(status, "{\"jsonrpc\":\"2.0\",\"id\":" + std::string(id) +
                           ",\"error\":{\"code\":" + std::to_string(code) +
                           ",\"message\":" + js_quote(message) + "}}\n", false);
}

HttpResponse handle_feedback_mcp(AuthContext& auth, const Incoming& incoming, const Json& request) {
  const Json* id = request.find("id");
  const auto method = json_text(request, "method");
  if (request.type != Json::Type::Object || json_text(request, "jsonrpc") != "2.0" || method.empty() ||
      (id && id->type != Json::Type::Number && id->type != Json::Type::String)) {
    return mcp_error(400, "null", -32600, "Invalid request");
  }
  if (!id) return make_json(202, "", false);
  const auto reply_id = id->type == Json::Type::String ? js_quote(id->text) : id->text;
  const auto result = [&](std::string payload) {
    return make_json(200, "{\"jsonrpc\":\"2.0\",\"id\":" + reply_id +
                          ",\"result\":" + payload + "}\n", false);
  };
  const Json* params = request.find("params");
  if (method == "initialize") {
    if (!params || json_text(*params, "protocolVersion").empty()) {
      return mcp_error(200, reply_id, -32602, "Missing protocol version");
    }
    const auto requested = json_text(*params, "protocolVersion");
    const auto version = supported_mcp_version(requested) ? requested : k_mcp_version;
    return result("{\"protocolVersion\":" + js_quote(version) +
                  ",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"wormhole-feedback\",\"version\":" +
                  js_quote(server_version()) + "}}");
  }
  if (method == "ping") return result("{}");
  if (method == "tools/list") return result(std::string(k_feedback_tool));
  if (method != "tools/call") return mcp_error(200, reply_id, -32601, "Method not found");
  if (!params || json_text(*params, "name") != "submit_feedback") {
    return mcp_error(200, reply_id, -32602, "Unknown feedback tool");
  }
  const Json* fields = params->find("arguments");
  if (!fields) return mcp_error(200, reply_id, -32602, "Missing feedback arguments");
  const auto receipt = submit_feedback(auth, incoming, *fields, "mcp");
  const bool ok = receipt.status == 201;
  return result("{\"content\":[{\"type\":\"text\",\"text\":" +
                js_quote(ok ? "Feedback submitted. Reference: " + receipt.text : receipt.text) +
                "}],\"isError\":" + (ok ? "false}" : "true}"));
}

HttpResponse handle_feedback_api(AuthContext& auth, const Incoming& incoming, bool mcp, bool head) {
  const std::string origin = header_value(incoming.headers, "origin");
  proxy::Headers headers{{"Vary", "Origin"}};
  if (!origin.empty() && !browser_origin_allowed(auth, incoming, origin)) {
    return make_json_error(403, "Forbidden origin", "ORIGIN_NOT_ALLOWED",
                           "This origin cannot submit feedback.", "", head);
  }
  if (!mcp && !origin.empty()) headers.emplace_back("Access-Control-Allow-Origin", origin);
  if (!mcp && incoming.method == "OPTIONS") {
    headers.emplace_back("Access-Control-Allow-Methods", "POST, OPTIONS");
    headers.emplace_back("Access-Control-Allow-Headers", "Content-Type");
    return make_json(204, "", true, std::move(headers));
  }
  if (incoming.method != "POST") {
    headers.emplace_back("Allow", mcp ? "POST" : "POST, OPTIONS");
    return make_json_error(405, "Method not allowed", "METHOD_NOT_ALLOWED",
                           "Send feedback using POST.", "", head, std::move(headers));
  }
  const auto protocol = header_value(incoming.headers, "mcp-protocol-version");
  if (mcp && !protocol.empty() && !supported_mcp_version(protocol)) {
    return mcp_error(400, "null", -32600, "Unsupported MCP protocol version");
  }
  if (incoming.body.size() > 64 * 1024) {
    return make_json_error(413, "Feedback body too large", "BODY_TOO_LARGE",
                           "Send at most 64 KiB of JSON.", "", head, std::move(headers));
  }
  const auto content_type = header_value(incoming.headers, "content-type");
  if (!ascii_iequal(trim_ows(std::string_view(content_type).substr(0, content_type.find(';'))), "application/json")) {
    return make_json_error(415, "Expected JSON", "UNSUPPORTED_MEDIA_TYPE",
                           "Use Content-Type: application/json.", "", head, std::move(headers));
  }
  Json fields;
  if (!rewriter::decode_body(incoming.body, rewriter::Encoding::Utf8) || !JsonParser(incoming.body).parse(fields)) {
    if (mcp) return mcp_error(400, "null", -32700, "Invalid JSON");
    return make_json_error(400, "Invalid JSON", "INVALID_JSON_BODY",
                           "Send a UTF-8 JSON object.", "", head, std::move(headers));
  }
  if (mcp) return handle_feedback_mcp(auth, incoming, fields);
  const auto receipt = submit_feedback(auth, incoming, fields, "api");
  if (receipt.status == 201) {
    return make_json(201, "{\"id\":" + js_quote(receipt.text) + "}\n", head, std::move(headers));
  }
  if (receipt.status == 429) headers.emplace_back("Retry-After", "600");
  const char* code = receipt.status == 429 ? "FEEDBACK_RATE_LIMIT" :
                     receipt.status == 503 ? "FEEDBACK_UNAVAILABLE" : "INVALID_FEEDBACK";
  return make_json_error(receipt.status, receipt.text,
                         code, receipt.text, "See the feedback request fields at /docs/feedback.",
                         head, std::move(headers));
}

HttpResponse handle_create_user(AuthContext& auth, const store::EmbedderIdentity& embedder,
                                const Incoming& incoming, bool head) {
  std::int64_t remaining_bytes = 1048576;  // 1 MiB default
  const std::string_view trimmed = trim_ows(incoming.body);
  if (!trimmed.empty()) {
    Json root;
    JsonParser parser(trimmed);
    if (!parser.parse(root) || root.type != Json::Type::Object) {
      return make_json_error(
          400, "request body must be a JSON object", "INVALID_JSON_BODY",
          "Request body must be a valid JSON object.",
          "Send Content-Type: application/json with an object such as {\"remainingBytes\": 1048576}, or an empty body to use the 1 MiB default.",
          head);
    }
    if (const Json* rem = root.find("remainingBytes")) {
      if (!parse_json_nonneg_int64(*rem, remaining_bytes)) {
        return make_json_error(
            400, "remainingBytes must be a non-negative integer", "INVALID_REMAINING_BYTES",
            "Field remainingBytes must be a non-negative integer.",
            "Pass a non-negative integer byte cap such as {\"remainingBytes\": 1048576}.",
            head);
      }
    }
  }

  const std::string user_id = session::generate_user_id();
  bool created = false;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    created = auth.db->create_user(user_id, embedder.subject, remaining_bytes);
  }
  if (!created) {
    return make_json_error(
        500, "could not create user", "INTERNAL_ERROR",
        "The server could not persist the new end user.",
        "Retry the request or check /status if the failure persists.",
        head);
  }

  std::string body = "{\"id\":";
  body += js_quote(user_id);
  body += ",\"embedderId\":";
  body += js_quote(embedder.subject);
  body += ",\"remainingBytes\":";
  body += std::to_string(remaining_bytes);
  body += ",\"consumedBytes\":0}\n";
  return make_json(201, std::move(body), head);
}

HttpResponse handle_create_session(AuthContext& auth, const store::EmbedderIdentity& embedder,
                                   const Incoming& incoming, bool head) {
  const std::string_view trimmed = trim_ows(incoming.body);
  if (trimmed.empty()) {
    return make_json_error(
        400, "request body must be a JSON object", "INVALID_JSON_BODY",
        "Request body must be a non-empty JSON object containing userId.",
        "Send {\"userId\": \"usr_...\", \"ttlSeconds\": 3600} with Content-Type: application/json.",
        head);
  }
  Json root;
  JsonParser parser(trimmed);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    return make_json_error(
        400, "request body must be a JSON object", "INVALID_JSON_BODY",
        "Request body must be a valid JSON object.",
        "Send {\"userId\": \"usr_...\", \"ttlSeconds\": 3600} with Content-Type: application/json.",
        head);
  }
  const Json* user_field = root.find("userId");
  if (user_field == nullptr || user_field->type != Json::Type::String || user_field->text.empty()) {
    return make_json_error(
        400, "userId must be a non-empty string", "INVALID_USER_ID",
        "Field userId must be a non-empty string.",
        "Create an end user via POST /v1/users first and supply the returned id as userId.",
        head);
  }
  std::int64_t ttl_seconds = 3600;
  if (const Json* ttl_field = root.find("ttlSeconds")) {
    if (!parse_json_nonneg_int64(*ttl_field, ttl_seconds) || ttl_seconds < 60 || ttl_seconds > 86400) {
      return make_json_error(
          400, "ttlSeconds must be an integer between 60 and 86400", "INVALID_TTL_SECONDS",
          "Field ttlSeconds must be an integer between 60 and 86400 seconds.",
          "Omit ttlSeconds to use the 3600s default, or choose an integer in [60, 86400].",
          head);
    }
  }

  bool has_requested_host = false;
  std::string requested_host;
  if (const Json* host_field = root.find("host")) {
    if (host_field->type != Json::Type::String) {
      return make_json_error(
          400, "host must be a non-empty string", "INVALID_HOST",
          "Field host must be a non-empty custom-domain hostname string.",
          "Omit host to use your default verified custom domain (or primary origin), or pass a verified hostname such as \"browse.mirror2.org\".",
          head);
    }
    const std::string_view trimmed_host = trim_ows(host_field->text);
    if (trimmed_host.empty()) {
      return make_json_error(
          400, "host must be a non-empty string", "INVALID_HOST",
          "Field host must be a non-empty custom-domain hostname string.",
          "Omit host to use your default verified custom domain (or primary origin), or pass a verified hostname such as \"browse.mirror2.org\".",
          head);
    }
    std::string host_err;
    if (!proxy::validate_custom_domain_host(trimmed_host, "", requested_host, host_err)) {
      return make_json_error(
          400, host_err, "INVALID_HOST", host_err,
          "Pass a valid verified custom-domain hostname such as \"browse.mirror2.org\".",
          head);
    }
    has_requested_host = true;
  }

  std::string raw_token;
  std::chrono::system_clock::time_point expiry{};
  store::CustomDomain selected_domain;
  {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    const std::optional<store::UserAccount> user = auth.db->get_user(user_field->text);
    if (!user || user->embedder_id != embedder.subject) {
      return make_json_error(
          404, "user not found", "USER_NOT_FOUND",
          "No end user with the supplied userId exists under this embedder account.",
          "Create an end user with POST /v1/users using this embedder secret and pass the returned id as userId.",
          head);
    }
    if (has_requested_host) {
      const auto found_dom = auth.db->get_embedder_custom_domain(embedder.subject, requested_host);
      if (!found_dom || !found_dom->configured()) {
        return make_json_error(
            404, "custom domain not found", "CUSTOM_DOMAIN_NOT_FOUND",
            "No custom domain matching the supplied host is configured on this embedder account.",
            "Add and verify the subdomain in /dashboard before minting sessions for it.",
            head);
      }
      if (!found_dom->verified) {
        return make_json_error(
            400, "custom domain not verified", "CUSTOM_DOMAIN_UNVERIFIED",
            "The supplied custom domain has not completed ownership verification yet.",
            "Complete DNS TXT or HTTP challenge verification in /dashboard before minting sessions for this host.",
            head);
      }
      selected_domain = *found_dom;
    } else {
      const auto def_dom = auth.db->get_default_embedder_custom_domain(embedder.subject);
      if (def_dom && def_dom->is_default && def_dom->active()) {
        selected_domain = *def_dom;
      }
    }
    raw_token = session::generate_browse_token();
    const auto now = std::chrono::system_clock::now();
    expiry = now + std::chrono::seconds(ttl_seconds);
    const std::string bound_host = selected_domain.active() ? selected_domain.host : std::string{};
    auth.db->insert_session(raw_token, embedder.subject, user->id, expiry, true, now, bound_host);
  }

  const std::string expires_at = session::format_iso8601_utc(expiry);
  const std::string& origin = incoming.effective_origin.empty() ? auth.public_origin : incoming.effective_origin;
  std::string public_base = origin;
  bool encode_targets = false;
  if (selected_domain.active()) {
    public_base = selected_domain.public_base();
    encode_targets = selected_domain.encode_targets;
  }
  const std::string iframe_url = session::build_iframe_url(public_base, raw_token, encode_targets);
  std::string ws_base = public_base;
  if (ws_base.rfind("https://", 0) == 0) {
    ws_base.replace(0, 8, "wss://");
  } else if (ws_base.rfind("http://", 0) == 0) {
    ws_base.replace(0, 7, "ws://");
  }
  const std::string tunnel_url = ws_base + "/t/" + raw_token;

  std::string body = "{\"token\":";
  body += js_quote(raw_token);
  body += ",\"userId\":";
  body += js_quote(user_field->text);
  body += ",\"expiresAt\":";
  body += js_quote(expires_at);
  body += ",\"expiresIn\":";
  body += std::to_string(ttl_seconds);
  body += ",\"iframeUrl\":";
  body += js_quote(iframe_url);
  body += ",\"tunnelUrl\":";
  body += js_quote(tunnel_url);
  body += "}\n";
  return make_json(201, std::move(body), head);
}

HttpResponse handle_topup_options(const AuthContext& auth, const Incoming& incoming) {
  const std::string req_origin = header_value(incoming.headers, "origin");
  if (!browser_origin_allowed(auth, incoming, req_origin)) {
    return make_json_error(403, "origin not allowed", "ORIGIN_NOT_ALLOWED",
                           "The request Origin is not allowed to call POST /v1/topup.",
                           "Send requests from the configured dashboard origin or primary API origin.", false);
  }
  proxy::Headers extra;
  append_topup_cors_headers(auth, incoming, extra);
  extra.emplace_back("Access-Control-Allow-Methods", "POST, OPTIONS");
  extra.emplace_back("Access-Control-Allow-Headers",
                     "Content-Type, Accept, Authorization, X-Wormhole-Secret, X-CSRF-Token, PAYMENT-SIGNATURE");
  extra.emplace_back("Access-Control-Max-Age", "600");
  HttpResponse res;
  res.status = 204;
  res.content_type = "text/plain; charset=utf-8";
  res.headers = std::move(extra);
  res.head_only = true;
  return res;
}

HttpResponse handle_topup(AuthContext& auth, const store::EmbedderIdentity& embedder, const Incoming& incoming,
                          bool head) {
  proxy::Headers cors;
  append_topup_cors_headers(auth, incoming, cors);

  std::string plan = "operator";
  std::uint64_t overage_gb = 1;
  const std::string_view trimmed = trim_ows(incoming.body);
  if (!trimmed.empty()) {
    Json root;
    JsonParser parser(trimmed);
    if (!parser.parse(root) || root.type != Json::Type::Object) {
      return make_json_error(400, "request body must be a JSON object", "INVALID_JSON_BODY",
                             "Request body for POST /v1/topup must be a JSON object or empty.",
                             "Send {} for the default $12 / 200 GB operator invoice, or {\"plan\":\"overage\",\"gigabytes\":1}.",
                             head, std::move(cors));
    }
    if (const Json* p = root.find("plan")) {
      if (p->type != Json::Type::String || (p->text != "operator" && p->text != "overage")) {
        return make_json_error(400, "plan must be 'operator' or 'overage'", "INVALID_PLAN",
                               "Field plan must be 'operator' or 'overage'.",
                               "Use plan='operator' ($12 / 200 GB) or plan='overage' ($0.03 / GB).",
                               head, std::move(cors));
      }
      plan = p->text;
    }
    if (const Json* gb = root.find("gigabytes")) {
      std::int64_t parsed_gb = 0;
      if (!parse_json_nonneg_int64(*gb, parsed_gb) || parsed_gb < 1 || parsed_gb > 10000) {
        return make_json_error(400, "gigabytes must be an integer between 1 and 10000", "INVALID_GIGABYTES",
                               "Field gigabytes must be an integer in 1..10000.",
                               "Pass an integer gigabytes count for overage top-ups.",
                               head, std::move(cors));
      }
      overage_gb = static_cast<std::uint64_t>(parsed_gb);
    }
  }

  const std::string origin = effective_origin_for(auth, incoming);
  const std::string resource_url = origin + "/v1/topup";
  x402::PaymentRequired quote_doc;
  std::string quote_err;
  if (!x402::build_quote(auth.billing, resource_url, plan, overage_gb, quote_doc, quote_err)) {
    return make_json_error(500, "billing quote configuration error", "BILLING_CONFIG_ERROR", quote_err,
                           "Check the server's x402 billing configuration.", head, std::move(cors));
  }
  const std::string payment_required_header = x402::encode_payment_required_header(quote_doc);

  const std::string sig_header = header_value(incoming.headers, "payment-signature");
  if (trim_ows(sig_header).empty()) {
    proxy::Headers extra = cors;
    extra.emplace_back("PAYMENT-REQUIRED", payment_required_header);
    return make_json_error(
        402, "payment required", "PAYMENT_REQUIRED",
        "Sign the quoted exact-scheme payment from the PAYMENT-REQUIRED header and retry with PAYMENT-SIGNATURE.",
        "Decode base64 PAYMENT-REQUIRED, sign the EIP-712 TransferWithAuthorization, and retry POST /v1/topup with PAYMENT-SIGNATURE.",
        head, std::move(extra));
  }

  std::unique_ptr<x402::Facilitator> facilitator;
  if (auth.billing.facilitator_url.empty()) {
    facilitator = std::make_unique<x402::InProcessDevFacilitator>(auth.billing.dev_force_settle_fail);
  } else {
    facilitator =
        std::make_unique<RemoteFacilitator>(auth.billing.facilitator_url, auth.billing.facilitator_auth_header);
  }

  x402::StoreNonceLedger ledger(*auth.db, &auth.db_mutex);
  const std::int64_t now_sec =
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  const x402::TopupResult result =
      x402::process_topup(embedder.subject, sig_header, quote_doc.accepts[0], now_sec, *facilitator, ledger);

  if (result.http_status == 400) {
    return make_json_error(
        400, "malformed payment signature", x402::verify_error_code(result.code), result.message,
        "Send a valid base64-encoded x402 v2 PaymentPayload JSON in the PAYMENT-SIGNATURE header.",
        head, std::move(cors));
  }
  if (result.http_status == 404) {
    return make_json_error(404, "embedder not found", x402::verify_error_code(result.code), result.message,
                           "Sign in to create an embedder account before topping up.", head, std::move(cors));
  }
  if (result.http_status != 200) {
    proxy::Headers extra = cors;
    extra.emplace_back("PAYMENT-REQUIRED", payment_required_header);
    return make_json_error(
        402, "payment rejected", x402::verify_error_code(result.code), result.message,
        "Verify the signature, amount, payee, network, asset, validity window, and unique nonce, then retry.",
        head, std::move(extra));
  }

  proxy::Headers extra = cors;
  extra.emplace_back("PAYMENT-RESPONSE", x402::encode_payment_response_header(result.payment_response));
  std::string body = "{\"success\":true,\"creditedBytes\":";
  body += std::to_string(result.credited_bytes);
  body += ",\"balance\":";
  body += std::to_string(result.new_balance);
  body += ",\"amount\":";
  body += js_quote(quote_doc.accepts[0].amount);
  body += ",\"bytesPerUnit\":";
  body += std::to_string(quote_doc.accepts[0].bytes_per_unit);
  body += ",\"plan\":";
  body += js_quote(quote_doc.accepts[0].plan);
  body += ",\"network\":";
  body += js_quote(result.payment_response.network);
  body += ",\"asset\":";
  body += js_quote(quote_doc.accepts[0].asset);
  body += ",\"payTo\":";
  body += js_quote(quote_doc.accepts[0].pay_to);
  body += ",\"payer\":";
  body += js_quote(result.payment_response.payer);
  body += ",\"transaction\":";
  body += js_quote(result.payment_response.transaction);
  body += "}\n";
  return make_json(200, std::move(body), head, std::move(extra));
}

}  // namespace

bool api_v1_path(std::string_view path) {
  return path == "/v1" || path.rfind("/v1/", 0) == 0;
}

HttpResponse handle_api_v1(AuthContext& auth, const Incoming& incoming, std::string_view path, bool head) {
  if (path == "/v1/feedback" || path == "/v1/feedback/mcp") {
    return handle_feedback_api(auth, incoming, path == "/v1/feedback/mcp", head);
  }
  const bool is_users = path == "/v1/users";
  const bool is_sessions = path == "/v1/sessions";
  const bool is_topup = path == "/v1/topup";
  if (!is_users && !is_sessions && !is_topup) {
    return make_json_error(
        404, "not found", "ENDPOINT_NOT_FOUND",
        "No Wormhole v1 API endpoint exists at this path.",
        "See https://wormhole.internetbowser.com/openapi.json for the v1 endpoint catalog.",
        head);
  }

  if (is_topup) {
    if (!auth.billing.enabled) {
      return make_json_error(
          404, "not found", "TOPUP_UNMOUNTED",
          "POST /v1/topup is disabled on this server.",
          "Configure WORMHOLE_X402_FACILITATOR_URL (--x402-facilitator-url) for live settlement, or pass --topup on local/dev servers.",
          head);
    }
    if (incoming.method == "OPTIONS") {
      return handle_topup_options(auth, incoming);
    }
  }

  if (incoming.method != "POST") {
    proxy::Headers extra;
    extra.emplace_back("Allow", is_topup ? "POST, OPTIONS" : "POST");
    if (is_topup) append_topup_cors_headers(auth, incoming, extra);
    return make_json_error(
        405, "method not allowed", "METHOD_NOT_ALLOWED",
        "This v1 API endpoint only accepts HTTP POST requests.",
        "Retry using POST with Content-Type: application/json and Authorization: Bearer <whk_...>.",
        head, std::move(extra));
  }

  std::optional<store::EmbedderIdentity> embedder;
  const std::string secret = extract_secret(incoming.headers);
  if (!secret.empty()) {
    std::lock_guard<std::mutex> lock(auth.db_mutex);
    embedder = auth.db->lookup_embedder_by_secret(secret);
  } else if (is_topup) {
    // Allow signed-in dashboard sessions (wh_dashboard cookie + X-CSRF-Token + allowed Origin) to call POST /v1/topup.
    const std::string req_origin = header_value(incoming.headers, "origin");
    if (!req_origin.empty() && !browser_origin_allowed(auth, incoming, req_origin)) {
      return make_json_error(403, "origin not allowed", "ORIGIN_NOT_ALLOWED",
                             "The request Origin is not allowed for dashboard top-up requests.",
                             "Send top-up requests from the configured dashboard origin or use Bearer API secret authentication.",
                             head);
    }
    const std::string dash_tok = extract_cookie(incoming.headers, "wh_dashboard");
    const std::string csrf = header_value(incoming.headers, "x-csrf-token");
    if (!dash_tok.empty()) {
      std::lock_guard<std::mutex> lock(auth.db_mutex);
      const auto sess = auth.db->lookup_dashboard_session(dash_tok, std::chrono::system_clock::now());
      if (sess) {
        if (csrf.empty() || csrf != sess->csrf) {
          proxy::Headers cors;
          append_topup_cors_headers(auth, incoming, cors);
          return make_json_error(403, "csrf token mismatch", "CSRF_MISMATCH",
                                 "Missing or invalid X-CSRF-Token header for cookie-authenticated top-up.",
                                 "Include X-CSRF-Token from GET /dashboard/session or authenticate with Authorization: Bearer <whk_...>.",
                                 head, std::move(cors));
        }
        embedder = auth.db->get_embedder(sess->embedder_id);
      }
    }
  }

  if (!embedder) {
    proxy::Headers extra;
    if (is_topup) append_topup_cors_headers(auth, incoming, extra);
    return make_json_error(
        401, "unauthorized", "UNAUTHORIZED",
        secret.empty() ? "Missing embedder authentication." : "Invalid or rotated embedder API secret.",
        is_topup
            ? "Pass Authorization: Bearer <whk_...>, X-Wormhole-Secret: <whk_...>, or sign in to /dashboard with X-CSRF-Token."
            : "Pass Authorization: Bearer <whk_...> or X-Wormhole-Secret: <whk_...>. Generate or rotate your secret at https://wormhole.internetbowser.com/dashboard.",
        head, std::move(extra));
  }

  if (is_users) {
    return handle_create_user(auth, *embedder, incoming, head);
  }
  if (is_sessions) {
    return handle_create_session(auth, *embedder, incoming, head);
  }
  return handle_topup(auth, *embedder, incoming, head);
}

}  // namespace wormhole::http
