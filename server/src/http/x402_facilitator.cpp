#include "x402_facilitator.hpp"

#include "oauth_http.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wormhole::http {
namespace {

struct Json {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;
  std::vector<Json> array;
  std::vector<std::pair<std::string, Json>> object;

  const Json* find(std::string_view key) const {
    if (type != Type::Object) return nullptr;
    const Json* found = nullptr;
    for (const auto& kv : object) {
      if (kv.first == key) found = &kv.second;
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
  void skip_ws() {
    while (pos_ < in_.size()) {
      const char c = in_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
      else break;
    }
  }

  static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  }

  static void append_utf8(std::uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4 > in_.size()) return false;
    out = 0;
    for (int i = 0; i < 4; ++i) {
      const int d = hex_nibble(in_[pos_++]);
      if (d < 0) return false;
      out = (out << 4) | static_cast<std::uint32_t>(d);
    }
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= in_.size() || in_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < in_.size()) {
      const unsigned char ch = static_cast<unsigned char>(in_[pos_++]);
      if (ch == '"') return true;
      if (ch < 0x20u) return false;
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
          std::uint32_t cp = 0;
          if (!parse_hex4(cp)) return false;
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (pos_ + 2 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') return false;
            pos_ += 2;
            std::uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) return false;
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return false;
          }
          append_utf8(cp, out);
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
    if (in_[pos_] == '0') ++pos_;
    else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
      while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
    } else return false;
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
    if (depth > 16) return false;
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

std::string build_facilitator_request_body(const x402::PaymentPayload& payload,
                                           const x402::PaymentRequirements& req) {
  std::string body = "{\"x402Version\":2,\"paymentPayload\":";
  body += x402::encode_payment_payload_json(payload);
  body += ",\"paymentRequirements\":";
  body += x402::encode_payment_requirements_json(req);
  body += "}";
  return body;
}

}  // namespace

RemoteFacilitator::RemoteFacilitator(std::string base_url, std::string auth_header)
    : base_url_(std::move(base_url)), auth_header_(std::move(auth_header)) {
  while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
}

x402::FacilitatorVerifyResult RemoteFacilitator::verify(const x402::PaymentPayload& payload,
                                                        const x402::PaymentRequirements& req,
                                                        std::int64_t now_epoch_sec) {
  x402::FacilitatorVerifyResult out;
  const x402::VerifyError local_err = x402::validate_payload_against_quote(payload, req, now_epoch_sec, out.reason);
  if (local_err != x402::VerifyError::ok) {
    out.valid = false;
    out.code = local_err;
    return out;
  }

  // Always verify EIP-712 signature cryptographically locally as well before trusting remote response.
  std::array<std::uint8_t, 32> digest{};
  std::string recovered;
  if (!x402::compute_eip712_digest(req, payload.authorization, digest, out.reason) ||
      !x402::recover_signer_address(digest, payload.signature, recovered, out.reason)) {
    out.valid = false;
    out.code = x402::VerifyError::bad_signature;
    return out;
  }
  if (x402::normalize_hex_lower(recovered) != x402::normalize_hex_lower(payload.authorization.from)) {
    out.valid = false;
    out.code = x402::VerifyError::bad_signature;
    out.reason = "recovered EIP-712 signer does not match authorization.from";
    return out;
  }

  const std::string body = build_facilitator_request_body(payload, req);
  const HttpResult reply =
      http_request(base_url_ + "/verify", "POST", "application/json", body, auth_header_);
  if (reply.status != 200) {
    out.valid = false;
    out.code = x402::VerifyError::facilitator_rejected;
    out.reason = reply.error.empty() ? ("remote facilitator /verify returned HTTP " + std::to_string(reply.status))
                                     : reply.error;
    return out;
  }
  Json root;
  JsonParser parser(reply.body);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    out.valid = false;
    out.code = x402::VerifyError::facilitator_rejected;
    out.reason = "remote facilitator /verify returned unreadable JSON";
    return out;
  }
  const Json* is_valid = root.find("isValid");
  if (is_valid == nullptr || is_valid->type != Json::Type::Bool || !is_valid->boolean) {
    out.valid = false;
    out.code = x402::VerifyError::facilitator_rejected;
    if (const Json* reason = root.find("invalidReason"); reason != nullptr && reason->type == Json::Type::String) {
      out.reason = reason->text;
    } else {
      out.reason = "remote facilitator rejected payment";
    }
    return out;
  }
  out.valid = true;
  out.code = x402::VerifyError::ok;
  if (const Json* payer = root.find("payer"); payer != nullptr && payer->type == Json::Type::String && !payer->text.empty()) {
    out.payer = x402::normalize_hex_lower(payer->text);
  } else {
    out.payer = x402::normalize_hex_lower(recovered);
  }
  return out;
}

x402::FacilitatorSettleResult RemoteFacilitator::settle(const x402::PaymentPayload& payload,
                                                        const x402::PaymentRequirements& req) {
  x402::FacilitatorSettleResult out;
  out.network = req.network;
  out.payer = x402::normalize_hex_lower(payload.authorization.from);
  const std::string body = build_facilitator_request_body(payload, req);
  const HttpResult reply =
      http_request(base_url_ + "/settle", "POST", "application/json", body, auth_header_);
  if (reply.status != 200) {
    out.success = false;
    out.reason = reply.error.empty() ? ("remote facilitator /settle returned HTTP " + std::to_string(reply.status))
                                     : reply.error;
    return out;
  }
  Json root;
  JsonParser parser(reply.body);
  if (!parser.parse(root) || root.type != Json::Type::Object) {
    out.success = false;
    out.reason = "remote facilitator /settle returned unreadable JSON";
    return out;
  }
  const Json* ok = root.find("success");
  if (ok == nullptr || ok->type != Json::Type::Bool || !ok->boolean) {
    out.success = false;
    if (const Json* reason = root.find("errorReason"); reason != nullptr && reason->type == Json::Type::String) {
      out.reason = reason->text;
    } else {
      out.reason = "remote facilitator settlement failed";
    }
    return out;
  }
  out.success = true;
  if (const Json* tx = root.find("transaction"); tx != nullptr && tx->type == Json::Type::String) {
    out.transaction = tx->text;
  }
  if (const Json* net = root.find("network"); net != nullptr && net->type == Json::Type::String && !net->text.empty()) {
    out.network = net->text;
  }
  if (const Json* payer = root.find("payer"); payer != nullptr && payer->type == Json::Type::String && !payer->text.empty()) {
    out.payer = x402::normalize_hex_lower(payer->text);
  }
  return out;
}

}  // namespace wormhole::http
