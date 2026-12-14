#include "js_rewriter.hpp"

#include "ascii.hpp"
#include "unicode_id.hpp"
#include "url.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

namespace wormhole::wasm_rewriter {
namespace {

enum TrapBit : std::uint8_t {
  TRAP_NONE = 0,
  TRAP_LOCATION = 1u << 0,
  TRAP_TOP = 1u << 1,
  TRAP_PARENT = 1u << 2,
  TRAP_EVAL = 1u << 3,
};

std::uint8_t trapped_member_bit(std::string_view s) {
  if (s == "location") return TRAP_LOCATION;
  if (s == "top") return TRAP_TOP;
  if (s == "parent") return TRAP_PARENT;
  return TRAP_NONE;
}

std::uint8_t all_trapped_bit(std::string_view s) {
  if (s == "location") return TRAP_LOCATION;
  if (s == "top") return TRAP_TOP;
  if (s == "parent") return TRAP_PARENT;
  if (s == "eval") return TRAP_EVAL;
  return TRAP_NONE;
}

std::string_view trap_bit_name(std::uint8_t bit) {
  if (bit == TRAP_LOCATION) return "location";
  if (bit == TRAP_TOP) return "top";
  if (bit == TRAP_PARENT) return "parent";
  return "eval";
}

bool is_url_like_specifier(std::string_view spec) {
  if (spec.empty()) return false;
  if (spec.rfind("./", 0) == 0 || spec.rfind("../", 0) == 0 || spec.front() == '/') return true;
  if (starts_with_ci(spec, "http://") || starts_with_ci(spec, "https://")) return true;
  return false;
}

std::string encode_js_string_literal(std::string_view str, char quote) {
  const char q = (quote == '\'') ? '\'' : '"';
  std::string out;
  out.reserve(str.size() + 4);
  out.push_back(q);
  for (std::size_t i = 0; i < str.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(str[i]);
    if (c == '\\') {
      out += "\\\\";
    } else if (c == static_cast<unsigned char>(q)) {
      out.push_back('\\');
      out.push_back(q);
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == 0xE2u && i + 2 < str.size() &&
               static_cast<unsigned char>(str[i + 1]) == 0x80u &&
               (static_cast<unsigned char>(str[i + 2]) == 0xA8u ||
                static_cast<unsigned char>(str[i + 2]) == 0xA9u)) {
      out += (static_cast<unsigned char>(str[i + 2]) == 0xA8u) ? "\\u2028" : "\\u2029";
      i += 2;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  out.push_back(q);
  return out;
}

// Fast O(N) byte scan to skip full parse when no relevant identifier/keyword/escape exists.
bool might_need_js_rewrite(std::string_view src) {
  const char* p = src.data();
  const std::size_t n = src.size();
  for (std::size_t i = 0; i < n; ++i) {
    const char c = p[i];
    switch (c) {
      case '[':
        return true;
      case 'l':
        if (i + 8 <= n && std::memcmp(p + i, "location", 8) == 0) return true;
        break;
      case 't':
        if (i + 3 <= n && std::memcmp(p + i, "top", 3) == 0) return true;
        break;
      case 'p':
        if (i + 6 <= n && std::memcmp(p + i, "parent", 6) == 0) return true;
        break;
      case 'e':
        if (i + 4 <= n && std::memcmp(p + i, "eval", 4) == 0) return true;
        if (i + 6 <= n && std::memcmp(p + i, "export", 6) == 0) return true;
        break;
      case 'i':
        if (i + 6 <= n && std::memcmp(p + i, "import", 6) == 0) return true;
        break;
      case '\\':
        if (i + 1 < n) {
          const char nx = p[i + 1];
          if (nx == 'u' || nx == 'x' || nx == '\n' || nx == '\r' ||
              (nx >= '0' && nx <= '7')) {
            return true;
          }
        }
        break;
      default:
        break;
    }
  }
  return false;
}

// --- JSON validator & importmap rewriter ---

struct JsonSpan {
  std::size_t start = 0;
  std::size_t end = 0;
  std::string decoded;
  bool valid = false;
};

void json_skip_ws(std::string_view s, std::size_t& i) {
  while (i < s.size()) {
    const char c = s[i];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++i;
    else break;
  }
}

bool json_parse_string(std::string_view s, std::size_t& i, JsonSpan& out) {
  if (i >= s.size() || s[i] != '"') return false;
  out.start = i;
  ++i;
  out.decoded.clear();
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == '"') {
      ++i;
      out.end = i;
      out.valid = true;
      return true;
    }
    if (c < 0x20u) return false;
    if (c == '\\') {
      ++i;
      if (i >= s.size()) return false;
      const char esc = s[i++];
      switch (esc) {
        case '"': out.decoded.push_back('"'); break;
        case '\\': out.decoded.push_back('\\'); break;
        case '/': out.decoded.push_back('/'); break;
        case 'b': out.decoded.push_back('\b'); break;
        case 'f': out.decoded.push_back('\f'); break;
        case 'n': out.decoded.push_back('\n'); break;
        case 'r': out.decoded.push_back('\r'); break;
        case 't': out.decoded.push_back('\t'); break;
        case 'u': {
          if (i + 4 > s.size()) return false;
          std::uint32_t cp = 0;
          for (int k = 0; k < 4; ++k) {
            const int d = hex_value(static_cast<unsigned char>(s[i + k]));
            if (d < 0) return false;
            cp = (cp << 4) | static_cast<std::uint32_t>(d);
          }
          i += 4;
          if (cp >= 0xD800u && cp <= 0xDBFFu && i + 6 <= s.size() &&
              s[i] == '\\' && s[i + 1] == 'u') {
            std::uint32_t lo = 0;
            bool ok = true;
            for (int k = 0; k < 4; ++k) {
              const int d = hex_value(static_cast<unsigned char>(s[i + 2 + k]));
              if (d < 0) { ok = false; break; }
              lo = (lo << 4) | static_cast<std::uint32_t>(d);
            }
            if (ok && lo >= 0xDC00u && lo <= 0xDFFFu) {
              cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
              i += 6;
            }
          }
          append_utf8(out.decoded, cp);
          break;
        }
        default: return false;
      }
      continue;
    }
    out.decoded.push_back(static_cast<char>(c));
    ++i;
  }
  return false;
}

bool json_skip_number(std::string_view s, std::size_t& i) {
  if (i < s.size() && s[i] == '-') ++i;
  if (i >= s.size()) return false;
  if (s[i] == '0') {
    ++i;
  } else if (is_ascii_digit(static_cast<unsigned char>(s[i]))) {
    while (i < s.size() && is_ascii_digit(static_cast<unsigned char>(s[i]))) ++i;
  } else {
    return false;
  }
  if (i < s.size() && s[i] == '.') {
    ++i;
    if (i >= s.size() || !is_ascii_digit(static_cast<unsigned char>(s[i]))) return false;
    while (i < s.size() && is_ascii_digit(static_cast<unsigned char>(s[i]))) ++i;
  }
  if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
    ++i;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
    if (i >= s.size() || !is_ascii_digit(static_cast<unsigned char>(s[i]))) return false;
    while (i < s.size() && is_ascii_digit(static_cast<unsigned char>(s[i]))) ++i;
  }
  return true;
}

bool json_skip_value(std::string_view s, std::size_t& i) {
  json_skip_ws(s, i);
  if (i >= s.size()) return false;
  const char c = s[i];
  if (c == '"') {
    JsonSpan tmp;
    return json_parse_string(s, i, tmp);
  }
  if (c == '{') {
    ++i;
    json_skip_ws(s, i);
    if (i < s.size() && s[i] == '}') { ++i; return true; }
    while (true) {
      json_skip_ws(s, i);
      JsonSpan k;
      if (!json_parse_string(s, i, k)) return false;
      json_skip_ws(s, i);
      if (i >= s.size() || s[i] != ':') return false;
      ++i;
      if (!json_skip_value(s, i)) return false;
      json_skip_ws(s, i);
      if (i < s.size() && s[i] == ',') { ++i; continue; }
      if (i < s.size() && s[i] == '}') { ++i; return true; }
      return false;
    }
  }
  if (c == '[') {
    ++i;
    json_skip_ws(s, i);
    if (i < s.size() && s[i] == ']') { ++i; return true; }
    while (true) {
      if (!json_skip_value(s, i)) return false;
      json_skip_ws(s, i);
      if (i < s.size() && s[i] == ',') { ++i; continue; }
      if (i < s.size() && s[i] == ']') { ++i; return true; }
      return false;
    }
  }
  if (c == 't' && i + 4 <= s.size() && s.substr(i, 4) == "true") { i += 4; return true; }
  if (c == 'f' && i + 5 <= s.size() && s.substr(i, 5) == "false") { i += 5; return true; }
  if (c == 'n' && i + 4 <= s.size() && s.substr(i, 4) == "null") { i += 4; return true; }
  return json_skip_number(s, i);
}

struct JsonEdit {
  std::size_t start;
  std::size_t end;
  std::string repl;
};

bool json_scan_entries_map(std::string_view s, std::size_t& i, const DocumentBase& doc_base,
                           std::string_view proxy_base, std::string_view proxy_prefix,
                           std::string_view token, bool encode_target,
                           std::vector<JsonEdit>& edits) {
  json_skip_ws(s, i);
  if (i >= s.size() || s[i] != '{') {
    return json_skip_value(s, i);
  }
  ++i;
  json_skip_ws(s, i);
  if (i < s.size() && s[i] == '}') { ++i; return true; }
  while (true) {
    json_skip_ws(s, i);
    JsonSpan k;
    if (!json_parse_string(s, i, k)) return false;
    json_skip_ws(s, i);
    if (i >= s.size() || s[i] != ':') return false;
    ++i;
    json_skip_ws(s, i);
    if (i < s.size() && s[i] == '"') {
      JsonSpan val;
      if (!json_parse_string(s, i, val)) return false;
      if (is_url_like_specifier(val.decoded)) {
        if (auto abs = resolve_reference(val.decoded, doc_base)) {
          const std::string proxied =
              proxy_url(proxy_base, proxy_prefix, token, *abs, encode_target);
          if (proxied != val.decoded) {
            edits.push_back({val.start, val.end, encode_json_string(proxied)});
          }
        }
      }
    } else {
      if (!json_skip_value(s, i)) return false;
    }
    json_skip_ws(s, i);
    if (i < s.size() && s[i] == ',') { ++i; continue; }
    if (i < s.size() && s[i] == '}') { ++i; return true; }
    return false;
  }
}

// --- JS Tokenizer & Scope-Aware Parser ---

enum class TokType : std::uint8_t {
  Eof = 0,
  Ident,
  PrivateIdent,
  String,
  Number,
  Regex,
  TemplateNoSub,
  TemplateHead,
  TemplateMiddle,
  TemplateTail,
  Punct,
};

struct Token {
  TokType type = TokType::Eof;
  std::uint32_t start = 0;
  std::uint32_t end = 0;
  std::uint32_t val_off = 0;
  std::uint32_t val_len = 0;
  bool in_arena = false;
  bool line_before = false;
  char quote = 0;
};

class Tokenizer {
 public:
  explicit Tokenizer(std::string_view src) : src_(src), len_(static_cast<std::uint32_t>(src.size())) {
    if (len_ >= 2 && src_[0] == '#' && src_[1] == '!') {
      pos_ = 2;
      while (pos_ < len_ && !is_line_terminator_at(pos_)) {
        ++pos_;
      }
      line_before_ = true;
    }
  }

  std::string_view tok_value(const Token& t) const {
    if (t.in_arena) {
      return std::string_view(arena_.data() + t.val_off, t.val_len);
    }
    return src_.substr(t.val_off, t.val_len);
  }

  bool tok_is_punct(const Token& t, std::string_view p) const {
    return t.type == TokType::Punct && tok_value(t) == p;
  }

  bool tok_is_kw(const Token& t, std::string_view kw) const {
    return t.type == TokType::Ident && tok_value(t) == kw;
  }

  struct State {
    std::uint32_t pos;
    bool line_before;
    std::uint32_t tpl_size;
    std::uint32_t tpl_top_val;
    std::vector<int> tpl_overflow;
  };

  State save() const {
    State st;
    st.pos = pos_;
    st.line_before = line_before_;
    st.tpl_size = static_cast<std::uint32_t>(template_stack_.size());
    st.tpl_top_val = template_stack_.empty() ? 0 : static_cast<std::uint32_t>(template_stack_.back());
    if (template_stack_.size() > 1) {
      st.tpl_overflow = template_stack_;
    }
    return st;
  }

  void restore(const State& st) {
    pos_ = st.pos;
    line_before_ = st.line_before;
    if (st.tpl_size == 0) {
      template_stack_.clear();
    } else if (st.tpl_size == 1) {
      template_stack_.resize(1);
      template_stack_[0] = static_cast<int>(st.tpl_top_val);
    } else {
      template_stack_ = st.tpl_overflow;
    }
  }

  Token read_token(bool allow_regex = true) {
    skip_space_and_comments();
    if (pos_ >= len_) {
      const bool lb = line_before_;
      line_before_ = false;
      return Token{TokType::Eof, len_, len_, 0, 0, false, lb, 0};
    }

    const std::uint32_t start = pos_;
    const char ch = src_[pos_];

    if (ch == '}' && !template_stack_.empty() && template_stack_.back() == 0) {
      ++pos_;
      return read_template_part(start, false);
    }

    if (ch == '`') {
      ++pos_;
      return read_template_part(start, true);
    }

    if (ch == '\'' || ch == '"') {
      return read_string(start, ch);
    }

    if (ch == '/') {
      if (allow_regex) {
        return read_regex(start);
      }
      const bool lb = line_before_;
      line_before_ = false;
      if (pos_ + 1 < len_ && src_[pos_ + 1] == '=') {
        pos_ += 2;
        return make_src_tok(TokType::Punct, start, pos_, start, 2, lb);
      }
      ++pos_;
      return make_src_tok(TokType::Punct, start, pos_, start, 1, lb);
    }

    if (ch == '#') {
      const bool lb = line_before_;
      line_before_ = false;
      ++pos_;
      const std::uint32_t arena_start = static_cast<std::uint32_t>(arena_.size());
      arena_.push_back('#');
      read_ident_into_arena();
      return Token{TokType::PrivateIdent, start, pos_, arena_start,
                   static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, 0};
    }

    const unsigned char uc = static_cast<unsigned char>(ch);
    if (is_ascii_digit(uc) ||
        (ch == '.' && pos_ + 1 < len_ && is_ascii_digit(static_cast<unsigned char>(src_[pos_ + 1])))) {
      return read_number(start);
    }

    if (is_ident_start_at(pos_) || (ch == '\\' && pos_ + 1 < len_ && src_[pos_ + 1] == 'u')) {
      const bool lb = line_before_;
      line_before_ = false;
      return read_ident_token(start, lb);
    }

    const bool lb = line_before_;
    line_before_ = false;

    if (ch == '?' && pos_ + 1 < len_ && src_[pos_ + 1] == '.') {
      if (pos_ + 2 >= len_ || !is_ascii_digit(static_cast<unsigned char>(src_[pos_ + 2]))) {
        pos_ += 2;
        return make_src_tok(TokType::Punct, start, pos_, start, 2, lb);
      }
    }

    static constexpr std::string_view kMultiPuncts[] = {
        ">>>=", "===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "?" "?=", "...",
        "++", "--", "<<", ">>", "**", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=",
        "%=", "&=", "|=", "^=", "&&", "||", "?" "?", "=>",
    };
    const std::string_view rem = src_.substr(pos_);
    for (const auto op : kMultiPuncts) {
      if (rem.size() >= op.size() && std::memcmp(rem.data(), op.data(), op.size()) == 0) {
        pos_ += static_cast<std::uint32_t>(op.size());
        return make_src_tok(TokType::Punct, start, pos_, start, static_cast<std::uint32_t>(op.size()), lb);
      }
    }

    if (ch == '{' && !template_stack_.empty()) {
      template_stack_.back() += 1;
    } else if (ch == '}' && !template_stack_.empty()) {
      template_stack_.back() -= 1;
    }

    ++pos_;
    return make_src_tok(TokType::Punct, start, pos_, start, 1, lb);
  }

 private:
  static Token make_src_tok(TokType type, std::uint32_t start, std::uint32_t end,
                            std::uint32_t val_off, std::uint32_t val_len, bool lb, char quote = 0) {
    return Token{type, start, end, val_off, val_len, false, lb, quote};
  }

  std::uint32_t line_terminator_len_at(std::uint32_t p) const {
    if (p >= len_) return 0;
    const unsigned char c = static_cast<unsigned char>(src_[p]);
    if (c == '\n') return 1;
    if (c == '\r') return (p + 1 < len_ && src_[p + 1] == '\n') ? 2u : 1u;
    if (c == 0xE2u && p + 2 < len_ && static_cast<unsigned char>(src_[p + 1]) == 0x80u &&
        (static_cast<unsigned char>(src_[p + 2]) == 0xA8u ||
         static_cast<unsigned char>(src_[p + 2]) == 0xA9u)) {
      return 3;
    }
    return 0;
  }

  bool is_line_terminator_at(std::uint32_t p) const { return line_terminator_len_at(p) != 0; }

  std::uint32_t whitespace_len_at(std::uint32_t p) const {
    if (p >= len_) return 0;
    const unsigned char c = static_cast<unsigned char>(src_[p]);
    if (c == ' ' || c == '\t' || c == '\v' || c == '\f') return 1;
    if (c < 0x80u) return 0;
    if (c == 0xC2u && p + 1 < len_ && static_cast<unsigned char>(src_[p + 1]) == 0xA0u) return 2;
    if (c == 0xEFu && p + 2 < len_ && static_cast<unsigned char>(src_[p + 1]) == 0xBBu &&
        static_cast<unsigned char>(src_[p + 2]) == 0xBFu) {
      return 3;
    }
    if (c == 0xE1u && p + 2 < len_ && static_cast<unsigned char>(src_[p + 1]) == 0x9Au &&
        static_cast<unsigned char>(src_[p + 2]) == 0x80u) {
      return 3;
    }
    if (c == 0xE2u && p + 2 < len_) {
      const unsigned char c1 = static_cast<unsigned char>(src_[p + 1]);
      const unsigned char c2 = static_cast<unsigned char>(src_[p + 2]);
      if (c1 == 0x80u && ((c2 >= 0x80u && c2 <= 0x8Au) || c2 == 0xAFu)) return 3;
      if (c1 == 0x81u && c2 == 0x9Fu) return 3;
    }
    if (c == 0xE3u && p + 2 < len_ && static_cast<unsigned char>(src_[p + 1]) == 0x80u &&
        static_cast<unsigned char>(src_[p + 2]) == 0x80u) {
      return 3;
    }
    return 0;
  }

  bool is_ident_start_at(std::uint32_t p) const {
    if (p >= len_) return false;
    const unsigned char c = static_cast<unsigned char>(src_[p]);
    if (c < 0x80u) {
      return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
    }
    std::size_t idx = p;
    const std::uint32_t cp = decode_utf8_cp(src_, idx);
    return is_js_id_start(cp);
  }

  void skip_space_and_comments() {
    while (pos_ < len_) {
      if (const std::uint32_t lt = line_terminator_len_at(pos_)) {
        line_before_ = true;
        pos_ += lt;
        continue;
      }
      if (const std::uint32_t ws = whitespace_len_at(pos_)) {
        pos_ += ws;
        continue;
      }
      if (src_[pos_] == '/' && pos_ + 1 < len_) {
        const char nx = src_[pos_ + 1];
        if (nx == '/') {
          pos_ += 2;
          while (pos_ < len_ && !is_line_terminator_at(pos_)) ++pos_;
          continue;
        }
        if (nx == '*') {
          pos_ += 2;
          while (pos_ < len_) {
            if (src_[pos_] == '*' && pos_ + 1 < len_ && src_[pos_ + 1] == '/') {
              pos_ += 2;
              break;
            }
            if (const std::uint32_t lt = line_terminator_len_at(pos_)) {
              line_before_ = true;
              pos_ += lt;
            } else {
              ++pos_;
            }
          }
          continue;
        }
      }
      break;
    }
  }

  bool read_hex_value(int count, std::uint32_t& out) {
    if (pos_ + static_cast<std::uint32_t>(count) > len_) return false;
    std::uint32_t val = 0;
    for (int i = 0; i < count; ++i) {
      const int d = hex_value(static_cast<unsigned char>(src_[pos_ + static_cast<std::uint32_t>(i)]));
      if (d < 0) return false;
      val = (val << 4) | static_cast<std::uint32_t>(d);
    }
    pos_ += static_cast<std::uint32_t>(count);
    out = val;
    return true;
  }

  bool read_unicode_escape(std::uint32_t& out_cp) {
    if (pos_ >= len_ || src_[pos_] != 'u') return false;
    ++pos_;
    if (pos_ < len_ && src_[pos_] == '{') {
      ++pos_;
      std::uint32_t val = 0;
      int digits = 0;
      while (pos_ < len_ && src_[pos_] != '}') {
        const int d = hex_value(static_cast<unsigned char>(src_[pos_]));
        if (d < 0) return false;
        val = (val << 4) | static_cast<std::uint32_t>(d);
        ++digits;
        ++pos_;
        if (val > 0x10FFFFu) return false;
      }
      if (pos_ >= len_ || src_[pos_] != '}' || digits == 0) return false;
      ++pos_;
      out_cp = val;
      return true;
    }
    return read_hex_value(4, out_cp);
  }

  void read_escape_into_arena() {
    if (pos_ >= len_) return;
    if (const std::uint32_t lt = line_terminator_len_at(pos_)) {
      pos_ += lt;
      return;
    }
    const char ch = src_[pos_++];
    switch (ch) {
      case 'n': arena_.push_back('\n'); break;
      case 'r': arena_.push_back('\r'); break;
      case 't': arena_.push_back('\t'); break;
      case 'b': arena_.push_back('\b'); break;
      case 'f': arena_.push_back('\f'); break;
      case 'v': arena_.push_back('\v'); break;
      case '0': arena_.push_back('\0'); break;
      case 'x': {
        std::uint32_t v = 0;
        if (read_hex_value(2, v)) append_utf8(arena_, v);
        else arena_.push_back('x');
        break;
      }
      case 'u': {
        const std::uint32_t save_pos = pos_ - 1;
        pos_ = save_pos;
        std::uint32_t cp = 0;
        if (read_unicode_escape(cp)) {
          append_utf8(arena_, cp);
        } else {
          pos_ = save_pos + 1;
          arena_.push_back('u');
        }
        break;
      }
      default:
        arena_.push_back(ch);
        break;
    }
  }

  Token read_string(std::uint32_t start, char quote) {
    const bool lb = line_before_;
    line_before_ = false;
    ++pos_;
    const std::uint32_t body_start = pos_;
    std::uint32_t arena_start = 0;
    bool has_escape = false;
    while (pos_ < len_) {
      const char ch = src_[pos_];
      if (ch == quote) {
        if (!has_escape) {
          const std::uint32_t val_len = pos_ - body_start;
          ++pos_;
          return Token{TokType::String, start, pos_, body_start, val_len, false, lb, quote};
        }
        ++pos_;
        return Token{TokType::String, start, pos_, arena_start,
                     static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, quote};
      }
      if (ch == '\\') {
        if (!has_escape) {
          has_escape = true;
          arena_start = static_cast<std::uint32_t>(arena_.size());
          arena_.append(src_.data() + body_start, pos_ - body_start);
        }
        ++pos_;
        read_escape_into_arena();
        continue;
      }
      if (ch == '\n' || ch == '\r') {
        break;
      }
      if (has_escape) arena_.push_back(ch);
      ++pos_;
    }
    if (!has_escape) {
      return Token{TokType::String, start, pos_, body_start, pos_ - body_start, false, lb, quote};
    }
    return Token{TokType::String, start, pos_, arena_start,
                 static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, quote};
  }

  Token read_template_part(std::uint32_t start, bool is_head) {
    const bool lb = line_before_;
    line_before_ = false;
    const std::uint32_t body_start = pos_;
    std::uint32_t arena_start = 0;
    bool has_escape = false;
    while (pos_ < len_) {
      const char ch = src_[pos_];
      if (ch == '`') {
        const std::uint32_t body_end = pos_;
        ++pos_;
        if (!is_head && !template_stack_.empty()) template_stack_.pop_back();
        const TokType tp = is_head ? TokType::TemplateNoSub : TokType::TemplateTail;
        if (!has_escape) {
          return Token{tp, start, pos_, body_start, body_end - body_start, false, lb, 0};
        }
        return Token{tp, start, pos_, arena_start,
                     static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, 0};
      }
      if (ch == '$' && pos_ + 1 < len_ && src_[pos_ + 1] == '{') {
        const std::uint32_t body_end = pos_;
        pos_ += 2;
        if (is_head) template_stack_.push_back(0);
        const TokType tp = is_head ? TokType::TemplateHead : TokType::TemplateMiddle;
        if (!has_escape) {
          return Token{tp, start, pos_, body_start, body_end - body_start, false, lb, 0};
        }
        return Token{tp, start, pos_, arena_start,
                     static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, 0};
      }
      if (ch == '\\') {
        if (!has_escape) {
          has_escape = true;
          arena_start = static_cast<std::uint32_t>(arena_.size());
          arena_.append(src_.data() + body_start, pos_ - body_start);
        }
        ++pos_;
        read_escape_into_arena();
        continue;
      }
      if (has_escape) arena_.push_back(ch);
      ++pos_;
    }
    if (!is_head && !template_stack_.empty()) template_stack_.pop_back();
    const TokType tp = is_head ? TokType::TemplateNoSub : TokType::TemplateTail;
    if (!has_escape) {
      return Token{tp, start, pos_, body_start, pos_ - body_start, false, lb, 0};
    }
    return Token{tp, start, pos_, arena_start,
                 static_cast<std::uint32_t>(arena_.size()) - arena_start, true, lb, 0};
  }

  Token read_regex(std::uint32_t start) {
    const bool lb = line_before_;
    line_before_ = false;
    ++pos_;
    bool in_class = false;
    while (pos_ < len_) {
      if (is_line_terminator_at(pos_)) break;
      const char c = src_[pos_];
      if (c == '\\') {
        ++pos_;
        if (pos_ < len_ && !is_line_terminator_at(pos_)) ++pos_;
        continue;
      }
      if (c == '[') {
        in_class = true;
        ++pos_;
        continue;
      }
      if (c == ']' && in_class) {
        in_class = false;
        ++pos_;
        continue;
      }
      if (c == '/' && !in_class) {
        ++pos_;
        while (pos_ < len_) {
          std::size_t next = pos_;
          const std::uint32_t cp = decode_utf8_cp(src_, next);
          if (!is_js_id_continue(cp)) break;
          pos_ = static_cast<std::uint32_t>(next);
        }
        return make_src_tok(TokType::Regex, start, pos_, start, pos_ - start, lb);
      }
      ++pos_;
    }
    return make_src_tok(TokType::Regex, start, pos_, start, pos_ - start, lb);
  }

  Token read_number(std::uint32_t start) {
    const bool lb = line_before_;
    line_before_ = false;
    if (src_[pos_] == '0' && pos_ + 1 < len_) {
      const char nx = src_[pos_ + 1];
      if (nx == 'x' || nx == 'X' || nx == 'b' || nx == 'B' || nx == 'o' || nx == 'O') {
        pos_ += 2;
        while (pos_ < len_) {
          const unsigned char c = static_cast<unsigned char>(src_[pos_]);
          if (is_hex_digit(c) || c == '_') ++pos_;
          else break;
        }
        if (pos_ < len_ && src_[pos_] == 'n') ++pos_;
        return make_src_tok(TokType::Number, start, pos_, start, pos_ - start, lb);
      }
    }
    while (pos_ < len_ && (is_ascii_digit(static_cast<unsigned char>(src_[pos_])) || src_[pos_] == '_')) {
      ++pos_;
    }
    if (pos_ < len_ && src_[pos_] == '.' && !(pos_ + 1 < len_ && src_[pos_ + 1] == '.')) {
      ++pos_;
      while (pos_ < len_ && (is_ascii_digit(static_cast<unsigned char>(src_[pos_])) || src_[pos_] == '_')) {
        ++pos_;
      }
    }
    if (pos_ < len_ && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
      const std::uint32_t exp_pos = pos_;
      ++pos_;
      if (pos_ < len_ && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
      if (pos_ < len_ && is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
        while (pos_ < len_ &&
               (is_ascii_digit(static_cast<unsigned char>(src_[pos_])) || src_[pos_] == '_')) {
          ++pos_;
        }
      } else {
        pos_ = exp_pos;
      }
    }
    if (pos_ < len_ && src_[pos_] == 'n') ++pos_;
    return make_src_tok(TokType::Number, start, pos_, start, pos_ - start, lb);
  }

  Token read_ident_token(std::uint32_t start, bool lb) {
    // Fast ASCII / unescaped path
    const std::uint32_t fast_start = pos_;
    bool has_escape = false;
    bool first = true;
    while (pos_ < len_) {
      if (src_[pos_] == '\\' && pos_ + 1 < len_ && src_[pos_ + 1] == 'u') {
        has_escape = true;
        break;
      }
      const unsigned char uc = static_cast<unsigned char>(src_[pos_]);
      if (uc < 0x80u) {
        const bool ok = first
                            ? ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                               uc == '_' || uc == '$')
                            : ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                               (uc >= '0' && uc <= '9') || uc == '_' || uc == '$');
        if (!ok) break;
        ++pos_;
        first = false;
      } else {
        std::size_t next = pos_;
        const std::uint32_t cp = decode_utf8_cp(src_, next);
        if (!(first ? is_js_id_start(cp) : is_js_id_continue(cp))) break;
        pos_ = static_cast<std::uint32_t>(next);
        first = false;
      }
    }
    if (!has_escape) {
      return make_src_tok(TokType::Ident, start, pos_, fast_start, pos_ - fast_start, lb);
    }
    const std::uint32_t arena_start = static_cast<std::uint32_t>(arena_.size());
    arena_.append(src_.data() + fast_start, pos_ - fast_start);
    read_ident_into_arena_continue(!first);
    const std::uint32_t alen = static_cast<std::uint32_t>(arena_.size()) - arena_start;
    if (alen == 0) {
      // Fallback if malformed \u at start
      pos_ = fast_start;
      return make_src_tok(TokType::Punct, start, start, start, 0, lb);
    }
    return Token{TokType::Ident, start, pos_, arena_start, alen, true, lb, 0};
  }

  void read_ident_into_arena() {
    read_ident_into_arena_continue(false);
  }

  void read_ident_into_arena_continue(bool had_chars) {
    while (pos_ < len_) {
      if (src_[pos_] == '\\' && pos_ + 1 < len_ && src_[pos_ + 1] == 'u') {
        const std::uint32_t save_pos = pos_;
        ++pos_;
        std::uint32_t cp = 0;
        if (read_unicode_escape(cp)) {
          append_utf8(arena_, cp);
          had_chars = true;
          continue;
        }
        pos_ = save_pos;
        break;
      }
      const unsigned char uc = static_cast<unsigned char>(src_[pos_]);
      if (uc < 0x80u) {
        const bool ok = had_chars
                            ? ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                               (uc >= '0' && uc <= '9') || uc == '_' || uc == '$')
                            : ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                               uc == '_' || uc == '$');
        if (!ok) break;
        arena_.push_back(src_[pos_]);
        ++pos_;
        had_chars = true;
      } else {
        std::size_t next = pos_;
        const std::uint32_t cp = decode_utf8_cp(src_, next);
        if (!(had_chars ? is_js_id_continue(cp) : is_js_id_start(cp))) break;
        append_utf8(arena_, cp);
        pos_ = static_cast<std::uint32_t>(next);
        had_chars = true;
      }
    }
  }

  std::string_view src_;
  std::uint32_t len_ = 0;
  std::uint32_t pos_ = 0;
  bool line_before_ = false;
  std::vector<int> template_stack_;
  std::string arena_;
};

// --- Edit tree & Scope structures ---

enum class EditKind : std::uint8_t {
  Text = 0,
  WrapLoc,
  Shorthand,
  BareTrap,
  ParenWrap,
  TrappedMember,
  ComputedMember,
  ImportUrl,
  MetaResolve,
  RewriteEval,
  TypeofTrap,
  SetLocMember,
  SetLocBare,
  SetPropMember,
  CallProp,
};

struct EditSpan {
  std::int32_t head = -1;
  std::int32_t tail = -1;
};

struct EditNode {
  EditKind kind = EditKind::Text;
  std::uint32_t start = 0;
  std::uint32_t end = 0;
  std::int32_t next = -1;

  // Payload fields (reused compactly across kinds)
  std::uint32_t sub_start = 0;
  std::uint32_t sub_end = 0;
  EditSpan children;
  std::uint32_t text_off = 0;
  std::uint32_t text_len = 0;
  std::uint32_t scope_id = 0;
  std::uint8_t trap_bit = 0;
  std::uint8_t flags = 0;  // optional / wrapInNew / add / needAsiSemi
  // Extra args for MetaResolve: range in extra_args_vec_
  std::uint32_t extra_off = 0;
  std::uint32_t extra_count = 0;
};

struct ArgSpan {
  std::uint32_t start = 0;
  std::uint32_t end = 0;
  bool is_spread = false;
  EditSpan edits;
};

struct ScopeNode {
  std::uint32_t parent = UINT32_MAX;
  std::uint8_t type = 0;  // 0=global-script, 1=global-module, 2=function, 3=block
  std::uint8_t trapped_mask = 0;
};

enum ScopeType : std::uint8_t {
  SCOPE_GLOBAL_SCRIPT = 0,
  SCOPE_GLOBAL_MODULE = 1,
  SCOPE_FUNCTION = 2,
  SCOPE_BLOCK = 3,
};

enum class DeclKind : std::uint8_t { Var, Let, Param, HoistedFn, FnExpr, Import };

struct ExprInfo {
  ExprInfo() = default;
  ExprInfo(std::uint32_t s, std::uint32_t e) : start(s), end(e) {}
  std::uint32_t start = 0;
  std::uint32_t end = 0;
  bool is_arrow = false;
  bool is_parenthesized = false;
  bool is_destruct_obj = false;
  bool inner_is_destruct_obj = false;
  bool is_destruct_arr = false;
  bool has_location_key = false;
  bool is_import_kw = false;
  bool is_super = false;
  bool is_call_result = false;
  bool is_numeric_literal = false;
  bool has_comma = false;
  bool in_optional_chain = false;
  bool opt_chain_replaced = false;
  bool is_aggregate = false;
  bool has_literal_string = false;
  std::string literal_string;
  std::uint8_t bare_ident = TRAP_NONE;  // TRAP_LOCATION / TOP / PARENT / EVAL
  std::uint32_t bare_scope = 0;

  // Trapped member & computed member fields
  bool is_trapped_member = false;
  bool is_computed_member = false;
  bool idx_is_eval_lit = false;
  std::uint8_t trapped_prop = TRAP_NONE;
  bool optional = false;
  std::uint32_t base_start = 0;
  std::uint32_t base_end = 0;
  EditSpan base_edits;
  std::uint32_t idx_start = 0;
  std::uint32_t idx_end = 0;
  EditSpan idx_edits;
  bool idx_has_comma = false;
};

struct PatInfo {
  std::uint32_t start = 0;
  std::uint32_t end = 0;
  std::uint8_t trapped_mask = 0;
  bool has_location_key = false;
};

struct ObjPropRecord {
  enum Kind : std::uint8_t { Kv, Default, Shorthand };
  Kind kind = Kv;
  std::uint32_t span_start = 0;
  std::uint32_t span_end = 0;
  EditSpan edits;
  std::uint8_t shorthand_trap = TRAP_NONE;
  std::uint32_t shorthand_scope = 0;
  bool val_is_aggregate = false;
};

int binary_precedence(TokType type, std::string_view v) {
  if (type == TokType::Ident) {
    if (v == "in" || v == "instanceof") return 9;
    return -1;
  }
  if (type != TokType::Punct) return -1;
  if (v == "||" || v == "?" "?") return 3;
  if (v == "&&") return 4;
  if (v == "|") return 5;
  if (v == "^") return 6;
  if (v == "&") return 7;
  if (v == "==" || v == "!=" || v == "===" || v == "!==") return 8;
  if (v == "<" || v == ">" || v == "<=" || v == ">=") return 9;
  if (v == "<<" || v == ">>" || v == ">>>") return 10;
  if (v == "+" || v == "-") return 11;
  if (v == "*" || v == "/" || v == "%") return 12;
  if (v == "**") return 13;
  return -1;
}

bool is_assign_op(std::string_view v) {
  return v == "=" || v == "+=" || v == "-=" || v == "*=" || v == "/=" || v == "%=" ||
         v == "**=" || v == "<<=" || v == ">>=" || v == ">>>=" || v == "&=" || v == "|=" ||
         v == "^=" || v == "&&=" || v == "||=" || v == "?" "?=";
}

bool is_update_op(std::string_view v) { return v == "++" || v == "--"; }

bool is_unary_kw(std::string_view v) { return v == "delete" || v == "void" || v == "typeof"; }

bool is_unary_punct(std::string_view v) {
  return v == "+" || v == "-" || v == "!" || v == "~";
}

bool is_regex_prev_kw(std::string_view v) {
  return v == "return" || v == "throw" || v == "case" || v == "delete" || v == "void" ||
         v == "typeof" || v == "yield" || v == "await" || v == "in" || v == "instanceof" ||
         v == "of" || v == "new" || v == "else" || v == "do";
}

std::string_view trap_helper_check(std::uint8_t bit) {
  if (bit == TRAP_LOCATION) return "checkLoc";
  if (bit == TRAP_TOP) return "checkTop";
  if (bit == TRAP_PARENT) return "checkParent";
  return "checkEval";
}

std::string_view trap_helper_get(std::uint8_t bit, bool optional) {
  if (bit == TRAP_LOCATION) return optional ? "getLocOpt" : "getLoc";
  if (bit == TRAP_TOP) return optional ? "getTopOpt" : "getTop";
  return optional ? "getParentOpt" : "getParent";
}

class JsRewriter {
 public:
  JsRewriter(std::string_view src, const JsRewriteOptions& opts)
      : src_(src),
        opts_(opts),
        rt_(opts.runtime_name.empty() ? std::string_view("__wh$") : opts.runtime_name),
        base_url_json_(encode_json_string(opts.base_url)),
        doc_base_(parse_document_base(opts.base_url)),
        tok_(src) {
    scopes_.reserve(64);
    edits_.reserve(64);
    edit_stack_.reserve(16);
    scopes_.push_back(ScopeNode{UINT32_MAX,
                                opts.is_module ? SCOPE_GLOBAL_MODULE : SCOPE_GLOBAL_SCRIPT, 0});
    current_scope_ = 0;
    edit_stack_.push_back(EditSpan{-1, -1});
    cur_ = tok_.read_token(true);
  }

  std::optional<std::string> run() {
    bool prev_ended_without_semi = false;
    while (cur_.type != TokType::Eof && !depth_exceeded_) {
      const std::uint32_t before = cur_.start;
      prev_ended_without_semi = parse_statement(prev_ended_without_semi);
      if (cur_.start == before && cur_.type != TokType::Eof) {
        next(true);
      }
    }
    if (depth_exceeded_) return std::nullopt;
    const EditSpan root_edits = edit_stack_[0];
    if (root_edits.head == -1) return std::nullopt;
    std::string out;
    out.reserve(src_.size() + 256);
    render_range(0, static_cast<std::uint32_t>(src_.size()), root_edits, out);
    return out;
  }

 private:
  static constexpr std::uint32_t kMaxParseDepth = 750;

  struct DepthGuard {
    explicit DepthGuard(JsRewriter* self) : self_(self) {
      ++self_->depth_;
      if (self_->depth_ > kMaxParseDepth) {
        self_->depth_exceeded_ = true;
      }
    }
    ~DepthGuard() { --self_->depth_; }
    bool ok() const { return !self_->depth_exceeded_; }
    JsRewriter* self_;
  };
  std::string_view val(const Token& t) const { return tok_.tok_value(t); }
  bool is_punct(std::string_view p) const { return tok_.tok_is_punct(cur_, p); }
  bool is_kw(std::string_view kw) const { return tok_.tok_is_kw(cur_, kw); }

  Token next(bool allow_regex = true) {
    const Token prev = cur_;
    cur_ = tok_.read_token(allow_regex);
    return prev;
  }

  Token peek_after_cur(bool allow_regex = true) {
    const auto saved = tok_.save();
    const Token t = tok_.read_token(allow_regex);
    tok_.restore(saved);
    return t;
  }

  bool match_punct(std::string_view p, bool allow_regex = true, Token* out_tok = nullptr) {
    if (is_punct(p)) {
      const Token t = next(allow_regex);
      if (out_tok) *out_tok = t;
      return true;
    }
    return false;
  }

  bool consume_semicolon() {
    if (is_punct(";")) {
      next(true);
      return true;
    }
    return cur_.type == TokType::Eof || is_punct("}") || cur_.line_before;
  }

  void push_edit_list() { edit_stack_.push_back(EditSpan{-1, -1}); }

  EditSpan pop_edit_list() {
    const EditSpan s = edit_stack_.back();
    edit_stack_.pop_back();
    return s;
  }

  std::int32_t new_edit_node(const EditNode& n) {
    const std::int32_t idx = static_cast<std::int32_t>(edits_.size());
    edits_.push_back(n);
    return idx;
  }

  void append_edit_idx(EditSpan& dst, std::int32_t idx) {
    edits_[idx].next = -1;
    if (dst.head == -1) {
      dst.head = idx;
      dst.tail = idx;
    } else {
      edits_[dst.tail].next = idx;
      dst.tail = idx;
    }
  }

  void add_edit(const EditNode& n) {
    const std::int32_t idx = new_edit_node(n);
    append_edit_idx(edit_stack_.back(), idx);
  }

  void append_edits(const EditSpan& span) {
    if (span.head == -1) return;
    EditSpan& dst = edit_stack_.back();
    if (dst.head == -1) {
      dst = span;
    } else {
      edits_[dst.tail].next = span.head;
      dst.tail = span.tail;
    }
  }

  std::uint32_t enter_scope(std::uint8_t type) {
    const std::uint32_t id = static_cast<std::uint32_t>(scopes_.size());
    scopes_.push_back(ScopeNode{current_scope_, type, 0});
    current_scope_ = id;
    return id;
  }

  void exit_scope() {
    if (scopes_[current_scope_].parent != UINT32_MAX) {
      current_scope_ = scopes_[current_scope_].parent;
    }
  }

  void declare_binding_bit(std::uint8_t bit, DeclKind kind) {
    if (bit == TRAP_NONE) return;
    if (kind == DeclKind::Var || kind == DeclKind::HoistedFn) {
      std::uint32_t s = current_scope_;
      while (s != UINT32_MAX && scopes_[s].type == SCOPE_BLOCK) {
        s = scopes_[s].parent;
      }
      if (s == UINT32_MAX) return;
      if (scopes_[s].type == SCOPE_GLOBAL_SCRIPT) return;
      scopes_[s].trapped_mask |= bit;
      return;
    }
    scopes_[current_scope_].trapped_mask |= bit;
  }

  void declare_binding(std::string_view name, DeclKind kind) {
    declare_binding_bit(all_trapped_bit(name), kind);
  }

  bool is_shadowed(std::uint32_t scope_id, std::uint8_t bit) const {
    std::uint32_t s = scope_id;
    while (s != UINT32_MAX) {
      if ((scopes_[s].trapped_mask & bit) != 0) return true;
      s = scopes_[s].parent;
    }
    return false;
  }

  std::uint32_t intern_text(std::string_view s) {
    const std::uint32_t off = static_cast<std::uint32_t>(text_pool_.size());
    text_pool_.append(s);
    return off;
  }

  std::string_view get_text(std::uint32_t off, std::uint32_t len) const {
    return std::string_view(text_pool_.data() + off, len);
  }

  bool is_arrow_param_list() {
    if (!is_punct("(")) return false;
    const auto saved = tok_.save();
    int depth = 1;
    bool allow_regex = true;
    while (depth > 0) {
      const Token t = tok_.read_token(allow_regex);
      if (t.type == TokType::Eof) {
        tok_.restore(saved);
        return false;
      }
      if (t.type == TokType::Punct) {
        const std::string_view v = val(t);
        if (v == "(" || v == "[" || v == "{") {
          depth += 1;
          allow_regex = true;
        } else if (v == ")" || v == "]" || v == "}") {
          depth -= 1;
          allow_regex = false;
        } else {
          allow_regex = (v != "++" && v != "--");
        }
      } else if (t.type == TokType::Ident) {
        allow_regex = is_regex_prev_kw(val(t));
      } else {
        allow_regex = false;
      }
    }
    const Token after = tok_.read_token(false);
    const bool is_arrow = tok_.tok_is_punct(after, "=>") && !after.line_before;
    tok_.restore(saved);
    return is_arrow;
  }

  void parse_pattern(PatInfo& out, bool is_declaration) {
    out.start = cur_.start;
    out.trapped_mask = 0;
    out.has_location_key = false;

    if (cur_.type == TokType::Ident) {
      const Token id = next(false);
      out.end = id.end;
      out.trapped_mask |= all_trapped_bit(val(id));
      return;
    }

    if (is_punct("{")) {
      next(true);
      while (cur_.type != TokType::Eof && !is_punct("}")) {
        if (is_punct("...")) {
          next(true);
          PatInfo rest;
          parse_pattern(rest, is_declaration);
          out.trapped_mask |= rest.trapped_mask;
          match_punct(",", true);
          continue;
        }
        bool has_key_name = false;
        bool key_is_location = false;
        if (is_punct("[")) {
          next(true);
          if (cur_.type == TokType::String || cur_.type == TokType::TemplateNoSub) {
            const std::string_view inner = val(cur_);
            const Token after_key = peek_after_cur(false);
            if (tok_.tok_is_punct(after_key, "]")) {
              has_key_name = true;
              key_is_location = (inner == "location");
            }
          }
          parse_expression(true);
          match_punct("]", false);
        } else if (cur_.type == TokType::Ident || cur_.type == TokType::String ||
                   cur_.type == TokType::Number) {
          const Token key_tok = next(false);
          if (key_tok.type == TokType::Ident || key_tok.type == TokType::String) {
            has_key_name = true;
            key_is_location = (val(key_tok) == "location");
          }
          if (key_tok.type == TokType::Ident && !is_punct(":")) {
            if (key_is_location) out.has_location_key = true;
            out.trapped_mask |= all_trapped_bit(val(key_tok));
            if (is_punct("=")) {
              next(true);
              parse_assignment_expression(true);
            }
            match_punct(",", true);
            continue;
          }
        } else {
          next(true);
          continue;
        }

        if (has_key_name && key_is_location) out.has_location_key = true;

        if (match_punct(":", true)) {
          PatInfo val_pat;
          parse_pattern(val_pat, is_declaration);
          out.trapped_mask |= val_pat.trapped_mask;
          if (is_punct("=")) {
            next(true);
            parse_assignment_expression(true);
          }
        }
        if (!match_punct(",", true) && !is_punct("}")) {
          if (cur_.type == TokType::Ident || cur_.type == TokType::String ||
              cur_.type == TokType::Number || is_punct("[") || is_punct("...")) {
            continue;
          }
          next(true);
        }
      }
      Token close;
      out.end = match_punct("}", false, &close) ? close.end : cur_.start;
      return;
    }

    if (is_punct("[")) {
      next(true);
      while (cur_.type != TokType::Eof && !is_punct("]")) {
        if (is_punct(",")) {
          next(true);
          continue;
        }
        if (is_punct("...")) {
          next(true);
          PatInfo rest;
          parse_pattern(rest, is_declaration);
          out.trapped_mask |= rest.trapped_mask;
          match_punct(",", true);
          continue;
        }
        PatInfo elem;
        parse_pattern(elem, is_declaration);
        out.trapped_mask |= elem.trapped_mask;
        if (is_punct("=")) {
          next(true);
          parse_assignment_expression(true);
        }
        if (!match_punct(",", true) && !is_punct("]")) {
          next(true);
        }
      }
      Token close;
      out.end = match_punct("]", false, &close) ? close.end : cur_.start;
      return;
    }

    const Token tok = next(false);
    out.end = tok.end;
  }

  void parse_parameter_list() {
    match_punct("(", true);
    while (cur_.type != TokType::Eof && !is_punct(")")) {
      if (is_punct("...")) next(true);
      PatInfo pat;
      parse_pattern(pat, true);
      declare_binding_bit(pat.trapped_mask, DeclKind::Param);
      if (is_punct("=")) {
        next(true);
        push_edit_list();
        const ExprInfo rhs_span = parse_assignment_expression(true);
        const EditSpan rhs_edits = pop_edit_list();
        if (pat.has_location_key) {
          EditNode n;
          n.kind = EditKind::WrapLoc;
          n.start = rhs_span.start;
          n.end = rhs_span.end;
          n.children = rhs_edits;
          add_edit(n);
        } else {
          append_edits(rhs_edits);
        }
      }
      if (!match_punct(",", true) && !is_punct(")")) {
        next(true);
      }
    }
    match_punct(")", false);
  }

  ExprInfo parse_object_literal_or_destruct_pattern(bool in_for_header = false) {
    const std::uint32_t start = cur_.start;
    next(true);  // '{'
    std::vector<ObjPropRecord> props;
    bool has_location_key = false;
    push_edit_list();  // innerEdits

    while (cur_.type != TokType::Eof && !is_punct("}")) {
      if (is_punct("...")) {
        next(true);
        parse_assignment_expression(true);
        match_punct(",", true);
        continue;
      }

      bool is_generator = false;
      bool is_async = false;
      if (is_punct("*")) {
        is_generator = true;
        next(true);
      } else if (is_kw("async")) {
        const Token after = peek_after_cur(false);
        const std::string_view av = val(after);
        if (after.type != TokType::Punct ||
            (av != ":" && av != "," && av != "}" && av != "(")) {
          if (!after.line_before) {
            is_async = true;
            next(true);
            if (is_punct("*")) {
              is_generator = true;
              next(true);
            }
          }
        }
      } else if (is_kw("get") || is_kw("set")) {
        const Token after = peek_after_cur(false);
        const std::string_view av = val(after);
        if (after.type != TokType::Punct ||
            (av != ":" && av != "," && av != "}" && av != "(")) {
          next(true);
        }
      }

      bool has_key_tok = false;
      Token key_tok{};
      bool key_is_location = false;
      if (is_punct("[")) {
        next(true);
        if (cur_.type == TokType::String || cur_.type == TokType::TemplateNoSub) {
          const std::string_view inner = val(cur_);
          const Token after_key = peek_after_cur(false);
          if (tok_.tok_is_punct(after_key, "]")) {
            key_is_location = (inner == "location");
          }
        }
        parse_expression(true);
        match_punct("]", false);
      } else if (cur_.type == TokType::Ident || cur_.type == TokType::String ||
                 cur_.type == TokType::Number) {
        key_tok = next(false);
        has_key_tok = true;
        if (key_tok.type == TokType::Ident || key_tok.type == TokType::String) {
          key_is_location = (val(key_tok) == "location");
        }
      } else {
        next(true);
        continue;
      }

      if (key_is_location) has_location_key = true;

      if (is_punct("(")) {
        enter_scope(SCOPE_FUNCTION);
        parse_parameter_list();
        if (is_punct("{")) parse_block_statement(false);
        exit_scope();
        match_punct(",", true);
        continue;
      }

      if (is_async || is_generator) {
        match_punct(",", true);
        continue;
      }

      if (match_punct(":", true)) {
        push_edit_list();
        const ExprInfo val_span = parse_assignment_expression(true);
        const EditSpan val_edits = pop_edit_list();
        props.push_back(ObjPropRecord{ObjPropRecord::Kv, val_span.start, val_span.end, val_edits,
                                      TRAP_NONE, 0, val_span.is_aggregate});
        if (!match_punct(",", true) && !is_punct("}")) {
          next(true);
        }
        continue;
      }

      if (match_punct("=", true)) {
        push_edit_list();
        const ExprInfo def_span = parse_assignment_expression(true);
        const EditSpan def_edits = pop_edit_list();
        props.push_back(ObjPropRecord{ObjPropRecord::Default, def_span.start, def_span.end,
                                      def_edits, TRAP_NONE, 0});
        if (!match_punct(",", true) && !is_punct("}")) {
          next(true);
        }
        continue;
      }

      if (has_key_tok && key_tok.type == TokType::Ident) {
        const std::uint8_t tb = all_trapped_bit(val(key_tok));
        if (tb != TRAP_NONE) {
          props.push_back(ObjPropRecord{ObjPropRecord::Shorthand, key_tok.start, key_tok.end,
                                        EditSpan{}, tb, current_scope_});
        }
      }
      if (!match_punct(",", true) && !is_punct("}")) {
        if (cur_.type != TokType::Ident && cur_.type != TokType::String &&
            cur_.type != TokType::Number && !is_punct("[") && !is_punct("...")) {
          next(true);
        }
      }
    }

    Token close;
    const std::uint32_t end = match_punct("}", false, &close) ? close.end : cur_.start;
    const EditSpan inner_edits = pop_edit_list();

    const bool is_destruct_assign_target =
        is_punct("=") || (in_for_header && (is_kw("of") || is_kw("in")));
    if (is_destruct_assign_target) {
      append_edits(inner_edits);
      for (const auto& p : props) {
        if (p.kind == ObjPropRecord::Default) append_edits(p.edits);
        else if (p.kind == ObjPropRecord::Kv && !p.val_is_aggregate) {
          append_unwrapped_destruct_edits(p.edits, p.span_start, p.span_end);
        }
      }
      ExprInfo res;
      res.start = start;
      res.end = end;
      res.is_destruct_obj = true;
      res.has_location_key = has_location_key;
      res.is_aggregate = true;
      return res;
    }

    append_edits(inner_edits);
    for (const auto& p : props) {
      if (p.kind == ObjPropRecord::Kv || p.kind == ObjPropRecord::Default) {
        append_edits(p.edits);
      } else if (p.kind == ObjPropRecord::Shorthand && p.shorthand_trap != TRAP_NONE) {
        EditNode n;
        n.kind = EditKind::Shorthand;
        n.start = p.span_start;
        n.end = p.span_end;
        n.scope_id = p.shorthand_scope;
        n.trap_bit = p.shorthand_trap;
        add_edit(n);
      }
    }
    ExprInfo res;
    res.start = start;
    res.end = end;
    res.is_aggregate = true;
    return res;
  }

  void append_unwrapped_destruct_edits(const EditSpan& span, std::uint32_t span_start,
                                       std::uint32_t span_end) {
    std::int32_t idx = span.head;
    while (idx != -1) {
      const std::int32_t nxt = edits_[idx].next;
      const EditNode& e = edits_[idx];
      if (e.start == span_start && e.end == span_end) {
        if (e.kind == EditKind::BareTrap) {
          idx = nxt;
          continue;
        }
        if (e.kind == EditKind::TrappedMember || e.kind == EditKind::SetLocBare) {
          const EditSpan inner = e.children;
          append_unwrapped_destruct_edits(inner, span_start, span_end);
          idx = nxt;
          continue;
        }
        if (e.kind == EditKind::ComputedMember || e.kind == EditKind::SetLocMember) {
          const std::uint32_t off = e.extra_off;
          const EditSpan s0 = extra_args_[off].edits;
          const EditSpan s1 = extra_args_[off + 1].edits;
          append_unwrapped_destruct_edits(s0, span_start, span_end);
          append_unwrapped_destruct_edits(s1, span_start, span_end);
          idx = nxt;
          continue;
        }
        if (e.kind == EditKind::SetPropMember) {
          const std::uint32_t off = e.extra_off;
          const EditSpan s0 = extra_args_[off].edits;
          const EditSpan s1 = extra_args_[off + 1].edits;
          const EditSpan s2 = extra_args_[off + 2].edits;
          append_unwrapped_destruct_edits(s0, span_start, span_end);
          append_unwrapped_destruct_edits(s1, span_start, span_end);
          append_unwrapped_destruct_edits(s2, span_start, span_end);
          idx = nxt;
          continue;
        }
      }
      append_edit_idx(edit_stack_.back(), idx);
      idx = nxt;
    }
  }

  ExprInfo parse_array_literal_or_destruct_pattern(bool in_for_header = false) {
    const std::uint32_t start = cur_.start;
    next(true);  // '['
    struct ElemRec {
      std::uint32_t start;
      std::uint32_t end;
      bool is_aggregate;
      EditSpan edits;
    };
    std::vector<ElemRec> records;
    while (cur_.type != TokType::Eof && !is_punct("]")) {
      if (is_punct(",")) {
        next(true);
        continue;
      }
      if (is_punct("...")) {
        next(true);
      }
      push_edit_list();
      const ExprInfo span = parse_assignment_expression(true);
      const EditSpan elem_edits = pop_edit_list();
      records.push_back(ElemRec{span.start, span.end, span.is_aggregate, elem_edits});
      if (!match_punct(",", true) && !is_punct("]")) {
        next(true);
      }
    }
    Token close;
    const std::uint32_t end = match_punct("]", false, &close) ? close.end : cur_.start;
    const bool is_destruct_assign_target =
        is_punct("=") || (in_for_header && (is_kw("of") || is_kw("in")));
    if (!is_destruct_assign_target) {
      for (const auto& r : records) append_edits(r.edits);
    } else {
      for (const auto& r : records) {
        if (r.is_aggregate) continue;
        append_unwrapped_destruct_edits(r.edits, r.start, r.end);
      }
    }
    ExprInfo res;
    res.start = start;
    res.end = end;
    res.is_destruct_arr = is_destruct_assign_target;
    res.is_aggregate = true;
    return res;
  }

  ExprInfo parse_function_expression() {
    const std::uint32_t start = cur_.start;
    next(true);  // 'function'
    if (is_punct("*")) next(true);
    std::uint8_t fn_name_bit = TRAP_NONE;
    if (cur_.type == TokType::Ident) {
      fn_name_bit = all_trapped_bit(val(next(true)));
    }
    enter_scope(SCOPE_FUNCTION);
    if (fn_name_bit != TRAP_NONE) declare_binding_bit(fn_name_bit, DeclKind::FnExpr);
    if (is_punct("(")) parse_parameter_list();
    std::uint32_t end = cur_.start;
    if (is_punct("{")) {
      end = parse_block_statement(false);
    }
    exit_scope();
    ExprInfo res;
    res.start = start;
    res.end = end;
    return res;
  }

  std::uint32_t parse_class_body() {
    match_punct("{", true);
    while (cur_.type != TokType::Eof && !is_punct("}")) {
      if (is_punct(";")) {
        next(true);
        continue;
      }
      if (is_kw("static")) {
        const Token after = peek_after_cur(true);
        if (tok_.tok_is_punct(after, "{")) {
          next(true);
          enter_scope(SCOPE_BLOCK);
          parse_block_statement(false);
          exit_scope();
          continue;
        }
        const std::string_view av = val(after);
        if (after.type != TokType::Punct || (av != "=" && av != ";" && av != "(")) {
          next(true);
        }
      }
      if (is_punct("*")) {
        next(true);
      } else if (is_kw("async")) {
        const Token after = peek_after_cur(false);
        const std::string_view av = val(after);
        if (after.type != TokType::Punct || (av != "=" && av != ";" && av != "(")) {
          if (!after.line_before) {
            next(true);
            if (is_punct("*")) next(true);
          }
        }
      } else if (is_kw("get") || is_kw("set")) {
        const Token after = peek_after_cur(false);
        const std::string_view av = val(after);
        if (after.type != TokType::Punct || (av != "=" && av != ";" && av != "(")) {
          next(true);
        }
      }

      if (is_punct("[")) {
        next(true);
        parse_expression(true);
        match_punct("]", false);
      } else if (cur_.type == TokType::Ident || cur_.type == TokType::PrivateIdent ||
                 cur_.type == TokType::String || cur_.type == TokType::Number) {
        next(false);
      } else {
        next(true);
        continue;
      }

      if (is_punct("(")) {
        enter_scope(SCOPE_FUNCTION);
        parse_parameter_list();
        if (is_punct("{")) parse_block_statement(false);
        exit_scope();
      } else if (match_punct("=", true)) {
        parse_assignment_expression(true);
        consume_semicolon();
      } else {
        consume_semicolon();
      }
    }
    Token close;
    return match_punct("}", false, &close) ? close.end : cur_.start;
  }

  ExprInfo parse_class_expression() {
    const std::uint32_t start = cur_.start;
    next(true);  // 'class'
    std::uint8_t cls_bit = TRAP_NONE;
    if (cur_.type == TokType::Ident && !is_kw("extends")) {
      cls_bit = all_trapped_bit(val(next(true)));
    }
    if (is_kw("extends")) {
      next(true);
      commit_read_if_needed(parse_left_hand_side_expression(true));
    }
    enter_scope(SCOPE_BLOCK);
    if (cls_bit != TRAP_NONE) declare_binding_bit(cls_bit, DeclKind::Let);
    const std::uint32_t end = is_punct("{") ? parse_class_body() : cur_.start;
    exit_scope();
    ExprInfo res;
    res.start = start;
    res.end = end;
    return res;
  }

  ExprInfo parse_template_literal() {
    const std::uint32_t start = cur_.start;
    if (cur_.type == TokType::TemplateNoSub) {
      const Token t = next(false);
      ExprInfo res;
      res.start = start;
      res.end = t.end;
      res.has_literal_string = true;
      res.literal_string.assign(val(t));
      return res;
    }
    next(true);  // TemplateHead
    while (cur_.type != TokType::Eof) {
      parse_expression(true);
      if (cur_.type == TokType::TemplateMiddle) {
        next(true);
        continue;
      }
      if (cur_.type == TokType::TemplateTail) {
        const Token tail = next(false);
        ExprInfo res;
        res.start = start;
        res.end = tail.end;
        return res;
      }
      break;
    }
    ExprInfo res;
    res.start = start;
    res.end = cur_.start;
    return res;
  }

  std::uint32_t parse_arguments(std::vector<ArgSpan>& args) {
    match_punct("(", true);
    while (cur_.type != TokType::Eof && !is_punct(")")) {
      const bool is_spread = match_punct("...", true);
      push_edit_list();
      const ExprInfo span = parse_assignment_expression(true);
      const EditSpan arg_edits = pop_edit_list();
      args.push_back(ArgSpan{span.start, span.end, is_spread, arg_edits});
      if (!match_punct(",", true) && !is_punct(")")) {
        next(true);
      }
    }
    Token close;
    return match_punct(")", false, &close) ? close.end : cur_.start;
  }

  std::uint32_t parse_arrow_body() {
    if (is_punct("{")) {
      return parse_block_statement(false);
    }
    const ExprInfo expr = parse_assignment_expression(true);
    return expr.end;
  }

  ExprInfo parse_primary_expression(bool in_for_header = false) {
    const std::uint32_t start = cur_.start;

    if (is_kw("async")) {
      const Token after = peek_after_cur(false);
      if (!after.line_before) {
        if (tok_.tok_is_kw(after, "function")) {
          next(true);
          return parse_function_expression();
        }
        if (after.type == TokType::Ident && val(after) != "of") {
          const auto saved = tok_.save();
          const Token saved_cur = cur_;
          next(false);
          const Token after_id = peek_after_cur(false);
          if (tok_.tok_is_punct(after_id, "=>") && !after_id.line_before) {
            enter_scope(SCOPE_FUNCTION);
            const Token param_tok = next(false);
            declare_binding(val(param_tok), DeclKind::Param);
            next(true);  // '=>'
            const std::uint32_t end = parse_arrow_body();
            exit_scope();
            ExprInfo res;
            res.start = start;
            res.end = end;
            res.is_arrow = true;
            return res;
          }
          tok_.restore(saved);
          cur_ = saved_cur;
        }
        if (tok_.tok_is_punct(after, "(")) {
          const auto saved = tok_.save();
          const Token saved_cur = cur_;
          next(false);
          if (is_arrow_param_list()) {
            enter_scope(SCOPE_FUNCTION);
            parse_parameter_list();
            next(true);  // '=>'
            const std::uint32_t end = parse_arrow_body();
            exit_scope();
            ExprInfo res;
            res.start = start;
            res.end = end;
            res.is_arrow = true;
            return res;
          }
          tok_.restore(saved);
          cur_ = saved_cur;
        }
      }
    }

    if (is_kw("function")) {
      return parse_function_expression();
    }
    if (is_kw("class")) {
      return parse_class_expression();
    }
    if (is_punct("{")) {
      return parse_object_literal_or_destruct_pattern(in_for_header);
    }
    if (is_punct("[")) {
      return parse_array_literal_or_destruct_pattern(in_for_header);
    }
    if (is_punct("(")) {
      if (is_arrow_param_list()) {
        enter_scope(SCOPE_FUNCTION);
        parse_parameter_list();
        next(true);  // '=>'
        const std::uint32_t end = parse_arrow_body();
        exit_scope();
        ExprInfo res;
        res.start = start;
        res.end = end;
        res.is_arrow = true;
        return res;
      }
      next(true);  // '('
      push_edit_list();
      const ExprInfo inner = parse_expression(true);
      const EditSpan inner_edits = pop_edit_list();
      Token close;
      const std::uint32_t end = match_punct(")", false, &close) ? close.end : cur_.start;
      append_edits(inner_edits);
      ExprInfo res;
      res.start = start;
      res.end = end;
      res.is_parenthesized = true;
      res.inner_is_destruct_obj = inner.is_destruct_obj;
      res.has_location_key = inner.has_location_key;
      return res;
    }

    if (cur_.type == TokType::TemplateNoSub || cur_.type == TokType::TemplateHead) {
      return parse_template_literal();
    }

    if (cur_.type == TokType::Number || cur_.type == TokType::String ||
        cur_.type == TokType::Regex || cur_.type == TokType::PrivateIdent) {
      const Token tok = next(false);
      ExprInfo res;
      res.start = tok.start;
      res.end = tok.end;
      if (tok.type == TokType::String) {
        res.has_literal_string = true;
        res.literal_string.assign(val(tok));
      } else if (tok.type == TokType::Number) {
        res.is_numeric_literal = true;
      }
      return res;
    }

    if (cur_.type == TokType::Ident) {
      const Token tok = next(false);
      const std::string_view tv = val(tok);
      if (is_punct("=>") && !cur_.line_before) {
        enter_scope(SCOPE_FUNCTION);
        declare_binding(tv, DeclKind::Param);
        next(true);  // '=>'
        const std::uint32_t end = parse_arrow_body();
        exit_scope();
        ExprInfo res;
        res.start = start;
        res.end = end;
        res.is_arrow = true;
        return res;
      }
      ExprInfo res;
      res.start = tok.start;
      res.end = tok.end;
      if (tv == "import") {
        res.is_import_kw = true;
      } else if (tv == "super") {
        res.is_super = true;
      } else if (tv == "eval") {
        res.bare_ident = TRAP_EVAL;
        res.bare_scope = current_scope_;
      } else if (const std::uint8_t tb = trapped_member_bit(tv)) {
        res.bare_ident = tb;
        res.bare_scope = current_scope_;
      }
      return res;
    }

    const Token tok = next(false);
    ExprInfo res;
    res.start = tok.start;
    res.end = tok.end;
    return res;
  }

  void add_text_edit(std::uint32_t start, std::uint32_t end, std::string_view txt) {
    EditNode n;
    n.kind = EditKind::Text;
    n.start = start;
    n.end = end;
    n.text_off = intern_text(txt);
    n.text_len = static_cast<std::uint32_t>(txt.size());
    add_edit(n);
  }

  bool commit_read_if_needed(const ExprInfo& node, bool wrap_in_new = false) {
    if (node.is_trapped_member) {
      EditNode n;
      n.kind = EditKind::TrappedMember;
      n.start = node.start;
      n.end = node.end;
      n.sub_start = node.base_start;
      n.sub_end = node.base_end;
      n.children = node.base_edits;
      n.trap_bit = node.trapped_prop;
      n.flags = (node.optional ? 1u : 0u) | (wrap_in_new ? 2u : 0u);
      add_edit(n);
      return true;
    }
    if (node.is_computed_member) {
      const std::uint32_t pair_off = static_cast<std::uint32_t>(extra_args_.size());
      extra_args_.push_back(ArgSpan{node.base_start, node.base_end, false, node.base_edits});
      extra_args_.push_back(ArgSpan{node.idx_start, node.idx_end, false, node.idx_edits});
      EditNode n;
      n.kind = EditKind::ComputedMember;
      n.start = node.start;
      n.end = node.end;
      n.extra_off = pair_off;
      n.extra_count = 2;
      n.flags = (node.optional ? 1u : 0u) | (wrap_in_new ? 2u : 0u) |
                (node.idx_has_comma ? 4u : 0u) | (node.idx_is_eval_lit ? 8u : 0u);
      add_edit(n);
      return true;
    }
    if (node.bare_ident != TRAP_NONE) {
      EditNode n;
      n.kind = EditKind::BareTrap;
      n.start = node.start;
      n.end = node.end;
      n.scope_id = node.bare_scope;
      n.trap_bit = node.bare_ident;
      n.flags = wrap_in_new ? 2u : 0u;
      add_edit(n);
      return true;
    }
    return false;
  }

  void add_call_prop_edit(const ExprInfo& cm, bool call_optional,
                          const std::vector<ArgSpan>& args, std::uint32_t end) {
    const std::uint32_t off = static_cast<std::uint32_t>(extra_args_.size());
    extra_args_.push_back(ArgSpan{cm.base_start, cm.base_end, false, cm.base_edits});
    extra_args_.push_back(ArgSpan{cm.idx_start, cm.idx_end, false, cm.idx_edits});
    for (const auto& a : args) {
      extra_args_.push_back(a);
    }
    EditNode n;
    n.kind = EditKind::CallProp;
    n.start = cm.start;
    n.end = end;
    n.extra_off = off;
    n.extra_count = static_cast<std::uint32_t>(2 + args.size());
    n.flags = (cm.optional ? 1u : 0u) | (call_optional ? 2u : 0u) |
              (cm.idx_has_comma ? 4u : 0u) | (cm.idx_is_eval_lit ? 8u : 0u);
    add_edit(n);
  }

  ExprInfo handle_subscript(const ExprInfo& cur_expr, bool has_opt_punct,
                            std::uint32_t lbrack_start) {
    push_edit_list();
    const bool committed = commit_read_if_needed(cur_expr);
    const bool opt_replaced_after_base =
        committed ? cur_expr.in_optional_chain : cur_expr.opt_chain_replaced;
    const EditSpan base_edits = pop_edit_list();

    next(true);  // '['
    bool has_idx = false;
    ExprInfo idx_expr{};
    EditSpan idx_edits{};
    if (!is_punct("]")) {
      push_edit_list();
      idx_expr = parse_expression(true);
      idx_edits = pop_edit_list();
      has_idx = true;
    }
    Token close;
    const std::uint32_t end = match_punct("]", false, &close) ? close.end : cur_.start;
    const bool chain_opt = has_opt_punct || cur_expr.in_optional_chain;

    const std::uint8_t tb =
        (has_idx && idx_expr.has_literal_string)
            ? trapped_member_bit(idx_expr.literal_string)
            : TRAP_NONE;
    if (has_idx && idx_edits.head == -1 && tb != TRAP_NONE && !cur_expr.is_super) {
      ExprInfo next_expr;
      next_expr.start = cur_expr.start;
      next_expr.end = end;
      next_expr.is_trapped_member = true;
      next_expr.trapped_prop = tb;
      next_expr.optional = chain_opt;
      next_expr.in_optional_chain = chain_opt;
      next_expr.base_start = cur_expr.start;
      next_expr.base_end = cur_expr.end;
      next_expr.base_edits = base_edits;
      return next_expr;
    }
    if (!has_idx || cur_expr.is_super ||
        (idx_edits.head == -1 &&
         ((idx_expr.has_literal_string && idx_expr.literal_string != "eval") ||
          idx_expr.is_numeric_literal))) {
      append_edits(base_edits);
      if (!has_opt_punct && opt_replaced_after_base) {
        add_text_edit(lbrack_start, lbrack_start, "?.");
      }
      append_edits(idx_edits);
      ExprInfo res{cur_expr.start, end};
      res.in_optional_chain = chain_opt;
      return res;
    }
    ExprInfo next_expr;
    next_expr.start = cur_expr.start;
    next_expr.end = end;
    next_expr.is_computed_member = true;
    next_expr.optional = chain_opt;
    next_expr.in_optional_chain = chain_opt;
    next_expr.base_start = cur_expr.start;
    next_expr.base_end = cur_expr.end;
    next_expr.base_edits = base_edits;
    next_expr.idx_start = idx_expr.start;
    next_expr.idx_end = idx_expr.end;
    next_expr.idx_edits = idx_edits;
    next_expr.idx_has_comma = idx_expr.has_comma;
    return next_expr;
  }

  ExprInfo parse_member_or_call_chain(ExprInfo cur_expr, bool allow_calls) {
    while (cur_.type != TokType::Eof) {
      if (cur_expr.is_import_kw) {
        if (allow_calls && is_punct("(")) {
          std::vector<ArgSpan> args;
          const std::uint32_t end = parse_arguments(args);
          if (!args.empty() && !args[0].is_spread) {
            EditNode n;
            n.kind = EditKind::ImportUrl;
            n.start = args[0].start;
            n.end = args[0].end;
            n.children = args[0].edits;
            add_edit(n);
            for (std::size_t i = 1; i < args.size(); ++i) append_edits(args[i].edits);
          } else {
            for (const auto& a : args) append_edits(a.edits);
          }
          cur_expr = ExprInfo{cur_expr.start, end};
          continue;
        }
        if (is_punct(".") && val(peek_after_cur(false)) == "meta") {
          next(false);  // '.'
          const Token meta_tok = next(false);  // 'meta'
          if (is_punct(".")) {
            const Token after_meta_dot = peek_after_cur(false);
            if (tok_.tok_is_kw(after_meta_dot, "url")) {
              next(false);
              const Token url_tok = next(false);
              const std::string repl = std::string(rt_) + ".metaUrl(import.meta.url)";
              add_text_edit(cur_expr.start, url_tok.end, repl);
              cur_expr = ExprInfo{cur_expr.start, url_tok.end};
              continue;
            }
            if (tok_.tok_is_kw(after_meta_dot, "resolve")) {
              const auto saved = tok_.save();
              const Token saved_cur = cur_;
              next(false);  // '.'
              next(false);  // 'resolve'
              if (allow_calls && is_punct("(")) {
                std::vector<ArgSpan> args;
                const std::uint32_t end = parse_arguments(args);
                if (!args.empty() && !args[0].is_spread) {
                  EditNode n;
                  n.kind = EditKind::MetaResolve;
                  n.start = cur_expr.start;
                  n.end = end;
                  n.sub_start = args[0].start;
                  n.sub_end = args[0].end;
                  n.children = args[0].edits;
                  n.extra_off = static_cast<std::uint32_t>(extra_args_.size());
                  n.extra_count = static_cast<std::uint32_t>(args.size() - 1);
                  for (std::size_t i = 1; i < args.size(); ++i) {
                    extra_args_.push_back(args[i]);
                  }
                  add_edit(n);
                } else {
                  for (const auto& a : args) append_edits(a.edits);
                }
                cur_expr = ExprInfo{cur_expr.start, end};
                continue;
              }
              tok_.restore(saved);
              cur_ = saved_cur;
            }
          }
          cur_expr = ExprInfo{cur_expr.start, meta_tok.end};
          continue;
        }
      }

      if (is_punct(".") || is_punct("?.")) {
        const Token op = next(false);
        const bool optional = (val(op) == "?.");
        const bool chain_opt = optional || cur_expr.in_optional_chain;

        if (optional && is_punct("(")) {
          if (!allow_calls) break;
          if (cur_expr.is_computed_member) {
            std::vector<ArgSpan> args;
            const std::uint32_t end = parse_arguments(args);
            add_call_prop_edit(cur_expr, true, args, end);
            cur_expr = ExprInfo{cur_expr.start, end};
            cur_expr.is_call_result = true;
            cur_expr.in_optional_chain = true;
            cur_expr.opt_chain_replaced = true;
            continue;
          }
          commit_read_if_needed(cur_expr, false);
          std::vector<ArgSpan> args;
          const std::uint32_t end = parse_arguments(args);
          for (const auto& a : args) append_edits(a.edits);
          cur_expr = ExprInfo{cur_expr.start, end};
          cur_expr.is_call_result = true;
          cur_expr.in_optional_chain = true;
          continue;
        }

        if (optional && is_punct("[")) {
          cur_expr = handle_subscript(cur_expr, true, cur_.start);
          continue;
        }

        if (cur_.type == TokType::Ident || cur_.type == TokType::PrivateIdent) {
          const Token prop_tok = next(false);
          const std::uint8_t tb =
              (prop_tok.type == TokType::Ident) ? trapped_member_bit(val(prop_tok)) : TRAP_NONE;
          if (tb != TRAP_NONE && !cur_expr.is_super) {
            push_edit_list();
            const bool committed = commit_read_if_needed(cur_expr);
            if (!optional && !committed && cur_expr.opt_chain_replaced) {
              add_text_edit(op.start, op.end, "?.");
            }
            const EditSpan base_edits = pop_edit_list();
            ExprInfo next_expr;
            next_expr.start = cur_expr.start;
            next_expr.end = prop_tok.end;
            next_expr.is_trapped_member = true;
            next_expr.trapped_prop = tb;
            next_expr.optional = chain_opt;
            next_expr.in_optional_chain = chain_opt;
            next_expr.base_start = cur_expr.start;
            next_expr.base_end = cur_expr.end;
            next_expr.base_edits = base_edits;
            cur_expr = std::move(next_expr);
          } else if (prop_tok.type == TokType::Ident && val(prop_tok) == "eval" && !cur_expr.is_super) {
            push_edit_list();
            const bool committed = commit_read_if_needed(cur_expr);
            if (!optional && !committed && cur_expr.opt_chain_replaced) {
              add_text_edit(op.start, op.end, "?.");
            }
            const EditSpan base_edits = pop_edit_list();
            ExprInfo next_expr;
            next_expr.start = cur_expr.start;
            next_expr.end = prop_tok.end;
            next_expr.is_computed_member = true;
            next_expr.idx_is_eval_lit = true;
            next_expr.optional = chain_opt;
            next_expr.in_optional_chain = chain_opt;
            next_expr.base_start = cur_expr.start;
            next_expr.base_end = cur_expr.end;
            next_expr.base_edits = base_edits;
            next_expr.idx_start = prop_tok.start;
            next_expr.idx_end = prop_tok.end;
            cur_expr = std::move(next_expr);
          } else {
            const bool committed = commit_read_if_needed(cur_expr);
            const bool opt_replaced =
                committed ? cur_expr.in_optional_chain : cur_expr.opt_chain_replaced;
            if (!optional && opt_replaced) {
              add_text_edit(op.start, op.end, "?.");
            }
            cur_expr = ExprInfo{cur_expr.start, prop_tok.end};
            cur_expr.in_optional_chain = chain_opt;
          }
          continue;
        }
        break;
      }

      if (is_punct("[")) {
        cur_expr = handle_subscript(cur_expr, false, cur_.start);
        continue;
      }

      if (allow_calls && is_punct("(")) {
        if (cur_expr.bare_ident == TRAP_EVAL) {
          const std::uint32_t eval_scope = cur_expr.bare_scope;
          std::vector<ArgSpan> args;
          const std::uint32_t end = parse_arguments(args);
          if (!args.empty() && !args[0].is_spread) {
            EditNode n;
            n.kind = EditKind::RewriteEval;
            n.start = args[0].start;
            n.end = args[0].end;
            n.children = args[0].edits;
            n.scope_id = eval_scope;
            add_edit(n);
            for (std::size_t i = 1; i < args.size(); ++i) append_edits(args[i].edits);
          } else {
            for (const auto& a : args) append_edits(a.edits);
          }
          cur_expr = ExprInfo{cur_expr.start, end};
          cur_expr.is_call_result = true;
          continue;
        }
        if (cur_expr.is_computed_member) {
          std::vector<ArgSpan> args;
          const std::uint32_t end = parse_arguments(args);
          add_call_prop_edit(cur_expr, false, args, end);
          const bool was_opt = cur_expr.in_optional_chain;
          cur_expr = ExprInfo{cur_expr.start, end};
          cur_expr.is_call_result = true;
          cur_expr.in_optional_chain = was_opt;
          cur_expr.opt_chain_replaced = was_opt;
          continue;
        }
        const std::uint32_t lparen_start = cur_.start;
        const bool committed = commit_read_if_needed(cur_expr, false);
        const bool opt_replaced =
            committed ? cur_expr.in_optional_chain : cur_expr.opt_chain_replaced;
        if (opt_replaced) {
          add_text_edit(lparen_start, lparen_start, "?.");
        }
        std::vector<ArgSpan> args;
        const std::uint32_t end = parse_arguments(args);
        for (const auto& a : args) append_edits(a.edits);
        const bool was_opt = cur_expr.in_optional_chain;
        cur_expr = ExprInfo{cur_expr.start, end};
        cur_expr.is_call_result = true;
        cur_expr.in_optional_chain = was_opt;
        continue;
      }

      if (cur_.type == TokType::TemplateNoSub || cur_.type == TokType::TemplateHead) {
        commit_read_if_needed(cur_expr, false);
        const ExprInfo tpl = parse_template_literal();
        cur_expr = ExprInfo{cur_expr.start, tpl.end};
        continue;
      }

      break;
    }
    return cur_expr;
  }

  ExprInfo parse_new_expression(bool allow_calls = true) {
    DepthGuard depth(this);
    if (!depth.ok()) return ExprInfo{cur_.start, cur_.start};
    const std::uint32_t start = cur_.start;
    next(true);  // 'new'
    if (is_punct(".")) {
      next(false);
      const Token id = next(false);
      return parse_member_or_call_chain(ExprInfo{start, id.end}, allow_calls);
    }
    push_edit_list();
    ExprInfo callee;
    if (is_kw("new")) {
      callee = parse_new_expression(false);
    } else {
      const ExprInfo base = parse_primary_expression();
      callee = parse_member_or_call_chain(base, false);
    }
    commit_read_if_needed(callee);
    const EditSpan callee_edits = pop_edit_list();
    if (callee_edits.head != -1 && edits_[callee_edits.head].start == callee.start) {
      EditNode n;
      n.kind = EditKind::ParenWrap;
      n.start = callee.start;
      n.end = callee.end;
      n.children = callee_edits;
      add_edit(n);
    } else {
      append_edits(callee_edits);
    }
    if (is_punct("(")) {
      std::vector<ArgSpan> args;
      const std::uint32_t end = parse_arguments(args);
      for (const auto& a : args) append_edits(a.edits);
      return parse_member_or_call_chain(ExprInfo{start, end}, allow_calls);
    }
    return ExprInfo{start, callee.end};
  }

  ExprInfo parse_left_hand_side_expression(bool allow_calls = true, bool in_for_header = false) {
    if (is_kw("new")) return parse_new_expression(allow_calls);
    const ExprInfo base = parse_primary_expression(in_for_header);
    return parse_member_or_call_chain(base, allow_calls);
  }

  ExprInfo parse_update_expression(bool is_stmt_start = false, bool in_for_header = false) {
    if (cur_.type == TokType::Punct && is_update_op(val(cur_))) {
      const Token op = next(true);
      const ExprInfo operand = parse_unary_expression(false, false);
      if (operand.is_trapped_member) append_edits(operand.base_edits);
      else if (operand.is_computed_member) {
        append_edits(operand.base_edits);
        append_edits(operand.idx_edits);
      }
      return ExprInfo{op.start, operand.end};
    }
    const ExprInfo lhs = parse_left_hand_side_expression(true, in_for_header);
    if (!cur_.line_before && cur_.type == TokType::Punct && is_update_op(val(cur_))) {
      const Token op = next(false);
      if (lhs.is_trapped_member) append_edits(lhs.base_edits);
      else if (lhs.is_computed_member) {
        append_edits(lhs.base_edits);
        append_edits(lhs.idx_edits);
      }
      return ExprInfo{lhs.start, op.end};
    }
    (void)is_stmt_start;
    return lhs;
  }

  ExprInfo parse_unary_expression(bool is_stmt_start = false, bool in_for_header = false) {
    DepthGuard depth(this);
    if (!depth.ok()) return ExprInfo{cur_.start, cur_.start};
    if ((cur_.type == TokType::Punct && is_unary_punct(val(cur_))) ||
        (cur_.type == TokType::Ident && is_unary_kw(val(cur_))) || is_kw("await")) {
      const Token op = next(true);
      const std::string_view op_v = val(op);
      if (op_v == "typeof" && cur_.type == TokType::Ident) {
        const std::uint8_t tb = trapped_member_bit(val(cur_));
        if (tb != TRAP_NONE) {
          const Token after = peek_after_cur(false);
          const std::string_view av = val(after);
          const bool is_bare =
              after.type != TokType::Punct || (av != "." && av != "?." && av != "[");
          if (is_bare) {
            const Token id = next(false);
            EditNode n;
            n.kind = EditKind::TypeofTrap;
            n.start = op.start;
            n.end = id.end;
            n.scope_id = current_scope_;
            n.trap_bit = tb;
            n.flags = is_stmt_start ? 4u : 0u;
            add_edit(n);
            return ExprInfo{op.start, id.end};
          }
        }
      }
      const ExprInfo sub = parse_unary_expression(false, false);
      if (op_v == "delete" && sub.is_trapped_member) {
        append_edits(sub.base_edits);
      } else if (op_v == "delete" && sub.is_computed_member) {
        append_edits(sub.base_edits);
        append_edits(sub.idx_edits);
      } else {
        commit_read_if_needed(sub, false);
      }
      return ExprInfo{op.start, sub.end};
    }
    return parse_update_expression(is_stmt_start, in_for_header);
  }

  ExprInfo parse_binary_expression(int min_prec, bool allow_in = true,
                                   bool is_stmt_start = false, bool in_for_header = false) {
    DepthGuard depth(this);
    if (!depth.ok()) return ExprInfo{cur_.start, cur_.start};
    ExprInfo left = parse_unary_expression(is_stmt_start, in_for_header);
    if (depth_exceeded_) return left;
    const int first_prec = binary_precedence(cur_.type, val(cur_));
    if (first_prec >= 0 && (allow_in || val(cur_) != "in")) {
      commit_read_if_needed(left, false);
    }
    while (!depth_exceeded_) {
      const int prec = binary_precedence(cur_.type, val(cur_));
      if (prec < 0 || (!allow_in && val(cur_) == "in") || prec < min_prec) break;
      const Token op = next(true);
      const int next_min = (val(op) == "**") ? prec : prec + 1;
      const ExprInfo right = parse_binary_expression(next_min, allow_in, false, false);
      commit_read_if_needed(right, false);
      left = ExprInfo{left.start, right.end};
    }
    return left;
  }

  ExprInfo parse_assignment_expression(bool allow_in = true, bool is_stmt_start = false,
                                       bool in_for_header = false) {
    DepthGuard depth(this);
    if (!depth.ok()) return ExprInfo{cur_.start, cur_.start};
    std::uint32_t outer_start = cur_.start;
    bool chained = false;
    while (cur_.type != TokType::Eof && !depth_exceeded_) {
      if (is_kw("yield")) {
        const Token y = next(true);
        if (!chained) outer_start = y.start;
        if (!cur_.line_before && is_punct("*")) {
          next(true);
          chained = true;
          is_stmt_start = false;
          in_for_header = false;
          continue;
        }
        if (!cur_.line_before && cur_.type != TokType::Eof && !is_punct(";") && !is_punct("}") &&
            !is_punct(")") && !is_punct("]") && !is_punct(",") && !is_punct(":")) {
          chained = true;
          is_stmt_start = false;
          in_for_header = false;
          continue;
        }
        return ExprInfo{outer_start, y.end};
      }

      push_edit_list();
      const ExprInfo left = parse_binary_expression(1, allow_in, is_stmt_start, in_for_header);
      const EditSpan lhs_edits = pop_edit_list();
      if (!chained) outer_start = left.start;
      if (depth_exceeded_) return ExprInfo{outer_start, left.end};

      if (cur_.type == TokType::Punct && is_assign_op(val(cur_))) {
        const Token op = next(true);
        const std::string_view op_v = val(op);

        const bool is_destruct_loc =
            (left.is_destruct_obj || (left.is_parenthesized && left.inner_is_destruct_obj)) &&
            left.has_location_key && op_v == "=";
        if (is_destruct_loc) {
          append_edits(lhs_edits);
          push_edit_list();
          const ExprInfo rhs = parse_assignment_expression(allow_in);
          const EditSpan rhs_edits = pop_edit_list();
          EditNode n;
          n.kind = EditKind::WrapLoc;
          n.start = rhs.start;
          n.end = rhs.end;
          n.children = rhs_edits;
          add_edit(n);
          return ExprInfo{outer_start, rhs.end};
        }

        if (left.is_trapped_member && left.trapped_prop == TRAP_LOCATION && !left.optional &&
            (op_v == "=" || op_v == "+=")) {
          push_edit_list();
          const ExprInfo rhs = parse_assignment_expression(allow_in);
          const EditSpan rhs_edits = pop_edit_list();
          // Pack base and rhs into two child nodes or store base as extra_args_[idx]
          const std::uint32_t pair_off = static_cast<std::uint32_t>(extra_args_.size());
          extra_args_.push_back(ArgSpan{left.base_start, left.base_end, false, left.base_edits});
          extra_args_.push_back(ArgSpan{rhs.start, rhs.end, false, rhs_edits});
          EditNode n;
          n.kind = EditKind::SetLocMember;
          n.start = left.start;
          n.end = rhs.end;
          n.extra_off = pair_off;
          n.extra_count = 2;
          n.flags = (op_v == "+=") ? 1u : 0u;
          add_edit(n);
          return ExprInfo{outer_start, rhs.end};
        }

        if (left.is_computed_member && !left.idx_is_eval_lit && !left.optional && (op_v == "=" || op_v == "+=")) {
          push_edit_list();
          const ExprInfo rhs = parse_assignment_expression(allow_in);
          const EditSpan rhs_edits = pop_edit_list();
          const std::uint32_t off = static_cast<std::uint32_t>(extra_args_.size());
          extra_args_.push_back(ArgSpan{left.base_start, left.base_end, false, left.base_edits});
          extra_args_.push_back(ArgSpan{left.idx_start, left.idx_end, false, left.idx_edits});
          extra_args_.push_back(ArgSpan{rhs.start, rhs.end, false, rhs_edits});
          EditNode n;
          n.kind = EditKind::SetPropMember;
          n.start = left.start;
          n.end = rhs.end;
          n.extra_off = off;
          n.extra_count = 3;
          n.flags = ((op_v == "+=") ? 1u : 0u) | (left.idx_has_comma ? 4u : 0u);
          add_edit(n);
          return ExprInfo{outer_start, rhs.end};
        }

        if (left.bare_ident == TRAP_LOCATION && (op_v == "=" || op_v == "+=")) {
          push_edit_list();
          const ExprInfo rhs = parse_assignment_expression(allow_in);
          const EditSpan rhs_edits = pop_edit_list();
          EditNode n;
          n.kind = EditKind::SetLocBare;
          n.start = left.start;
          n.end = rhs.end;
          n.sub_start = rhs.start;
          n.sub_end = rhs.end;
          n.children = rhs_edits;
          n.text_off = left.start;
          n.text_len = left.end - left.start;
          n.scope_id = left.bare_scope;
          n.flags = ((op_v == "+=") ? 1u : 0u) | (is_stmt_start ? 4u : 0u);
          add_edit(n);
          return ExprInfo{outer_start, rhs.end};
        }

        if (left.is_trapped_member) append_edits(left.base_edits);
        else if (left.is_computed_member) {
          append_edits(left.base_edits);
          append_edits(left.idx_edits);
        } else append_edits(lhs_edits);
        chained = true;
        is_stmt_start = false;
        in_for_header = false;
        continue;
      }

      append_edits(lhs_edits);
      if (is_punct("?")) {
        commit_read_if_needed(left, false);
        next(true);
        parse_assignment_expression(true);
        match_punct(":", true);
        chained = true;
        is_stmt_start = false;
        in_for_header = false;
        continue;
      }
      if (!chained && in_for_header && (is_kw("of") || is_kw("in"))) {
        if (left.is_trapped_member) append_edits(left.base_edits);
        else if (left.is_computed_member) {
          append_edits(left.base_edits);
          append_edits(left.idx_edits);
        }
        return left;
      }
      commit_read_if_needed(left, false);
      if (chained) return ExprInfo{outer_start, left.end};
      return left;
    }
    return ExprInfo{outer_start, cur_.end};
  }

  ExprInfo parse_expression(bool allow_in = true, bool is_stmt_start = false,
                            bool in_for_header = false) {
    ExprInfo first = parse_assignment_expression(allow_in, is_stmt_start, in_for_header);
    while (is_punct(",")) {
      next(true);
      const ExprInfo item = parse_assignment_expression(allow_in, false, false);
      first = ExprInfo{first.start, item.end};
      first.has_comma = true;
    }
    return first;
  }

  void parse_var_declaration(DeclKind kind) {
    next(true);
    while (cur_.type != TokType::Eof) {
      PatInfo pat;
      parse_pattern(pat, true);
      declare_binding_bit(pat.trapped_mask, kind);
      if (is_punct("=")) {
        next(true);
        push_edit_list();
        const ExprInfo rhs_span = parse_assignment_expression(true);
        const EditSpan rhs_edits = pop_edit_list();
        if (pat.has_location_key) {
          EditNode n;
          n.kind = EditKind::WrapLoc;
          n.start = rhs_span.start;
          n.end = rhs_span.end;
          n.children = rhs_edits;
          add_edit(n);
        } else {
          append_edits(rhs_edits);
        }
      }
      if (!match_punct(",", true)) break;
    }
  }

  void parse_function_declaration() {
    next(true);
    if (is_punct("*")) next(true);
    if (cur_.type == TokType::Ident) {
      declare_binding(val(next(true)), DeclKind::HoistedFn);
    }
    enter_scope(SCOPE_FUNCTION);
    if (is_punct("(")) parse_parameter_list();
    if (is_punct("{")) parse_block_statement(false);
    exit_scope();
  }

  void parse_class_declaration() {
    next(true);
    if (cur_.type == TokType::Ident && !is_kw("extends")) {
      declare_binding(val(next(true)), DeclKind::Let);
    }
    if (is_kw("extends")) {
      next(true);
      commit_read_if_needed(parse_left_hand_side_expression(true));
    }
    enter_scope(SCOPE_BLOCK);
    if (is_punct("{")) parse_class_body();
    exit_scope();
  }

  void parse_import_attributes_if_present() {
    if ((is_kw("with") || is_kw("assert")) && !cur_.line_before) {
      const Token after = peek_after_cur(true);
      if (tok_.tok_is_punct(after, "{")) {
        next(true);
        next(true);
        int depth = 1;
        while (cur_.type != TokType::Eof && depth > 0) {
          if (is_punct("{")) depth += 1;
          else if (is_punct("}")) depth -= 1;
          next(true);
        }
      }
    }
  }

  void rewrite_specifier_token(const Token& tok) {
    if (tok.type != TokType::String) return;
    const std::string_view decoded = val(tok);
    if (!is_url_like_specifier(decoded)) return;
    const auto abs = resolve_reference(decoded, doc_base_);
    if (!abs) return;
    const std::string proxied =
        proxy_url(opts_.proxy_base, opts_.proxy_prefix, opts_.token, *abs, opts_.encode_target);
    if (proxied == decoded) return;
    const std::string lit = encode_js_string_literal(proxied, tok.quote);
    EditNode n;
    n.kind = EditKind::Text;
    n.start = tok.start;
    n.end = tok.end;
    n.text_off = intern_text(lit);
    n.text_len = static_cast<std::uint32_t>(lit.size());
    add_edit(n);
  }

  void parse_import_statement() {
    const Token start_tok = next(true);
    if (is_punct("(") || is_punct(".")) {
      ExprInfo base;
      base.start = start_tok.start;
      base.end = start_tok.end;
      base.is_import_kw = true;
      const ExprInfo expr = parse_member_or_call_chain(base, true);
      commit_read_if_needed(expr, false);
      while (cur_.type != TokType::Eof) {
        const int prec = binary_precedence(cur_.type, val(cur_));
        if (prec >= 0) {
          const Token op = next(true);
          const int next_min = (val(op) == "**") ? prec : prec + 1;
          const ExprInfo right = parse_binary_expression(next_min);
          commit_read_if_needed(right, false);
          continue;
        }
        if (is_punct("?")) {
          next(true);
          parse_assignment_expression(true);
          match_punct(":", true);
          parse_assignment_expression(true);
          continue;
        }
        if (is_punct(",")) {
          next(true);
          parse_assignment_expression(true);
          continue;
        }
        break;
      }
      consume_semicolon();
      return;
    }

    if (cur_.type == TokType::String) {
      rewrite_specifier_token(next(false));
      parse_import_attributes_if_present();
      consume_semicolon();
      return;
    }

    if (is_kw("source") || is_kw("defer")) {
      const Token after = peek_after_cur(true);
      if (val(after) != "from" && val(after) != ",") {
        next(true);
      }
    }

    while (cur_.type != TokType::Eof && !is_kw("from") && !is_punct(";")) {
      if (is_punct("{")) {
        next(true);
        while (cur_.type != TokType::Eof && !is_punct("}")) {
          if (cur_.type == TokType::Ident || cur_.type == TokType::String) {
            const Token imported = next(true);
            if (is_kw("as")) {
              next(true);
              if (cur_.type == TokType::Ident) declare_binding(val(next(true)), DeclKind::Import);
            } else if (imported.type == TokType::Ident) {
              declare_binding(val(imported), DeclKind::Import);
            }
          } else {
            next(true);
          }
          match_punct(",", true);
        }
        match_punct("}", true);
      } else if (is_punct("*")) {
        next(true);
        if (is_kw("as")) {
          next(true);
          if (cur_.type == TokType::Ident) declare_binding(val(next(true)), DeclKind::Import);
        }
      } else if (cur_.type == TokType::Ident) {
        declare_binding(val(next(true)), DeclKind::Import);
      } else {
        next(true);
      }
      match_punct(",", true);
    }

    if (is_kw("from")) {
      next(true);
      if (cur_.type == TokType::String) {
        rewrite_specifier_token(next(false));
      }
    }
    parse_import_attributes_if_present();
    consume_semicolon();
  }

  void parse_export_statement() {
    next(true);
    if (is_kw("default")) {
      next(true);
      if (is_kw("async")) {
        const Token after = peek_after_cur(true);
        if (val(after) == "function" && !after.line_before) {
          next(true);
          parse_function_declaration();
          return;
        }
      }
      if (is_kw("function")) {
        parse_function_declaration();
        return;
      }
      if (is_kw("class")) {
        parse_class_declaration();
        return;
      }
      parse_assignment_expression(true);
      consume_semicolon();
      return;
    }

    if (is_punct("*")) {
      next(true);
      if (is_kw("as")) {
        next(true);
        if (cur_.type == TokType::Ident || cur_.type == TokType::String) next(true);
      }
      if (is_kw("from")) {
        next(true);
        if (cur_.type == TokType::String) rewrite_specifier_token(next(false));
      }
      parse_import_attributes_if_present();
      consume_semicolon();
      return;
    }

    if (is_punct("{")) {
      next(true);
      while (cur_.type != TokType::Eof && !is_punct("}")) next(true);
      match_punct("}", true);
      if (is_kw("from")) {
        next(true);
        if (cur_.type == TokType::String) rewrite_specifier_token(next(false));
        parse_import_attributes_if_present();
      }
      consume_semicolon();
      return;
    }

    if (is_kw("var")) { parse_var_declaration(DeclKind::Var); consume_semicolon(); return; }
    if (is_kw("let") || is_kw("const")) {
      parse_var_declaration(DeclKind::Let);
      consume_semicolon();
      return;
    }
    if (is_kw("async")) {
      const Token after = peek_after_cur(true);
      if (val(after) == "function" && !after.line_before) {
        next(true);
        parse_function_declaration();
        return;
      }
    }
    if (is_kw("function")) { parse_function_declaration(); return; }
    if (is_kw("class")) { parse_class_declaration(); return; }

    parse_statement(false);
  }

  std::uint32_t parse_block_statement(bool create_scope = true) {
    match_punct("{", true);
    if (create_scope) enter_scope(SCOPE_BLOCK);
    bool prev_ended_without_semi = false;
    while (cur_.type != TokType::Eof && !is_punct("}")) {
      prev_ended_without_semi = parse_statement(prev_ended_without_semi);
    }
    Token close;
    const std::uint32_t end = match_punct("}", true, &close) ? close.end : cur_.start;
    if (create_scope) exit_scope();
    return end;
  }

  bool is_let_declaration_start() {
    const Token after = peek_after_cur(true);
    if (after.type == TokType::Punct) {
      const std::string_view av = val(after);
      return av == "{" || av == "[";
    }
    if (after.type == TokType::Ident) {
      const std::string_view av = val(after);
      return !after.line_before && av != "in" && av != "instanceof";
    }
    return false;
  }

  bool parse_statement(bool prev_ended_without_semi = false) {
    DepthGuard depth(this);
    if (!depth.ok()) return false;
    if (is_punct(";")) {
      next(true);
      return false;
    }
    if (is_punct("{")) {
      parse_block_statement(true);
      return false;
    }
    if (is_kw("import")) {
      parse_import_statement();
      return false;
    }
    if (is_kw("export")) {
      parse_export_statement();
      return false;
    }
    if (is_kw("var") || is_kw("const") || (is_kw("let") && is_let_declaration_start())) {
      const DeclKind kind = is_kw("var") ? DeclKind::Var : DeclKind::Let;
      parse_var_declaration(kind);
      const bool had_semi = is_punct(";");
      consume_semicolon();
      return !had_semi;
    }
    if (is_kw("async")) {
      const Token after = peek_after_cur(true);
      if (after.type == TokType::Ident && val(after) == "function" && !after.line_before) {
        next(true);
        parse_function_declaration();
        return false;
      }
    }
    if (is_kw("function")) {
      parse_function_declaration();
      return false;
    }
    if (is_kw("class")) {
      parse_class_declaration();
      return false;
    }
    if (is_kw("if")) {
      next(true);
      if (is_punct("(")) {
        next(true);
        parse_expression(true);
        match_punct(")", true);
      }
      parse_statement(false);
      if (is_kw("else")) {
        next(true);
        parse_statement(false);
      }
      return false;
    }
    if (is_kw("while")) {
      next(true);
      if (is_punct("(")) {
        next(true);
        parse_expression(true);
        match_punct(")", true);
      }
      parse_statement(false);
      return false;
    }
    if (is_kw("do")) {
      next(true);
      parse_statement(false);
      if (is_kw("while")) {
        next(true);
        if (is_punct("(")) {
          next(true);
          parse_expression(true);
          match_punct(")", true);
        }
      }
      const bool had_semi = is_punct(";");
      consume_semicolon();
      return !had_semi;
    }
    if (is_kw("for")) {
      next(true);
      if (is_kw("await")) next(true);
      enter_scope(SCOPE_BLOCK);
      if (is_punct("(")) {
        next(true);
        if (!is_punct(";")) {
          if (is_kw("var") || is_kw("const") || (is_kw("let") && is_let_declaration_start())) {
            const DeclKind kind = is_kw("var") ? DeclKind::Var : DeclKind::Let;
            next(true);
            PatInfo pat;
            parse_pattern(pat, true);
            declare_binding_bit(pat.trapped_mask, kind);
            if (is_kw("of") || is_kw("in")) {
              next(true);
              parse_expression(true);
            } else {
              if (is_punct("=")) {
                next(true);
                push_edit_list();
                const ExprInfo rhs_span = parse_assignment_expression(false);
                const EditSpan rhs_edits = pop_edit_list();
                if (pat.has_location_key) {
                  EditNode n;
                  n.kind = EditKind::WrapLoc;
                  n.start = rhs_span.start;
                  n.end = rhs_span.end;
                  n.children = rhs_edits;
                  add_edit(n);
                } else {
                  append_edits(rhs_edits);
                }
              }
              while (match_punct(",", true)) {
                PatInfo p2;
                parse_pattern(p2, true);
                declare_binding_bit(p2.trapped_mask, kind);
                if (is_punct("=")) {
                  next(true);
                  parse_assignment_expression(false);
                }
              }
              if (match_punct(";", true)) {
                if (!is_punct(";")) parse_expression(true);
                if (match_punct(";", true) && !is_punct(")")) parse_expression(true);
              }
            }
          } else {
            parse_expression(false, false, true);
            if (is_kw("of") || is_kw("in")) {
              next(true);
              parse_expression(true);
            } else if (match_punct(";", true)) {
              if (!is_punct(";")) parse_expression(true);
              if (match_punct(";", true) && !is_punct(")")) parse_expression(true);
            }
          }
        } else {
          next(true);
          if (!is_punct(";")) parse_expression(true);
          if (match_punct(";", true) && !is_punct(")")) parse_expression(true);
        }
        match_punct(")", true);
      }
      parse_statement(false);
      exit_scope();
      return false;
    }
    if (is_kw("switch")) {
      next(true);
      if (is_punct("(")) {
        next(true);
        parse_expression(true);
        match_punct(")", true);
      }
      match_punct("{", true);
      enter_scope(SCOPE_BLOCK);
      while (cur_.type != TokType::Eof && !is_punct("}")) {
        if (is_kw("case")) {
          next(true);
          parse_expression(true);
          match_punct(":", true);
        } else if (is_kw("default")) {
          next(true);
          match_punct(":", true);
        } else {
          parse_statement(false);
        }
      }
      match_punct("}", true);
      exit_scope();
      return false;
    }
    if (is_kw("try")) {
      next(true);
      if (is_punct("{")) parse_block_statement(true);
      if (is_kw("catch")) {
        next(true);
        enter_scope(SCOPE_BLOCK);
        if (is_punct("(")) {
          next(true);
          PatInfo pat;
          parse_pattern(pat, true);
          declare_binding_bit(pat.trapped_mask, DeclKind::Let);
          match_punct(")", true);
        }
        if (is_punct("{")) parse_block_statement(false);
        exit_scope();
      }
      if (is_kw("finally") && peek_after_cur(true).type != TokType::Eof) {
        next(true);
        if (is_punct("{")) parse_block_statement(true);
      }
      return false;
    }
    if (is_kw("with")) {
      next(true);
      if (is_punct("(")) {
        next(true);
        parse_expression(true);
        match_punct(")", true);
      }
      parse_statement(false);
      return false;
    }
    if (is_kw("return") || is_kw("throw")) {
      next(true);
      if (!cur_.line_before && cur_.type != TokType::Eof && !is_punct(";") && !is_punct("}")) {
        parse_expression(true);
      }
      const bool had_semi = is_punct(";");
      consume_semicolon();
      return !had_semi;
    }
    if (is_kw("break") || is_kw("continue")) {
      next(true);
      if (!cur_.line_before && cur_.type == TokType::Ident) next(false);
      const bool had_semi = is_punct(";");
      consume_semicolon();
      return !had_semi;
    }
    if (is_kw("debugger")) {
      next(false);
      const bool had_semi = is_punct(";");
      consume_semicolon();
      return !had_semi;
    }
    if (cur_.type == TokType::Ident) {
      const Token after = peek_after_cur(true);
      if (tok_.tok_is_punct(after, ":")) {
        next(false);
        next(true);
        return parse_statement(false);
      }
    }

    const std::uint32_t before_pos = cur_.start;
    parse_expression(true, prev_ended_without_semi);
    if (cur_.start == before_pos && cur_.type != TokType::Eof) {
      next(true);
      return false;
    }
    const bool had_semi = is_punct(";");
    consume_semicolon();
    return !had_semi;
  }

  static bool is_ident_boundary_byte(char ch) {
    const unsigned char c = static_cast<unsigned char>(ch);
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$' || c >= 0x80;
  }

  void render_range(std::uint32_t start, std::uint32_t end, const EditSpan& span,
                    std::string& out) const {
    if (span.head == -1) {
      out.append(src_.data() + start, end - start);
      return;
    }
    const std::size_t range_begin = out.size();
    std::uint32_t cursor = start;
    bool emitted_edit = false;
    std::int32_t idx = span.head;
    while (idx != -1) {
      const EditNode& e = edits_[idx];
      idx = e.next;
      if (e.start < cursor || e.end > end) continue;
      if (e.start > cursor) {
        if (emitted_edit && out.size() > range_begin &&
            is_ident_boundary_byte(out.back()) &&
            is_ident_boundary_byte(src_[cursor])) {
          out.push_back(' ');
        }
        out.append(src_.data() + cursor, e.start - cursor);
      }
      const std::size_t before_edit = out.size();
      render_edit(e, out);
      if (before_edit > range_begin && out.size() > before_edit &&
          is_ident_boundary_byte(out[before_edit - 1]) &&
          is_ident_boundary_byte(out[before_edit])) {
        out.insert(before_edit, 1, ' ');
      }
      emitted_edit = true;
      cursor = e.end;
    }
    if (end > cursor) {
      if (emitted_edit && out.size() > range_begin &&
          is_ident_boundary_byte(out.back()) &&
          is_ident_boundary_byte(src_[cursor])) {
        out.push_back(' ');
      }
      out.append(src_.data() + cursor, end - cursor);
    }
  }

  void render_edit(const EditNode& e, std::string& out) const {
    switch (e.kind) {
      case EditKind::Text: {
        out.append(get_text(e.text_off, e.text_len));
        break;
      }
      case EditKind::WrapLoc: {
        out.append(rt_);
        out.append(".wrapLoc(");
        render_range(e.start, e.end, e.children, out);
        out.push_back(')');
        break;
      }
      case EditKind::Shorthand: {
        if (is_shadowed(e.scope_id, e.trap_bit)) {
          out.append(src_.data() + e.start, e.end - e.start);
        } else {
          const std::string_view name = trap_bit_name(e.trap_bit);
          out.append(name);
          out.append(": ");
          out.append(rt_);
          out.push_back('.');
          out.append(trap_helper_check(e.trap_bit));
          out.push_back('(');
          out.append(name);
          out.push_back(')');
        }
        break;
      }
      case EditKind::BareTrap: {
        if (is_shadowed(e.scope_id, e.trap_bit)) {
          out.append(src_.data() + e.start, e.end - e.start);
        } else {
          const bool wrap_new = (e.flags & 2u) != 0;
          if (wrap_new) out.push_back('(');
          out.append(rt_);
          out.push_back('.');
          out.append(trap_helper_check(e.trap_bit));
          out.push_back('(');
          out.append(src_.data() + e.start, e.end - e.start);
          out.push_back(')');
          if (wrap_new) out.push_back(')');
        }
        break;
      }
      case EditKind::ParenWrap: {
        out.push_back('(');
        render_range(e.start, e.end, e.children, out);
        out.push_back(')');
        break;
      }
      case EditKind::TrappedMember: {
        const bool optional = (e.flags & 1u) != 0;
        const bool wrap_new = (e.flags & 2u) != 0;
        if (wrap_new) out.push_back('(');
        out.append(rt_);
        out.push_back('.');
        out.append(trap_helper_get(e.trap_bit, optional));
        out.push_back('(');
        render_range(e.sub_start, e.sub_end, e.children, out);
        out.push_back(')');
        if (wrap_new) out.push_back(')');
        break;
      }
      case EditKind::ComputedMember: {
        const ArgSpan& base = extra_args_[e.extra_off];
        const ArgSpan& idx = extra_args_[e.extra_off + 1];
        const bool optional = (e.flags & 1u) != 0;
        const bool wrap_new = (e.flags & 2u) != 0;
        const bool idx_has_comma = (e.flags & 4u) != 0;
        const bool idx_eval_lit = (e.flags & 8u) != 0;
        if (wrap_new) out.push_back('(');
        out.append(rt_);
        if (optional) {
          out.append(".optGet(");
          render_range(base.start, base.end, base.edits, out);
          out.append(")?.(");
        } else {
          out.append(".getProp(");
          render_range(base.start, base.end, base.edits, out);
          out.append(", ");
        }
        if (idx_eval_lit) {
          out.append("\"eval\"");
        } else {
          if (idx_has_comma) out.push_back('(');
          render_range(idx.start, idx.end, idx.edits, out);
          if (idx_has_comma) out.push_back(')');
        }
        out.push_back(')');
        if (wrap_new) out.push_back(')');
        break;
      }
      case EditKind::SetPropMember: {
        const ArgSpan& base = extra_args_[e.extra_off];
        const ArgSpan& idx = extra_args_[e.extra_off + 1];
        const ArgSpan& rhs = extra_args_[e.extra_off + 2];
        const bool is_add = (e.flags & 1u) != 0;
        const bool idx_has_comma = (e.flags & 4u) != 0;
        out.append(rt_);
        out.append(is_add ? ".addProp(" : ".setProp(");
        render_range(base.start, base.end, base.edits, out);
        out.append(", ");
        if (idx_has_comma) out.push_back('(');
        render_range(idx.start, idx.end, idx.edits, out);
        if (idx_has_comma) out.push_back(')');
        out.append(", ");
        render_range(rhs.start, rhs.end, rhs.edits, out);
        out.push_back(')');
        break;
      }
      case EditKind::CallProp: {
        const ArgSpan& base = extra_args_[e.extra_off];
        const ArgSpan& idx = extra_args_[e.extra_off + 1];
        const bool base_opt = (e.flags & 1u) != 0;
        const bool call_opt = (e.flags & 2u) != 0;
        const bool idx_has_comma = (e.flags & 4u) != 0;
        const bool idx_eval_lit = (e.flags & 8u) != 0;
        out.append(rt_);
        if (base_opt && call_opt) {
          out.append(".optCallMaybe(");
          render_range(base.start, base.end, base.edits, out);
          out.append(")?.(");
          if (idx_eval_lit) {
            out.append("\"eval\"");
          } else {
            if (idx_has_comma) out.push_back('(');
            render_range(idx.start, idx.end, idx.edits, out);
            if (idx_has_comma) out.push_back(')');
          }
          out.append(")?.(");
          for (std::uint32_t k = 2; k < e.extra_count; ++k) {
            const ArgSpan& a = extra_args_[e.extra_off + k];
            if (k > 2) out.append(", ");
            if (a.is_spread) out.append("...");
            render_range(a.start, a.end, a.edits, out);
          }
          out.push_back(')');
        } else if (base_opt) {
          out.append(".optCall(");
          render_range(base.start, base.end, base.edits, out);
          out.append(")?.(");
          if (idx_eval_lit) {
            out.append("\"eval\"");
          } else {
            if (idx_has_comma) out.push_back('(');
            render_range(idx.start, idx.end, idx.edits, out);
            if (idx_has_comma) out.push_back(')');
          }
          for (std::uint32_t k = 2; k < e.extra_count; ++k) {
            const ArgSpan& a = extra_args_[e.extra_off + k];
            out.append(", ");
            if (a.is_spread) out.append("...");
            render_range(a.start, a.end, a.edits, out);
          }
          out.push_back(')');
        } else if (call_opt) {
          out.append(".callPropMaybeFn(");
          render_range(base.start, base.end, base.edits, out);
          out.append(", ");
          if (idx_eval_lit) {
            out.append("\"eval\"");
          } else {
            if (idx_has_comma) out.push_back('(');
            render_range(idx.start, idx.end, idx.edits, out);
            if (idx_has_comma) out.push_back(')');
          }
          out.append(")?.(");
          for (std::uint32_t k = 2; k < e.extra_count; ++k) {
            const ArgSpan& a = extra_args_[e.extra_off + k];
            if (k > 2) out.append(", ");
            if (a.is_spread) out.append("...");
            render_range(a.start, a.end, a.edits, out);
          }
          out.push_back(')');
        } else {
          out.append(".callProp(");
          render_range(base.start, base.end, base.edits, out);
          out.append(", ");
          if (idx_eval_lit) {
            out.append("\"eval\"");
          } else {
            if (idx_has_comma) out.push_back('(');
            render_range(idx.start, idx.end, idx.edits, out);
            if (idx_has_comma) out.push_back(')');
          }
          for (std::uint32_t k = 2; k < e.extra_count; ++k) {
            const ArgSpan& a = extra_args_[e.extra_off + k];
            out.append(", ");
            if (a.is_spread) out.append("...");
            render_range(a.start, a.end, a.edits, out);
          }
          out.push_back(')');
        }
        break;
      }
      case EditKind::ImportUrl: {
        out.append(rt_);
        out.append(".importUrl(");
        render_range(e.start, e.end, e.children, out);
        out.append(", ");
        out.append(base_url_json_);
        out.push_back(')');
        break;
      }
      case EditKind::MetaResolve: {
        out.append(rt_);
        out.append(".metaResolve(import.meta, ");
        render_range(e.sub_start, e.sub_end, e.children, out);
        out.append(", ");
        out.append(base_url_json_);
        for (std::uint32_t k = 0; k < e.extra_count; ++k) {
          const ArgSpan& ea = extra_args_[e.extra_off + k];
          out.append(", ");
          render_range(ea.start, ea.end, ea.edits, out);
        }
        out.push_back(')');
        break;
      }
      case EditKind::RewriteEval: {
        if (is_shadowed(e.scope_id, TRAP_EVAL)) {
          render_range(e.start, e.end, e.children, out);
        } else {
          out.append(rt_);
          out.append(".rewriteEval(");
          render_range(e.start, e.end, e.children, out);
          out.append(", ");
          out.append(base_url_json_);
          out.append(opts_.is_module ? ", true)" : ", false)");
        }
        break;
      }
      case EditKind::TypeofTrap: {
        if (is_shadowed(e.scope_id, e.trap_bit)) {
          out.append(src_.data() + e.start, e.end - e.start);
        } else {
          const std::string_view name = trap_bit_name(e.trap_bit);
          if ((e.flags & 4u) != 0) out.push_back(';');
          out.append("(typeof ");
          out.append(name);
          out.append(" === \"undefined\" ? \"undefined\" : typeof ");
          out.append(rt_);
          out.push_back('.');
          out.append(trap_helper_check(e.trap_bit));
          out.push_back('(');
          out.append(name);
          out.append("))");
        }
        break;
      }
      case EditKind::SetLocMember: {
        const ArgSpan& base = extra_args_[e.extra_off];
        const ArgSpan& rhs = extra_args_[e.extra_off + 1];
        const bool is_add = (e.flags & 1u) != 0;
        out.append(rt_);
        out.append(is_add ? ".addLoc(" : ".setLoc(");
        render_range(base.start, base.end, base.edits, out);
        out.append(", ");
        render_range(rhs.start, rhs.end, rhs.edits, out);
        out.push_back(')');
        break;
      }
      case EditKind::SetLocBare: {
        const bool is_add = (e.flags & 1u) != 0;
        const bool need_asi_semi = (e.flags & 4u) != 0;
        const std::string_view op_str = is_add ? "+=" : "=";
        if (is_shadowed(e.scope_id, TRAP_LOCATION)) {
          out.append(src_.data() + e.text_off, e.text_len);
          out.push_back(' ');
          out.append(op_str);
          out.push_back(' ');
          render_range(e.sub_start, e.sub_end, e.children, out);
        } else {
          if (need_asi_semi) out.push_back(';');
          out.append("(location === ");
          out.append(rt_);
          out.append(".realLoc ? ");
          out.append(rt_);
          out.append(is_add ? ".addLocHref(" : ".setLocHref(");
          render_range(e.sub_start, e.sub_end, e.children, out);
          out.append(") : (location ");
          out.append(op_str);
          out.push_back(' ');
          render_range(e.sub_start, e.sub_end, e.children, out);
          out.append("))");
        }
        break;
      }
    }
  }

  std::string_view src_;
  const JsRewriteOptions& opts_;
  std::string_view rt_;
  std::string base_url_json_;
  DocumentBase doc_base_;
  Tokenizer tok_;
  Token cur_;
  std::vector<ScopeNode> scopes_;
  std::uint32_t current_scope_ = 0;
  std::vector<EditNode> edits_;
  std::vector<EditSpan> edit_stack_;
  std::vector<ArgSpan> extra_args_;
  std::string text_pool_;
  std::uint32_t depth_ = 0;
  bool depth_exceeded_ = false;
};

}  // namespace

std::string encode_json_string(std::string_view s) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() + 4);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20u) {
          out += "\\u00";
          out.push_back(kHex[c >> 4]);
          out.push_back(kHex[c & 0x0Fu]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

struct SimpleJs {
  enum class Kind { Bail, Unchanged, Rewritten };
  Kind kind = Kind::Bail;
  std::string text;
};

bool is_reserved_ident(std::string_view id) {
  switch (id.size()) {
    case 2:
      return id == "do" || id == "if" || id == "in" || id == "of";
    case 3:
      return id == "for" || id == "let" || id == "new" || id == "try" || id == "var" ||
             id == "int";
    case 4:
      return id == "case" || id == "else" || id == "enum" || id == "eval" || id == "this" ||
             id == "true" || id == "null" || id == "void" || id == "with";
    case 5:
      return id == "async" || id == "await" || id == "break" || id == "catch" || id == "class" ||
             id == "const" || id == "false" || id == "super" || id == "throw" || id == "while" ||
             id == "yield";
    case 6:
      return id == "delete" || id == "export" || id == "import" || id == "return" ||
             id == "static" || id == "switch" || id == "typeof";
    case 7:
      return id == "default" || id == "extends" || id == "finally" || id == "package" ||
             id == "private";
    case 8:
      return id == "continue" || id == "debugger" || id == "function";
    case 9:
      return id == "interface" || id == "protected" || id == "public";
    case 10:
      return id == "implements" || id == "instanceof";
    default:
      return false;
  }
}

char trap_kind_of(std::string_view id) {
  if (id == "location") return 'l';
  if (id == "top") return 't';
  if (id == "parent") return 'p';
  return 0;
}

std::string_view check_helper(char kind) {
  if (kind == 'l') return "checkLoc";
  if (kind == 't') return "checkTop";
  return "checkParent";
}

std::string_view get_helper(char kind) {
  if (kind == 'l') return "getLoc";
  if (kind == 't') return "getTop";
  return "getParent";
}

SimpleJs try_fast_simple_js(std::string_view src, const JsRewriteOptions& opts) {
  SimpleJs result;
  if (opts.is_module || opts.inline_event) return result;
  const std::string_view rt =
      opts.runtime_name.empty() ? std::string_view("__wh$") : opts.runtime_name;
  std::string out;
  out.reserve(src.size() + src.size() / 2 + 64);
  char expr_buf[512];
  std::size_t expr_len = 0;
  const std::size_t n = src.size();
  std::size_t i = 0;
  bool mutated = false;

  auto ident_start = [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
  };
  auto ident_cont = [&](unsigned char c) {
    return ident_start(c) || (c >= '0' && c <= '9');
  };
  auto copy_spaces = [&]() {
    while (i < n && src[i] == ' ') out.push_back(src[i++]);
  };
  auto read_ident = [&](std::string_view& id) {
    if (i >= n || !ident_start(static_cast<unsigned char>(src[i]))) return false;
    const std::size_t start = i++;
    while (i < n && ident_cont(static_cast<unsigned char>(src[i]))) ++i;
    id = src.substr(start, i - start);
    return true;
  };
  auto expr_append = [&](std::string_view s) -> bool {
    if (expr_len + s.size() > sizeof(expr_buf)) return false;
    if (!s.empty()) std::memcpy(expr_buf + expr_len, s.data(), s.size());
    expr_len += s.size();
    return true;
  };
  auto expr_push = [&](char c) -> bool {
    if (expr_len >= sizeof(expr_buf)) return false;
    expr_buf[expr_len++] = c;
    return true;
  };
  auto wrap_call = [&](std::string_view inner, std::string_view helper) -> bool {
    const std::size_t need = rt.size() + helper.size() + inner.size() + 3;
    if (need > sizeof(expr_buf)) return false;
    char tmp[512];
    std::size_t at = 0;
    std::memcpy(tmp + at, rt.data(), rt.size());
    at += rt.size();
    tmp[at++] = '.';
    std::memcpy(tmp + at, helper.data(), helper.size());
    at += helper.size();
    tmp[at++] = '(';
    if (!inner.empty()) {
      std::memcpy(tmp + at, inner.data(), inner.size());
      at += inner.size();
    }
    tmp[at++] = ')';
    std::memcpy(expr_buf, tmp, at);
    expr_len = at;
    mutated = true;
    return true;
  };

  auto parse_expr = [&]() -> bool {
    copy_spaces();
    if (i >= n) return false;
    if (src[i] == '"' || src[i] == '\'') {
      const char quote = src[i];
      const std::size_t start = i++;
      while (i < n && src[i] != quote) {
        if (src[i] == '\\') {
          ++i;
          if (i < n) ++i;
          continue;
        }
        if (src[i] == '\n' || src[i] == '\r') return false;
        ++i;
      }
      if (i < n && src[i] == quote) ++i;
      out.append(src.data() + start, i - start);
      return true;
    }
    std::string_view base;
    if (!read_ident(base) || is_reserved_ident(base)) return false;
    struct Prop {
      std::string_view name;
      char trap;
    };
    Prop props[8];
    int nprops = 0;
    while (i < n && src[i] == '.') {
      ++i;
      std::string_view prop;
      if (!read_ident(prop) || is_reserved_ident(prop)) return false;
      if (nprops == 8) return false;
      props[nprops++] = Prop{prop, trap_kind_of(prop)};
    }
    std::size_t look = i;
    while (look < n && src[look] == ' ') ++look;
    const char next = look < n ? src[look] : 0;
    if (next == '+' || next == '-' || next == '?' || next == '(' || next == '[' || next == '{' ||
        next == '!' || next == '~' || next == '*' || next == '/' || next == '%' || next == '&' ||
        next == '|' || next == '^' || next == '<' || next == '>' || next == ',' || next == ':') {
      return false;
    }
    const bool assign = next == '=';
    if (assign && nprops == 0 && trap_kind_of(base) != 0) return false;
    if (assign && nprops > 0 && props[nprops - 1].trap != 0) return false;

    expr_len = 0;
    const char base_trap = trap_kind_of(base);
    if (base_trap != 0) {
      if (!wrap_call(base, check_helper(base_trap))) return false;
    } else if (!expr_append(base)) {
      return false;
    }
    for (int p = 0; p < nprops; ++p) {
      if (props[p].trap != 0) {
        if (!wrap_call(std::string_view(expr_buf, expr_len), get_helper(props[p].trap))) return false;
      } else if (!expr_push('.') || !expr_append(props[p].name)) {
        return false;
      }
    }
    out.append(expr_buf, expr_len);
    return true;
  };

  bool have_prev = false;
  bool repeat_open = true;
  std::uint32_t prev_in_off = 0;
  std::uint32_t prev_in_len = 0;
  std::uint32_t prev_out_off = 0;
  std::uint32_t prev_out_len = 0;

  auto note_stmt = [&](std::size_t in_off, std::size_t out_off) {
    if (!repeat_open || i < in_off || out.size() < out_off) return;
    const auto in_len = static_cast<std::uint32_t>(i - in_off);
    const auto out_len = static_cast<std::uint32_t>(out.size() - out_off);
    if (in_len == 0 || out_len == 0) return;
    if (!have_prev) {
      prev_in_off = static_cast<std::uint32_t>(in_off);
      prev_in_len = in_len;
      prev_out_off = static_cast<std::uint32_t>(out_off);
      prev_out_len = out_len;
      have_prev = true;
      return;
    }
    repeat_open = false;
    if (in_len != prev_in_len || out_len != prev_out_len) return;
    if (std::memcmp(src.data() + prev_in_off, src.data() + in_off, in_len) != 0) return;
    if (std::memcmp(out.data() + prev_out_off, out.data() + out_off, out_len) != 0) return;
    std::size_t reps = 0;
    std::size_t j = prev_in_off;
    while (j + in_len <= n && std::memcmp(src.data() + prev_in_off, src.data() + j, in_len) == 0) {
      ++reps;
      j += in_len;
    }
    if (reps < 2) return;
    out.resize(static_cast<std::size_t>(prev_out_off) + reps * out_len);
    char* dst = out.data() + prev_out_off;
    std::size_t filled = 1;
    while (filled < reps) {
      const std::size_t chunk = filled < reps - filled ? filled : reps - filled;
      std::memcpy(dst + filled * out_len, dst, chunk * out_len);
      filled += chunk;
    }
    i = j;
  };

  while (i < n) {
    const std::size_t in_off = i;
    const std::size_t out_off = out.size();
    copy_spaces();
    if (i >= n) break;
    if (src[i] == ';') {
      out.push_back(';');
      ++i;
      note_stmt(in_off, out_off);
      continue;
    }
    if (i + 3 <= n && src[i] == 'v' && src[i + 1] == 'a' && src[i + 2] == 'r' &&
        (i + 3 == n || !ident_cont(static_cast<unsigned char>(src[i + 3])))) {
      out.append("var");
      i += 3;
      copy_spaces();
      std::string_view name;
      if (!read_ident(name) || is_reserved_ident(name)) return result;
      out.append(name);
      copy_spaces();
      if (i < n && src[i] == '=') {
        out.push_back('=');
        ++i;
        if (!parse_expr()) return result;
        copy_spaces();
      }
      if (i < n && src[i] == ';') {
        out.push_back(';');
        ++i;
        note_stmt(in_off, out_off);
        continue;
      }
      if (i >= n) break;
      return result;
    }
    if (!parse_expr()) return result;
    copy_spaces();
    while (i < n && src[i] == '=') {
      out.push_back('=');
      ++i;
      if (!parse_expr()) return result;
      copy_spaces();
    }
    if (i < n && src[i] == ';') {
      out.push_back(';');
      ++i;
      note_stmt(in_off, out_off);
      continue;
    }
    if (i < n) return result;
  }

  if (!mutated) {
    result.kind = SimpleJs::Kind::Unchanged;
    return result;
  }
  result.kind = SimpleJs::Kind::Rewritten;
  result.text = std::move(out);
  return result;
}

std::optional<std::string> rewrite_js(std::string_view src, const JsRewriteOptions& opts) {
  if (src.empty()) return std::nullopt;
  if (!might_need_js_rewrite(src)) return std::nullopt;
  if (!opts.is_module && !opts.inline_event) {
    const SimpleJs fast = try_fast_simple_js(src, opts);
    if (fast.kind == SimpleJs::Kind::Rewritten) return fast.text;
    if (fast.kind == SimpleJs::Kind::Unchanged) return std::nullopt;
  }
  JsRewriter rewriter(src, opts);
  return rewriter.run();
}

std::optional<std::string> rewrite_import_map(std::string_view json_text,
                                              std::string_view base_url,
                                              std::string_view proxy_base,
                                              std::string_view proxy_prefix,
                                              std::string_view token,
                                              bool encode_target) {
  std::size_t i = 0;
  json_skip_ws(json_text, i);
  if (i >= json_text.size() || json_text[i] != '{') return std::nullopt;
  ++i;

  const DocumentBase doc_base = parse_document_base(base_url);
  std::vector<JsonEdit> edits;

  json_skip_ws(json_text, i);
  if (i < json_text.size() && json_text[i] == '}') {
    ++i;
    json_skip_ws(json_text, i);
    return std::nullopt;
  }

  while (true) {
    json_skip_ws(json_text, i);
    JsonSpan k;
    if (!json_parse_string(json_text, i, k)) return std::nullopt;
    json_skip_ws(json_text, i);
    if (i >= json_text.size() || json_text[i] != ':') return std::nullopt;
    ++i;
    json_skip_ws(json_text, i);

    if (k.decoded == "imports") {
      if (!json_scan_entries_map(json_text, i, doc_base, proxy_base, proxy_prefix, token,
                                 encode_target, edits)) {
        return std::nullopt;
      }
    } else if (k.decoded == "scopes" && i < json_text.size() && json_text[i] == '{') {
      ++i;
      json_skip_ws(json_text, i);
      if (i < json_text.size() && json_text[i] == '}') {
        ++i;
      } else {
        while (true) {
          json_skip_ws(json_text, i);
          JsonSpan sk;
          if (!json_parse_string(json_text, i, sk)) return std::nullopt;
          json_skip_ws(json_text, i);
          if (i >= json_text.size() || json_text[i] != ':') return std::nullopt;
          ++i;
          if (!json_scan_entries_map(json_text, i, doc_base, proxy_base, proxy_prefix, token,
                                     encode_target, edits)) {
            return std::nullopt;
          }
          json_skip_ws(json_text, i);
          if (i < json_text.size() && json_text[i] == ',') { ++i; continue; }
          if (i < json_text.size() && json_text[i] == '}') { ++i; break; }
          return std::nullopt;
        }
      }
    } else {
      if (!json_skip_value(json_text, i)) return std::nullopt;
    }

    json_skip_ws(json_text, i);
    if (i < json_text.size() && json_text[i] == ',') { ++i; continue; }
    if (i < json_text.size() && json_text[i] == '}') { ++i; break; }
    return std::nullopt;
  }

  json_skip_ws(json_text, i);
  if (i != json_text.size()) return std::nullopt;
  if (edits.empty()) return std::nullopt;

  std::size_t out_len = json_text.size();
  for (const auto& e : edits) {
    out_len = out_len + e.repl.size() - (e.end - e.start);
  }
  std::string out;
  out.reserve(out_len);
  std::size_t cursor = 0;
  for (const auto& e : edits) {
    out.append(json_text.data() + cursor, e.start - cursor);
    out.append(e.repl);
    cursor = e.end;
  }
  out.append(json_text.data() + cursor, json_text.size() - cursor);
  return out;
}

}  // namespace wormhole::wasm_rewriter
