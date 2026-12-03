#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::guard {

enum class Verdict { allow, refuse };

struct Address {
  int family;          // 4 or 6
  std::string numeric; // canonical text form, e.g. "8.8.8.8" or "::1"
};

struct CheckResult {
  Verdict verdict = Verdict::refuse;
  std::vector<Address> addresses;
};

// Host name to the addresses a resolver would return. Tests pass a fake.
using Resolver = std::function<std::vector<Address>(std::string_view host)>;

// absolute_url is an absolute URL. Literals are checked without calling Resolver.
// A name is resolved, and every returned address is tested. One private address refuses the URL.
// Empty resolution refuses.
Verdict check_url(std::string_view absolute_url, const Resolver& resolver);
CheckResult check_url_with_addresses(std::string_view absolute_url, const Resolver& resolver);

}  // namespace wormhole::guard
