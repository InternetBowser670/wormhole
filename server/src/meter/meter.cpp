#include "meter/meter.hpp"

#include <stdexcept>

namespace wormhole::meter {

bool may_start(store::Db::Budgets b) {
  return b.user_remaining > 0 && b.embedder_remaining > 0;
}

Inflight::Inflight(int cap) : cap_(cap), held_(0) {
  if (cap < 0) {
    throw std::invalid_argument("in-flight cap must be non-negative");
  }
}

bool Inflight::try_acquire() {
  std::lock_guard lock(mu_);
  if (held_ >= cap_) {
    return false;
  }
  ++held_;
  return true;
}

void Inflight::release() {
  std::lock_guard lock(mu_);
  if (held_ > 0) {
    --held_;
  }
}

}  // namespace wormhole::meter
