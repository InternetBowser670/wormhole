#include "meter/meter.hpp"

#include <stdexcept>

namespace wormhole::meter {

bool may_start(store::Db::Budgets b) {
  if (b.user_remaining <= 0) {
    return false;
  }
  if (b.embedder_unlimited) {
    return true;
  }
  return b.embedder_remaining > 0;
}

Inflight::Inflight(int cap) : cap_(cap), held_(0) {
  if (cap < 0) {
    throw std::invalid_argument("in-flight cap must be non-negative");
  }
}

bool Inflight::try_acquire() {
  int cur = held_.load(std::memory_order_relaxed);
  while (cur < cap_) {
    if (held_.compare_exchange_weak(cur, cur + 1, std::memory_order_acquire, std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}

void Inflight::release() {
  int cur = held_.load(std::memory_order_relaxed);
  while (cur > 0) {
    if (held_.compare_exchange_weak(cur, cur - 1, std::memory_order_release, std::memory_order_relaxed)) {
      return;
    }
  }
}

}  // namespace wormhole::meter
