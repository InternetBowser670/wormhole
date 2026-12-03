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

PerSessionInflight::PerSessionInflight(int cap) : cap_(cap) {
  if (cap < 0) {
    throw std::invalid_argument("in-flight cap must be non-negative");
  }
}

bool PerSessionInflight::try_acquire(std::string_view session_key) {
  return try_acquire(session_key, cap_);
}

bool PerSessionInflight::try_acquire(std::string_view session_key, int cap) {
  if (cap <= 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  int& count = held_[std::string(session_key)];
  if (count >= cap) {
    return false;
  }
  ++count;
  return true;
}

void PerSessionInflight::release(std::string_view session_key) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = held_.find(std::string(session_key));
  if (it == held_.end()) {
    return;
  }
  if (--it->second <= 0) {
    held_.erase(it);
  }
}

}  // namespace wormhole::meter
