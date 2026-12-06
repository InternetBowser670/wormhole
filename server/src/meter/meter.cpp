#include "meter/meter.hpp"

#include <limits>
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

TrialPhase evaluate_trial(const store::Db::Budgets& b, int trial_duration_seconds,
                          std::chrono::system_clock::time_point now) {
  if (b.trial_started_ns <= 0) {
    return b.trial_ended ? TrialPhase::exhausted : TrialPhase::none;
  }
  if (b.trial_remaining_bytes <= 0) {
    return TrialPhase::exhausted;
  }
  if (trial_duration_seconds <= 0) {
    return TrialPhase::expired;
  }
  const std::int64_t now_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
  const std::int64_t dur_ns = static_cast<std::int64_t>(trial_duration_seconds) * 1000000000LL;
  if (b.trial_started_ns > std::numeric_limits<std::int64_t>::max() - dur_ns ||
      now_ns >= b.trial_started_ns + dur_ns) {
    return TrialPhase::expired;
  }
  if (b.trial_ended) {
    return TrialPhase::exhausted;
  }
  return TrialPhase::active;
}

bool may_start_session(const store::Db::Budgets& b, int trial_duration_seconds,
                       std::chrono::system_clock::time_point now) {
  if (may_start(b)) return true;
  if (b.user_remaining <= 0) return false;
  return evaluate_trial(b, trial_duration_seconds, now) == TrialPhase::active;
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
