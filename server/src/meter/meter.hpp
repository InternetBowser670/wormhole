#pragma once

#include "store/db.hpp"

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace wormhole::meter {

// False when the user budget is not positive. An unlimited embedder may then
// start at any embedder balance. A limited embedder needs a positive balance.
bool may_start(store::Db::Budgets b);

enum class TrialPhase {
  none,
  active,
  expired,
  exhausted,
};

TrialPhase evaluate_trial(const store::Db::Budgets& b, int trial_duration_seconds,
                          std::chrono::system_clock::time_point now);
bool may_start_session(const store::Db::Budgets& b, int trial_duration_seconds,
                       std::chrono::system_clock::time_point now);

// In-memory cap on upstream fetches held at once. Not stored in SQLite.
class Inflight {
 public:
  explicit Inflight(int cap = 16);

  bool try_acquire();
  void release();

 private:
  int cap_;
  std::atomic<int> held_;
};

// Thread-safe per-session cap on upstream fetches held concurrently.
class PerSessionInflight {
 public:
  explicit PerSessionInflight(int cap = 16);

  bool try_acquire(std::string_view session_key);
  bool try_acquire(std::string_view session_key, int cap);
  void release(std::string_view session_key);

 private:
  int cap_;
  std::mutex mu_;
  std::unordered_map<std::string, int> held_;
};

}  // namespace wormhole::meter
