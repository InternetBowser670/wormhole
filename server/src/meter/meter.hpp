#pragma once

#include "store/db.hpp"

#include <mutex>

namespace wormhole::meter {

// False when the user budget is not positive. An unlimited embedder may then
// start at any embedder balance. A limited embedder needs a positive balance.
bool may_start(store::Db::Budgets b);

// In-memory cap on upstream fetches held at once. Not stored in SQLite.
class Inflight {
 public:
  explicit Inflight(int cap = 16);

  bool try_acquire();
  void release();

 private:
  int cap_;
  int held_;
  std::mutex mu_;
};

}  // namespace wormhole::meter
