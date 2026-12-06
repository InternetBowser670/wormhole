#pragma once

#include "store/db.hpp"
#include "x402/x402.hpp"

#include <mutex>

namespace wormhole::x402 {

class StoreNonceLedger : public NonceLedger {
 public:
  explicit StoreNonceLedger(store::Db& db, std::mutex* mutex = nullptr) : db_(db), mutex_(mutex) {}

  bool has_nonce(std::string_view nonce_key) const override {
    if (mutex_ != nullptr) {
      std::lock_guard<std::mutex> lock(*mutex_);
      return db_.has_x402_nonce(nonce_key);
    }
    return db_.has_x402_nonce(nonce_key);
  }

  NonceReserveStatus reserve_and_credit(std::string_view nonce_key, std::string_view embedder_id,
                                        std::string_view payer, std::string_view network,
                                        std::string_view amount, std::int64_t credit_bytes,
                                        std::int64_t now_ns, std::int64_t& new_balance) override {
    store::Db::TopupReserveResult rc = store::Db::TopupReserveResult::replayed;
    if (mutex_ != nullptr) {
      std::lock_guard<std::mutex> lock(*mutex_);
      rc = db_.reserve_x402_topup_credit(nonce_key, embedder_id, payer, network, amount, credit_bytes, now_ns,
                                         new_balance);
    } else {
      rc = db_.reserve_x402_topup_credit(nonce_key, embedder_id, payer, network, amount, credit_bytes, now_ns,
                                         new_balance);
    }
    switch (rc) {
      case store::Db::TopupReserveResult::ok: return NonceReserveStatus::ok;
      case store::Db::TopupReserveResult::replayed: return NonceReserveStatus::replayed;
      case store::Db::TopupReserveResult::unknown_embedder: return NonceReserveStatus::unknown_embedder;
      case store::Db::TopupReserveResult::overflow: return NonceReserveStatus::overflow;
    }
    return NonceReserveStatus::replayed;
  }

  void mark_settled(std::string_view nonce_key, std::string_view tx_hash) override {
    if (mutex_ != nullptr) {
      std::lock_guard<std::mutex> lock(*mutex_);
      db_.commit_x402_topup_settlement(nonce_key, tx_hash);
      return;
    }
    db_.commit_x402_topup_settlement(nonce_key, tx_hash);
  }

  void rollback_credit(std::string_view nonce_key, std::string_view embedder_id,
                       std::int64_t credit_bytes) override {
    if (mutex_ != nullptr) {
      std::lock_guard<std::mutex> lock(*mutex_);
      db_.rollback_x402_topup_credit(nonce_key, embedder_id, credit_bytes);
      return;
    }
    db_.rollback_x402_topup_credit(nonce_key, embedder_id, credit_bytes);
  }

 private:
  store::Db& db_;
  std::mutex* mutex_ = nullptr;
};

}  // namespace wormhole::x402
