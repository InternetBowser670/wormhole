#pragma once

#include "x402/x402.hpp"

#include <string>

namespace wormhole::http {

// Remote x402 v2 facilitator client over HTTP/HTTPS (POST /verify and POST /settle).
// Keeps all networking inside server/src/http/ so server/src/x402/ remains socket-free.
class RemoteFacilitator : public x402::Facilitator {
 public:
  RemoteFacilitator(std::string base_url, std::string auth_header = {});

  x402::FacilitatorVerifyResult verify(const x402::PaymentPayload& payload,
                                       const x402::PaymentRequirements& req,
                                       std::int64_t now_epoch_sec) override;

  x402::FacilitatorSettleResult settle(const x402::PaymentPayload& payload,
                                       const x402::PaymentRequirements& req) override;

 private:
  std::string base_url_;
  std::string auth_header_;
};

}  // namespace wormhole::http
