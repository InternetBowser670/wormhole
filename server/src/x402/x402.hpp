#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wormhole::x402 {

// Pricing & billing configuration derived from PLAN.md:
// - Trial: 10 minutes (600 s), stop at 40 MB (40,000,000 B), video/audio off, once per account.
// - Operator: $12 / month (12,000,000 atomic USDC units at 6 decimals), 200 GB included
//   (bytesPerUnit = 16,667 -> 12,000,000 * 16,667 = 200,004,000,000 B >= 200 GB).
// - Overage: $0.03 / GB (30,000 atomic USDC units per GB, bytesPerUnit = 33,334 -> 1,000,020,000 B >= 1 GB).
struct BillingConfig {
  bool enabled = true;
  std::string network = "eip155:84532";
  std::string asset = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
  std::string asset_name = "USDC";
  std::string asset_version = "2";
  std::string pay_to = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  int max_timeout_seconds = 300;

  std::uint64_t amount = 12000000ULL;
  std::uint64_t bytes_per_unit = 16667ULL;

  std::uint64_t overage_amount = 30000ULL;
  std::uint64_t overage_bytes_per_unit = 33334ULL;

  int trial_duration_seconds = 600;
  std::int64_t trial_bytes = 40000000LL;
  bool trial_media_blocked = true;

  std::string facilitator_url;
  std::string facilitator_auth_header;
  bool dev_signer_enabled = true;
  bool dev_force_settle_fail = false;
};

bool validate_billing_config(const BillingConfig& cfg, std::string& error);

struct PaymentRequirements {
  std::string scheme = "exact";
  std::string network;
  std::string amount;
  std::string asset;
  std::string pay_to;
  int max_timeout_seconds = 300;
  std::string extra_name = "USDC";
  std::string extra_version = "2";
  std::string plan = "operator";
  std::uint64_t bytes_per_unit = 0;
  std::uint64_t credit_bytes = 0;
};

struct PaymentRequired {
  int x402_version = 2;
  std::string error = "Payment required";
  std::string resource_url;
  std::string resource_description = "Wormhole bandwidth top-up";
  std::string resource_mime_type = "application/json";
  std::vector<PaymentRequirements> accepts;
};

struct Authorization {
  std::string from;
  std::string to;
  std::string value;
  std::string valid_after;
  std::string valid_before;
  std::string nonce;
};

struct PaymentPayload {
  int x402_version = 2;
  PaymentRequirements accepted;
  std::string signature;
  Authorization authorization;
};

struct PaymentResponse {
  bool success = false;
  std::string transaction;
  std::string network;
  std::string payer;
  std::string error_reason;
};

// Base64 helpers (RFC 4648 standard alphabet).
std::string base64_encode(std::string_view input);
bool base64_decode(std::string_view input, std::string& out);

// x402 v2 wire JSON and base64 header codecs.
std::string encode_payment_requirements_json(const PaymentRequirements& req);
std::string encode_payment_required_json(const PaymentRequired& req);
std::string encode_payment_required_header(const PaymentRequired& req);
bool decode_payment_required_header(std::string_view header, PaymentRequired& out, std::string& error);

std::string encode_payment_payload_json(const PaymentPayload& payload);
std::string encode_payment_payload_header(const PaymentPayload& payload);
bool decode_payment_payload_header(std::string_view header, PaymentPayload& out, std::string& error);

std::string encode_payment_response_json(const PaymentResponse& res);
std::string encode_payment_response_header(const PaymentResponse& res);
bool decode_payment_response_header(std::string_view header, PaymentResponse& out, std::string& error);

// Builds a PaymentRequired quote for plan="operator" (default) or plan="overage" (with gigabytes >= 1).
bool build_quote(const BillingConfig& cfg, std::string_view resource_url, std::string_view plan,
                 std::uint64_t overage_gb, PaymentRequired& out, std::string& error);

bool compute_credit_bytes(std::uint64_t amount, std::uint64_t bytes_per_unit, std::int64_t& out_bytes);

// Cryptographic primitives (Keccak-256, EIP-712 TransferWithAuthorization, secp256k1 ecrecover).
std::array<std::uint8_t, 32> keccak256(std::string_view data);
std::string hex_encode(const std::uint8_t* data, std::size_t len, bool prefix_0x = true);
bool parse_chain_id(std::string_view network, std::uint64_t& chain_id);
bool is_valid_evm_address(std::string_view addr);
bool is_valid_bytes32_hex(std::string_view hex);
std::string normalize_hex_lower(std::string_view hex);
std::string make_nonce_key(std::string_view network, std::string_view asset, std::string_view nonce_hex);

bool compute_eip712_digest(const PaymentRequirements& req, const Authorization& auth,
                           std::array<std::uint8_t, 32>& out_digest, std::string& error);

bool recover_signer_address(const std::array<std::uint8_t, 32>& digest, std::string_view signature_hex,
                            std::string& out_address, std::string& error);

// Local dev / test secp256k1 signer (no sockets).
struct DevSigner {
  std::array<std::uint8_t, 32> private_key{};
  std::string address;
};

DevSigner generate_dev_signer();
std::optional<DevSigner> dev_signer_from_private_key_hex(std::string_view hex);
std::string generate_random_nonce();
bool sign_eip712_authorization(const DevSigner& signer, const PaymentRequirements& req, const Authorization& auth,
                               std::string& out_signature_hex, std::string& error);
PaymentPayload build_signed_payload(const DevSigner& signer, const PaymentRequirements& req, std::int64_t now_epoch_sec,
                                    std::string_view nonce_hex = "");

enum class VerifyError {
  ok,
  malformed,
  wrong_version,
  wrong_scheme,
  wrong_network,
  wrong_asset,
  wrong_payee,
  wrong_amount,
  not_yet_valid,
  expired,
  bad_signature,
  replayed_nonce,
  facilitator_rejected,
  settlement_failed,
  overflow,
  unknown_embedder,
};

const char* verify_error_code(VerifyError err);

struct FacilitatorVerifyResult {
  bool valid = false;
  VerifyError code = VerifyError::facilitator_rejected;
  std::string payer;
  std::string reason;
};

struct FacilitatorSettleResult {
  bool success = false;
  std::string transaction;
  std::string network;
  std::string payer;
  std::string reason;
};

// Clean facilitator boundary: in-process dev facilitator or remote HTTP facilitator.
class Facilitator {
 public:
  virtual ~Facilitator() = default;
  virtual FacilitatorVerifyResult verify(const PaymentPayload& payload, const PaymentRequirements& req,
                                         std::int64_t now_epoch_sec) = 0;
  virtual FacilitatorSettleResult settle(const PaymentPayload& payload, const PaymentRequirements& req) = 0;
};

// Performs real cryptographic EIP-712 + secp256k1 verification in-process. Never stubs verification.
class InProcessDevFacilitator : public Facilitator {
 public:
  explicit InProcessDevFacilitator(bool force_settle_fail = false) : force_settle_fail_(force_settle_fail) {}

  void set_force_settle_fail(bool fail) { force_settle_fail_ = fail; }

  FacilitatorVerifyResult verify(const PaymentPayload& payload, const PaymentRequirements& req,
                                 std::int64_t now_epoch_sec) override;
  FacilitatorSettleResult settle(const PaymentPayload& payload, const PaymentRequirements& req) override;

 private:
  bool force_settle_fail_ = false;
};

enum class NonceReserveStatus {
  ok,
  replayed,
  unknown_embedder,
  overflow,
};

// Abstract transactional nonce & credit store boundary (backed by server/src/store/Db in production).
class NonceLedger {
 public:
  virtual ~NonceLedger() = default;
  virtual bool has_nonce(std::string_view nonce_key) const = 0;
  virtual NonceReserveStatus reserve_and_credit(std::string_view nonce_key, std::string_view embedder_id,
                                                std::string_view payer, std::string_view network,
                                                std::string_view amount, std::int64_t credit_bytes,
                                                std::int64_t now_ns, std::int64_t& new_balance) = 0;
  virtual void mark_settled(std::string_view nonce_key, std::string_view tx_hash) = 0;
  virtual void rollback_credit(std::string_view nonce_key, std::string_view embedder_id,
                               std::int64_t credit_bytes) = 0;
};

struct TopupResult {
  int http_status = 402;
  VerifyError code = VerifyError::ok;
  std::string message;
  PaymentResponse payment_response;
  std::int64_t credited_bytes = 0;
  std::int64_t new_balance = 0;
};

// Validates exact-scheme payload fields against quote and checks timestamp bounds (no signature check).
VerifyError validate_payload_against_quote(const PaymentPayload& payload, const PaymentRequirements& quote,
                                           std::int64_t now_epoch_sec, std::string& reason);

// Full x402 top-up pipeline: decode -> validate -> verify -> reserve nonce & credit -> settle -> finalize/rollback.
TopupResult process_topup(std::string_view embedder_id, std::string_view payment_signature_header,
                          const PaymentRequirements& quote, std::int64_t now_epoch_sec, Facilitator& facilitator,
                          NonceLedger& ledger);

}  // namespace wormhole::x402
