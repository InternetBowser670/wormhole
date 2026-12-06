#include "store/db.hpp"
#include "x402/store_ledger.hpp"
#include "x402/x402.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect(bool cond, const std::string& msg) {
  if (!cond) {
    throw std::runtime_error("FAIL: " + msg);
  }
}

void test_keccak_vectors() {
  using namespace wormhole::x402;
  const auto empty = keccak256("");
  expect(hex_encode(empty.data(), empty.size(), false) ==
             "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
         "keccak256('') mismatch");

  const auto abc = keccak256("abc");
  expect(hex_encode(abc.data(), abc.size(), false) ==
             "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
         "keccak256('abc') mismatch");

  const auto domain_th = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
  expect(hex_encode(domain_th.data(), domain_th.size(), false) ==
             "8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f",
         "EIP712Domain typehash mismatch");

  const auto transfer_th = keccak256(
      "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
  expect(hex_encode(transfer_th.data(), transfer_th.size(), false) ==
             "7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267",
         "TransferWithAuthorization typehash mismatch");

  // Well-known Anvil/Hardhat #0 private key -> 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
  const auto known = dev_signer_from_private_key_hex(
      "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
  expect(known.has_value(), "failed loading known secp256k1 key");
  expect(known->address == "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
         "known address mismatch: " + known->address);
}

void test_codecs_and_quotes() {
  using namespace wormhole::x402;
  BillingConfig cfg;
  std::string err;
  expect(validate_billing_config(cfg, err), "default billing config invalid: " + err);

  PaymentRequired op_quote;
  expect(build_quote(cfg, "https://wormhole.test/v1/topup", "operator", 1, op_quote, err),
         "operator quote failed: " + err);
  expect(op_quote.x402_version == 2, "x402Version must be 2");
  expect(op_quote.accepts.size() == 1, "expected 1 accept");
  expect(op_quote.accepts[0].scheme == "exact", "scheme must be exact");
  expect(op_quote.accepts[0].network == "eip155:84532", "default network must be eip155:84532");
  expect(op_quote.accepts[0].amount == "12000000", "operator amount must be 12000000");
  expect(op_quote.accepts[0].credit_bytes == 12000000ULL * 16667ULL, "operator credit mismatch");

  const std::string encoded_req = encode_payment_required_header(op_quote);
  PaymentRequired decoded_req;
  expect(decode_payment_required_header(encoded_req, decoded_req, err), "decode PAYMENT-REQUIRED failed: " + err);
  expect(decoded_req.x402_version == 2 && decoded_req.accepts.size() == 1 &&
             decoded_req.accepts[0].amount == "12000000" && decoded_req.accepts[0].pay_to == cfg.pay_to &&
             decoded_req.accepts[0].bytes_per_unit == 16667ULL,
         "PAYMENT-REQUIRED round-trip mismatch");

  // Overage quote: $0.03 / GB * 5 GB
  PaymentRequired ov_quote;
  expect(build_quote(cfg, "https://wormhole.test/v1/topup", "overage", 5, ov_quote, err),
         "overage quote failed: " + err);
  expect(ov_quote.accepts[0].amount == "150000", "5 GB overage should be 150000");
  expect(ov_quote.accepts[0].credit_bytes == 150000ULL * 33334ULL, "overage credit mismatch");

  // PAYMENT-RESPONSE codec
  PaymentResponse pr;
  pr.success = true;
  pr.transaction = "0x" + std::string(64, 'a');
  pr.network = "eip155:84532";
  pr.payer = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
  const std::string encoded_pr = encode_payment_response_header(pr);
  PaymentResponse decoded_pr;
  expect(decode_payment_response_header(encoded_pr, decoded_pr, err), "decode PAYMENT-RESPONSE failed: " + err);
  expect(decoded_pr.success && decoded_pr.transaction == pr.transaction && decoded_pr.network == pr.network &&
             decoded_pr.payer == pr.payer,
         "PAYMENT-RESPONSE round-trip mismatch");
}

// Custom facilitator that observes DB balance INSIDE settle() to prove verify -> credit -> settle -> rollback ordering.
class ObservingSettleFacilitator : public wormhole::x402::InProcessDevFacilitator {
 public:
  ObservingSettleFacilitator(wormhole::store::Db& db, std::string embedder_id, bool fail_settle)
      : InProcessDevFacilitator(fail_settle), db_(db), embedder_id_(std::move(embedder_id)) {}

  wormhole::x402::FacilitatorSettleResult settle(const wormhole::x402::PaymentPayload& payload,
                                                 const wormhole::x402::PaymentRequirements& req) override {
    const auto emb = db_.get_embedder(embedder_id_);
    if (emb) balance_seen_during_settle = emb->balance;
    settle_called = true;
    return InProcessDevFacilitator::settle(payload, req);
  }

  bool settle_called = false;
  std::int64_t balance_seen_during_settle = -1;

 private:
  wormhole::store::Db& db_;
  std::string embedder_id_;
};

void test_topup_pipeline_and_persistence() {
  using namespace wormhole::x402;
  const auto tmp_dir = std::filesystem::temp_directory_path();
  const auto db_path = tmp_dir / ("wormhole_x402_unit_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite");
  const std::string db_str = db_path.string();
  std::filesystem::remove(db_path);

  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove(p, ec);
      std::filesystem::remove(p.string() + "-wal", ec);
      std::filesystem::remove(p.string() + "-shm", ec);
    }
  } cleanup{db_path};

  BillingConfig cfg;
  cfg.amount = 100;
  cfg.bytes_per_unit = 1024;
  cfg.pay_to = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

  PaymentRequired quote_doc;
  std::string err;
  expect(build_quote(cfg, "http://127.0.0.1:8080/v1/topup", "operator", 1, quote_doc, err), "build_quote: " + err);
  const PaymentRequirements& quote = quote_doc.accepts[0];
  const std::int64_t now = 1770000000;

  // Generate fresh test signers
  const DevSigner signer = generate_dev_signer();
  const DevSigner other_signer = generate_dev_signer();
  expect(signer.address != other_signer.address, "generated signers collided");

  std::string replayed_header;
  {
    wormhole::store::Db db(db_str);
    db.seed_embedder("emb-1", 5000);
    StoreNonceLedger ledger(db);
    InProcessDevFacilitator fac;

    // 1. Malformed base64 / JSON / missing signature -> 400, credits nothing
    const std::vector<std::string> malformed_cases = {
        "not-base64!!!",
        base64_encode("{bad json"),
        base64_encode("{\"x402Version\":2,\"accepted\":{},\"payload\":{}}"),
    };
    for (const std::string& bad : malformed_cases) {
      const TopupResult r = process_topup("emb-1", bad, quote, now, fac, ledger);
      expect(r.http_status == 400, "expected 400 for malformed payload");
      expect(db.get_embedder("emb-1")->balance == 5000, "malformed payload changed balance");
    }

    // 2. Bad signature (flipped byte) -> 402, credits nothing
    {
      PaymentPayload bad_sig = build_signed_payload(signer, quote, now);
      bad_sig.signature[10] = (bad_sig.signature[10] == 'a') ? 'b' : 'a';
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(bad_sig), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::bad_signature, "bad sig not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "bad sig changed balance");
    }

    // 3. Signature by wrong key claiming signer.address -> 402, credits nothing
    {
      PaymentPayload spoof = build_signed_payload(other_signer, quote, now);
      spoof.authorization.from = signer.address;
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(spoof), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::bad_signature, "spoofed signer not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "spoofed signer changed balance");
    }

    // 4. Wrong amount -> 402, credits nothing
    {
      PaymentRequirements wrong_amt = quote;
      wrong_amt.amount = "99";
      PaymentPayload p = build_signed_payload(signer, wrong_amt, now);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(p), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::wrong_amount, "wrong amount not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "wrong amount changed balance");
    }

    // 5. Wrong payee -> 402, credits nothing
    {
      PaymentRequirements wrong_payee = quote;
      wrong_payee.pay_to = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
      PaymentPayload p = build_signed_payload(signer, wrong_payee, now);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(p), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::wrong_payee, "wrong payee not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "wrong payee changed balance");
    }

    // 6. Wrong network -> 402, credits nothing
    {
      PaymentRequirements wrong_net = quote;
      wrong_net.network = "eip155:1";
      PaymentPayload p = build_signed_payload(signer, wrong_net, now);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(p), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::wrong_network, "wrong network not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "wrong network changed balance");
    }

    // 7. Wrong asset -> 402, credits nothing
    {
      PaymentRequirements wrong_asset = quote;
      wrong_asset.asset = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
      PaymentPayload p = build_signed_payload(signer, wrong_asset, now);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(p), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::wrong_asset, "wrong asset not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "wrong asset changed balance");
    }

    // 8. Expired authorization -> 402, credits nothing
    {
      PaymentPayload exp = build_signed_payload(signer, quote, now - 1000);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(exp), quote, now, fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::expired, "expired payload not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000, "expired payload changed balance");
    }

    // 9. Settlement failure: prove credit landed BEFORE settle, and was rolled back atomically on failure!
    {
      ObservingSettleFacilitator failing_fac(db, "emb-1", true);
      PaymentPayload p = build_signed_payload(signer, quote, now);
      const TopupResult r = process_topup("emb-1", encode_payment_payload_header(p), quote, now, failing_fac, ledger);
      expect(r.http_status == 402 && r.code == VerifyError::settlement_failed, "settle failure not 402");
      expect(failing_fac.settle_called, "settle was not called");
      expect(failing_fac.balance_seen_during_settle == 5000 + 100 * 1024,
             "credit did not land before settle: saw " + std::to_string(failing_fac.balance_seen_during_settle));
      expect(db.get_embedder("emb-1")->balance == 5000,
             "settle failure did not roll back credit: got " + std::to_string(db.get_embedder("emb-1")->balance));
    }

    // 10. Valid payment succeeds -> 200, credits amount * bytesPerUnit, PAYMENT-RESPONSE success=true
    {
      ObservingSettleFacilitator ok_fac(db, "emb-1", false);
      PaymentPayload valid = build_signed_payload(signer, quote, now);
      replayed_header = encode_payment_payload_header(valid);
      const TopupResult r = process_topup("emb-1", replayed_header, quote, now, ok_fac, ledger);
      expect(r.http_status == 200 && r.code == VerifyError::ok, "valid topup failed: " + r.message);
      expect(r.credited_bytes == 100 * 1024, "credited_bytes mismatch");
      expect(r.new_balance == 5000 + 100 * 1024, "new_balance mismatch");
      expect(r.payment_response.success && !r.payment_response.transaction.empty(), "bad payment_response");
      expect(ok_fac.balance_seen_during_settle == 5000 + 100 * 1024, "credit not applied before settle");
      expect(db.get_embedder("emb-1")->balance == 5000 + 100 * 1024, "persisted balance mismatch");

      // 11. Immediate replay in same DB connection -> 402, credits nothing
      const TopupResult rep = process_topup("emb-1", replayed_header, quote, now, fac, ledger);
      expect(rep.http_status == 402 && rep.code == VerifyError::replayed_nonce, "replayed nonce not rejected");
      expect(db.get_embedder("emb-1")->balance == 5000 + 100 * 1024, "replay changed balance");
    }
  }

  // 12. Reopen SQLite DB from disk and verify nonce replay protection persists across restarts!
  {
    wormhole::store::Db db2(db_str);
    StoreNonceLedger ledger2(db2);
    InProcessDevFacilitator fac2;
    const TopupResult rep2 = process_topup("emb-1", replayed_header, quote, now, fac2, ledger2);
    expect(rep2.http_status == 402 && rep2.code == VerifyError::replayed_nonce,
           "replayed nonce not rejected after DB reopen");
    expect(db2.get_embedder("emb-1")->balance == 5000 + 100 * 1024, "reopen replay changed balance");
  }
}

}  // namespace

int main() {
  try {
    test_keccak_vectors();
    std::cout << "keccak_and_secp256k1 ok\n";
    test_codecs_and_quotes();
    std::cout << "codecs_and_quotes ok\n";
    test_topup_pipeline_and_persistence();
    std::cout << "topup_pipeline_and_persistence ok\n";
    std::cout << "x402_test: PASS\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << "\n";
    return 1;
  }
}
