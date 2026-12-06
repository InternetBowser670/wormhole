# Enabling x402 Billing in Production (`POST /v1/topup`)

Wormhole ships with x402 v2 billing (`POST /v1/topup`) and a built-in production safety guard so you can deploy to `main` safely without exposing free dev top-ups before you configure a real facilitator.

---

## 1. How the Default Safety Guard Works

At startup (`server/src/http/main.cpp`), Wormhole checks `--public-origin` and `--x402-facilitator-url`:

| Environment | `--public-origin` | Remote Facilitator Configured? | `POST /v1/topup` | Dashboard Dev Signer |
|---|---|---|---|---|
| **Local dev / tests** | `http://127.0.0.1:*` or `http://localhost:*` | No (in-process dev facilitator) | **Enabled** (`eip155:84532`) | **Enabled** |
| **Production (default)** | `https://wormhole-api.internetbowser.com` | **No** | **Disabled** (`404 TOPUP_UNMOUNTED`) | **Disabled** |
| **Production (live x402)** | `https://wormhole-api.internetbowser.com` | **Yes** (`WORMHOLE_X402_FACILITATOR_URL`) | **Enabled** | **Disabled** |

- **Safe to push right now:** Without `WORMHOLE_X402_FACILITATOR_URL`, your production server keeps `POST /v1/topup` returning `404` and hides the top-up card on `/dashboard`.
- **Override flags:** Pass `--topup` (`WORMHOLE_X402_ENABLED=1`) to force-enable on any origin, or `--no-topup` (`WORMHOLE_X402_ENABLED=0`) to force-disable everywhere.

---

## 2. What You Need Before Turning On Real Payments

1. **A payout EVM wallet address (`WORMHOLE_X402_PAY_TO`)**
   - This is your **public** `0x...` address (e.g., a hardware wallet, multisig, or Base USDC treasury wallet) where operator payments are settled.
   - **Never** put your wallet private key on the Wormhole server — Wormhole only verifies/settles incoming authorizations paid *to* this address.

2. **A hosted x402 facilitator URL (`WORMHOLE_X402_FACILITATOR_URL`)**
   - Wormhole sends `POST <facilitatorUrl>/verify` and `POST <facilitatorUrl>/settle` with the x402 v2 JSON payload (`server/src/http/x402_facilitator.cpp`).
   - **Base Sepolia testnet (`eip155:84532`):** Public testnet facilitators (for example `https://x402.org/facilitator`) typically do not require an API key.
   - **Base Mainnet (`eip155:8453`):** Use a hosted mainnet facilitator that accepts HTTP `Authorization` (`Bearer <key>` or `X-Api-Key` / static bearer token) on `/verify` and `/settle` and set `WORMHOLE_X402_FACILITATOR_AUTH`.
   - *(Note: Coinbase CDP's direct API requires per-request ES256/Ed25519 JWTs rather than a static bearer token. If you use CDP directly, put a tiny signing proxy in front of it or use a facilitator that accepts a static `Authorization: Bearer ...` header.)*

---

## 3. Environment Variables Reference

The C++ binary reads these environment variables automatically on startup (CLI flags `--x402-*` or `--config` JSON fields override them):

| Variable | Default | Production Value (Base Mainnet USDC) |
|---|---|---|
| `WORMHOLE_X402_FACILITATOR_URL` | *(empty — in-process dev)* | Your facilitator base URL (e.g. `https://facilitator.example.com`) |
| `WORMHOLE_X402_FACILITATOR_AUTH` | *(empty)* | `Bearer <your-facilitator-api-key>` (if required) |
| `WORMHOLE_X402_PAY_TO` | Dev test address | Your `0x...` payout wallet address (**must change**) |
| `WORMHOLE_X402_NETWORK` | `eip155:84532` (Base Sepolia) | `eip155:8453` (Base Mainnet) |
| `WORMHOLE_X402_ASSET` | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (Base Sepolia USDC) | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (Base Mainnet USDC) |
| `WORMHOLE_X402_AMOUNT` | `12000000` ($12.00 USDC, 6 decimals) | `12000000` ($12.00 / month) |
| `WORMHOLE_X402_BYTES_PER_UNIT` | `16667` (~200 GB for $12) | `16667` |
| `WORMHOLE_X402_ENABLED` | Auto (guarded on non-loopback) | Optional (`1` or `0`) |

> **Overage & Trial flags** (set via CLI flags or `"billing"` in `--config` JSON; see [wormhole.example.json](../wormhole.example.json)):
> - `--x402-overage-amount 30000` ($0.03 USDC per GB)
> - `--x402-overage-bytes-per-unit 33334` (~1 GB per $0.03)
> - `--trial-duration-seconds 600` (10 minutes)
> - `--trial-bytes 40000000` (40 MB)

---

## 4. Production Rollout Steps (OCI / Systemd)

On each backend VM provisioned by [scripts/oci/setup-node.sh](../scripts/oci/setup-node.sh), systemd runs `/usr/local/bin/wormhole-start`, which already sources `/etc/wormhole/wormhole.env` (`set -a; source /etc/wormhole/wormhole.env; set +a`).

### Step 1: Test First on Base Sepolia (`eip155:84532`)

SSH into your backend VM(s) and append these lines to `/etc/wormhole/wormhole.env`:

```bash
sudo tee -a /etc/wormhole/wormhole.env >/dev/null <<'EOF'
WORMHOLE_X402_NETWORK=eip155:84532
WORMHOLE_X402_ASSET=0x036CbD53842c5426634e7929541eC2318f3dCF7e
WORMHOLE_X402_PAY_TO=0xYOUR_PUBLIC_WALLET_ADDRESS
WORMHOLE_X402_FACILITATOR_URL=https://x402.org/facilitator
EOF
sudo systemctl restart wormhole
```

### Step 2: Switch to Base Mainnet (`eip155:8453`)

When ready for real USDC payments, update `/etc/wormhole/wormhole.env`:

```bash
# Edit /etc/wormhole/wormhole.env
WORMHOLE_X402_NETWORK=eip155:8453
WORMHOLE_X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
WORMHOLE_X402_PAY_TO=0xYOUR_PUBLIC_WALLET_ADDRESS
WORMHOLE_X402_FACILITATOR_URL=https://YOUR_FACILITATOR_URL
WORMHOLE_X402_FACILITATOR_AUTH="Bearer YOUR_FACILITATOR_API_KEY"
```

Keep file permissions tight (`chown root:wormhole /etc/wormhole/wormhole.env && chmod 640 /etc/wormhole/wormhole.env`) and restart the service:

```bash
sudo systemctl restart wormhole
```

*(If running multiple backend VMs behind a load balancer, update `/etc/wormhole/wormhole.env` and restart `wormhole` on every backend VM so they share the exact same quote/payee/facilitator config. Used nonces are already deduplicated across all VMs via the shared PostgreSQL `x402_nonces` table.)*

---

## 5. Verification Checklist

1. **Confirm `POST /v1/topup` returns a `402` quote** (replace `<whk_...>` with a test embedder secret from `/dashboard`):
   ```bash
   curl -i -X POST https://wormhole-api.internetbowser.com/v1/topup \
     -H "Authorization: Bearer <whk_...>"
   ```
   - Expect `HTTP/2 402` and a `payment-required` header.
   - Base64-decode that header and verify `accepts[0].payTo` matches **your** `0x...` address, `network` matches `eip155:8453` (or `84532`), and `amount` is `12000000`.

2. **Confirm the dashboard hides the local dev signer:**
   - Sign into `/dashboard`, inspect the **Bandwidth top-up (x402)** card, and confirm only **Pay with browser wallet** appears (no **Top up with local dev signer** button).

3. **Run an end-to-end payment test:**
   - Switch a browser wallet (MetaMask / Coinbase Wallet / Rabby) to Base Sepolia (or Base Mainnet), click **Pay with browser wallet** on `/dashboard`, sign the EIP-712 `TransferWithAuthorization` prompt, and confirm:
     - Your embedder byte balance increases by `200,004,000,000 B` (200 GB).
     - The transaction hash appears in the status line.
     - Re-submitting the same signed payload returns `402 REPLAYED_PAYMENT_NONCE` and credits nothing.

4. **Emergency kill switch:**
   - Set `WORMHOLE_X402_ENABLED=0` in `/etc/wormhole/wormhole.env` and `sudo systemctl restart wormhole` to immediately disable `POST /v1/topup` (`404`) without redeploying code.
