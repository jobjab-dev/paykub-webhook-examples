# Paykub Webhook & Crypto Checkout Examples

[![CI](https://github.com/jobjab-dev/paykub-webhook-examples/actions/workflows/ci.yml/badge.svg)](https://github.com/jobjab-dev/paykub-webhook-examples/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Official runnable starter examples for integrating **[Paykub](https://paykub.org)** — a **0% gateway-fee, non-custodial multi-chain crypto payment gateway** supporting USDT, USDC, Solana, Arbitrum, Polygon, Base, TON, Tron, **Bitkub Chain (KUB / KUSDT)**, and **Bitcoin Lightning**.

## Included Examples

| Folder | Runtime | What It Demonstrates |
|---|---|---|
| [`node-webhook-verify/`](./node-webhook-verify/verify.mjs) | Node.js 18+ (ESM, zero dependencies) | Raw-body HMAC-SHA256 verification (`crypto.timingSafeEqual`), 300s replay-attack guard, `livemode` check, invoice idempotency, and built-in `--self-test` |
| [`python-fastapi-checkout/`](./python-fastapi-checkout/main.py) | Python 3.10+ / FastAPI | Create Paykub invoices (`POST /api/v1/invoices` with `x-api-key` & `fiat_amount`) + raw-body HMAC-SHA256 webhook handler (`hmac.compare_digest`) |
| [`php-woocommerce-ipn/`](./php-woocommerce-ipn/verify-ipn.php) | PHP 8+ / WooCommerce | Standalone IPN verifier reading `php://input`, verifying `x-paykub-signature` with `hash_hmac('sha256', ...)` + `hash_equals`, and completing WooCommerce orders |

---

## Quick Start

### 1. Node.js HMAC-SHA256 Webhook Verifier (Zero Dependencies)

Run the built-in self-test (5 security assertions: valid signature, duplicate idempotency, tampered body, stale replay, and `livemode` mismatch):

```bash
npm test
# or: node node-webhook-verify/verify.mjs --self-test
```

Start the local webhook listener:

```bash
PAYKUB_IPN_SECRET=whsec_your_secret PORT=8787 npm run start:webhook
```

### 2. Python FastAPI Checkout + Webhook

```bash
cd python-fastapi-checkout
pip install -r requirements.txt
export PAYKUB_API_KEY="pk_test_your_api_key"
export PAYKUB_IPN_SECRET="whsec_your_ipn_secret"
uvicorn main:app --host 0.0.0.0 --port 8000
```

### 3. PHP 8+ / WooCommerce IPN Handler

Drop [`php-woocommerce-ipn/verify-ipn.php`](./php-woocommerce-ipn/verify-ipn.php) into your WooCommerce gateway plugin or standalone PHP endpoint and set `PAYKUB_IPN_SECRET` in your server environment.

---

## Webhook Security Checklist

Every `invoice.paid` webhook from Paykub includes the `x-paykub-signature: sha256=<64-hex>` header computed over the **exact raw UTF-8 request bytes**:

1. **Hash raw bytes first** — never `JSON.parse()` and `JSON.stringify()` before computing HMAC-SHA256.
2. **Use constant-time comparison** — `crypto.timingSafeEqual` (Node.js), `hmac.compare_digest` (Python), or `hash_equals` (PHP).
3. **Enforce a 300-second replay window** — reject payloads whose `timestamp` drifts more than 300 seconds from server time.
4. **Verify `livemode`** — ensure testnet (`pk_test_`) callbacks cannot fulfill production orders.
5. **Deduplicate by `invoice.id`** — store `invoice.id` in a `UNIQUE` database column for idempotent order fulfillment.

---

## Official Paykub Documentation

- **Paykub Homepage**: https://paykub.org
- **API & SDK Hub**: https://paykub.org/docs
- **HMAC-SHA256 Webhook Verification Guide**: https://paykub.org/docs/webhooks-hmac-sha256
- **Solana USDC & SPL Payment API**: https://paykub.org/docs/solana-usdc-api
- **Python SDK & FastAPI Checkout Guide**: https://paykub.org/docs/python-sdk
- **WooCommerce & PHP IPN Plugin Guide**: https://paykub.org/docs/woocommerce-plugin
- **Bitkub Chain (KUB / KUSDT) API Guide**: https://paykub.org/docs/bitkub-chain-api
- **Non-Custodial Security Architecture**: https://paykub.org/security

## License

[MIT](./LICENSE) — free to fork, adapt, and use in commercial merchant backends.
