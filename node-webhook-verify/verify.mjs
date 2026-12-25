#!/usr/bin/env node
/**
 * Paykub HMAC-SHA256 Webhook (IPN) Verifier — Zero-Dependency Node.js ESM
 * Docs: https://paykub.org/docs/webhooks-hmac-sha256
 *
 * Run self-test:
 *   node node-webhook-verify/verify.mjs --self-test
 *
 * Run HTTP webhook listener:
 *   PAYKUB_IPN_SECRET=whsec_your_secret PORT=8787 node node-webhook-verify/verify.mjs
 */

import crypto from 'node:crypto';
import http from 'node:http';
import assert from 'node:assert/strict';

export const DEFAULT_MAX_DRIFT_SECONDS = 300;

/**
 * Compute expected Paykub signature header value: "sha256=<64-hex>"
 * @param {string | Buffer} rawBody
 * @param {string} ipnSecret
 */
export function computePaykubSignature(rawBody, ipnSecret) {
  if (!ipnSecret) {
    throw new Error('PAYKUB_IPN_SECRET is required');
  }
  const digest = crypto.createHmac('sha256', ipnSecret).update(rawBody).digest('hex');
  return `sha256=${digest}`;
}

/**
 * Constant-time HMAC-SHA256 signature verification against raw request bytes.
 * @param {string | Buffer} rawBody
 * @param {string | undefined} signatureHeader
 * @param {string} ipnSecret
 */
export function verifyPaykubSignature(rawBody, signatureHeader, ipnSecret) {
  if (!signatureHeader || !ipnSecret) return false;
  const expected = computePaykubSignature(rawBody, ipnSecret);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(signatureHeader).trim(), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * Full webhook verification: signature + replay window + livemode + idempotency.
 * @param {{
 *   rawBody: string | Buffer,
 *   signatureHeader: string | undefined,
 *   ipnSecret: string,
 *   expectedLivemode?: boolean,
 *   maxDriftSeconds?: number,
 *   nowUnix?: number,
 *   processedInvoiceIds?: Set<string>,
 * }} opts
 */
export function verifyPaykubWebhook(opts) {
  const {
    rawBody,
    signatureHeader,
    ipnSecret,
    expectedLivemode,
    maxDriftSeconds = DEFAULT_MAX_DRIFT_SECONDS,
    nowUnix = Math.floor(Date.now() / 1000),
    processedInvoiceIds,
  } = opts;

  if (!verifyPaykubSignature(rawBody, signatureHeader, ipnSecret)) {
    return { ok: false, status: 401, error: 'invalid_signature' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody);
  } catch {
    return { ok: false, status: 400, error: 'invalid_json' };
  }

  const ts = Number(payload?.timestamp ?? 0);
  if (!Number.isFinite(ts) || Math.abs(nowUnix - ts) > maxDriftSeconds) {
    return { ok: false, status: 400, error: 'timestamp_expired' };
  }

  if (typeof expectedLivemode === 'boolean' && payload.livemode !== expectedLivemode) {
    return { ok: false, status: 400, error: 'livemode_mismatch' };
  }

  const invoiceId = payload?.invoice?.id ? String(payload.invoice.id) : null;
  if (invoiceId && processedInvoiceIds?.has(invoiceId)) {
    return { ok: true, status: 200, duplicate: true, payload };
  }

  if (invoiceId && processedInvoiceIds) {
    processedInvoiceIds.add(invoiceId);
  }

  return { ok: true, status: 200, duplicate: false, payload };
}

function runSelfTest() {
  const secret = 'whsec_test_paykub_example_secret_2026';
  const nowUnix = Math.floor(Date.now() / 1000);
  const processed = new Set();

  const validPayload = JSON.stringify({
    event: 'invoice.paid',
    livemode: true,
    timestamp: nowUnix,
    invoice: {
      id: 'inv_01J9PAYKUBTEST0001',
      code: 'INV-SOL-1042',
      fiat_amount: 49.99,
      fiat_currency: 'USD',
      asset: 'USDC',
      network: 'solana',
      tx_hash: '5xPaykubDemoTxHash',
    },
  });

  const validSig = computePaykubSignature(validPayload, secret);

  // 1. Valid webhook passes
  const r1 = verifyPaykubWebhook({
    rawBody: validPayload,
    signatureHeader: validSig,
    ipnSecret: secret,
    expectedLivemode: true,
    nowUnix,
    processedInvoiceIds: processed,
  });
  assert.equal(r1.ok, true);
  assert.equal(r1.duplicate, false);

  // 2. Duplicate delivery is detected idempotently
  const r2 = verifyPaykubWebhook({
    rawBody: validPayload,
    signatureHeader: validSig,
    ipnSecret: secret,
    expectedLivemode: true,
    nowUnix,
    processedInvoiceIds: processed,
  });
  assert.equal(r2.ok, true);
  assert.equal(r2.duplicate, true);

  // 3. Tampered body fails signature check
  const tamperedPayload = validPayload.replace('49.99', '0.01');
  const r3 = verifyPaykubWebhook({
    rawBody: tamperedPayload,
    signatureHeader: validSig,
    ipnSecret: secret,
    nowUnix,
  });
  assert.equal(r3.ok, false);
  assert.equal(r3.error, 'invalid_signature');

  // 4. Replayed old timestamp (> 300s) is rejected
  const stalePayload = JSON.stringify({
    event: 'invoice.paid',
    livemode: true,
    timestamp: nowUnix - 600,
    invoice: { id: 'inv_stale_0002' },
  });
  const staleSig = computePaykubSignature(stalePayload, secret);
  const r4 = verifyPaykubWebhook({
    rawBody: stalePayload,
    signatureHeader: staleSig,
    ipnSecret: secret,
    nowUnix,
  });
  assert.equal(r4.ok, false);
  assert.equal(r4.error, 'timestamp_expired');

  // 5. Wrong livemode is rejected
  const testModePayload = JSON.stringify({
    event: 'invoice.paid',
    livemode: false,
    timestamp: nowUnix,
    invoice: { id: 'inv_testnet_0003' },
  });
  const testModeSig = computePaykubSignature(testModePayload, secret);
  const r5 = verifyPaykubWebhook({
    rawBody: testModePayload,
    signatureHeader: testModeSig,
    ipnSecret: secret,
    expectedLivemode: true,
    nowUnix,
  });
  assert.equal(r5.ok, false);
  assert.equal(r5.error, 'livemode_mismatch');

  console.log('[paykub-webhook-verify] Self-test PASSED (5/5 assertions: valid, idempotency, tamper, replay, livemode).');
}

function startServer() {
  const secret = process.env.PAYKUB_IPN_SECRET || '';
  if (!secret) {
    console.error('Set PAYKUB_IPN_SECRET before starting the listener, or pass --self-test.');
    process.exit(1);
  }
  const port = Number(process.env.PORT || 8787);
  const processedInvoiceIds = new Set();

  const server = http.createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/webhooks/paykub') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
      return;
    }

    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks);
      const result = verifyPaykubWebhook({
        rawBody,
        signatureHeader: req.headers['x-paykub-signature'],
        ipnSecret: secret,
        processedInvoiceIds,
      });

      if (!result.ok) {
        res.writeHead(result.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: result.error }));
        return;
      }

      if (!result.duplicate && result.payload.event === 'invoice.paid') {
        // Fulfill merchant order here using result.payload.invoice.id
        console.log('Fulfilling invoice:', result.payload.invoice?.id);
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true, duplicate: result.duplicate }));
    });
  });

  server.listen(port, () => {
    console.log(`Paykub webhook listener ready on http://localhost:${port}/webhooks/paykub`);
  });
}

if (process.argv.includes('--self-test')) {
  runSelfTest();
} else if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'))) {
  startServer();
}
