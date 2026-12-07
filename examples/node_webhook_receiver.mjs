#!/usr/bin/env node
/**
 * Zero-dependency Node.js >= 20 webhook receiver for Schreiner Payment System.
 *
 * Verifies X-Schreiner-Pay-Signature (HMAC-SHA256) in constant time with a
 * 5-minute replay tolerance window using built-in node:http and node:crypto.
 *
 * Run:
 *   SCHREINER_PAY_WEBHOOK_SECRET="replace-me" node examples/node_webhook_receiver.mjs
 */

import crypto from 'node:crypto';
import http from 'node:http';

const PORT = Number(process.env.PORT || 9001);
const SECRET =
  process.env.SCHREINER_PAY_WEBHOOK_SECRET || 'schreiner-pay-dev-webhook-secret-change-me';
const TOLERANCE_SECONDS = 300;

export function verifySchreinerPayWebhook({
  secret,
  timestamp,
  signature,
  rawBody,
  toleranceSeconds = TOLERANCE_SECONDS,
}) {
  if (!timestamp || !signature || !signature.startsWith('v1=')) {
    return false;
  }
  const tsNum = Number.parseInt(timestamp, 10);
  if (!Number.isFinite(tsNum)) {
    return false;
  }
  if (toleranceSeconds > 0 && Math.abs(Math.floor(Date.now() / 1000) - tsNum) > toleranceSeconds) {
    return false;
  }
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  const expected = crypto
    .createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), bodyBuf]))
    .digest('hex');

  const provided = signature.slice(3);
  if (expected.length !== provided.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(expected, 'utf8'), Buffer.from(provided, 'utf8'));
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/webhooks/schreiner-pay') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'not_found' }));
      return;
    }

    const rawBody = await readRawBody(req);
    const ts = String(req.headers['x-schreiner-pay-timestamp'] || '');
    const sig = String(req.headers['x-schreiner-pay-signature'] || '');
    const eventType = String(req.headers['x-schreiner-pay-event'] || '');

    const valid = verifySchreinerPayWebhook({
      secret: SECRET,
      timestamp: ts,
      signature: sig,
      rawBody,
    });
    if (!valid) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'invalid_signature' }));
      return;
    }

    const payload = JSON.parse(rawBody.toString('utf8'));
    console.log(
      `[webhook] verified event=${eventType} checkout=${payload.checkout_id} status=${payload.data?.status}`,
    );

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  server.listen(PORT, '127.0.0.1', () => {
    console.log(`Listening for Schreiner Payment System webhooks on http://127.0.0.1:${PORT}/webhooks/schreiner-pay`);
  });
}
