/* Admin-only live unlock code generator (mirrors tools/make_unlock_code.py).
 * Protected by requireAuth (same HttpOnly HMAC session cookie as /api/stats).
 *
 * POST /api/unlock  { "device_code": "ODU-91A6-98B1-31F3" }
 * -> { ok: true, device_code, app_code, voucher_code, reply_template }
 */
'use strict';

const crypto = require('crypto');
const { json, requireAuth } = require('./_lib');

const SECRET_BLOB = Buffer.from(
  'a268f4d9d01d54d37ab4c8362dfaabb296801d763d57662a643486bc0ef86199',
  'hex'
);
const SECRET_MASK = Buffer.from(
  '1e3eac4406507f7d5099b5576312bf29c014a53c7cacdffcffaa4e0023a55723',
  'hex'
);
const DEVICE_RE = /^ODU-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/;

function getSecret() {
  const out = Buffer.alloc(SECRET_BLOB.length);
  for (let i = 0; i < SECRET_BLOB.length; i++) {
    out[i] = SECRET_BLOB[i] ^ SECRET_MASK[i];
  }
  return out;
}

function formatCode(hex16) {
  return hex16.match(/.{1,4}/g).join('-');
}

function mint(deviceCode, domain) {
  const digest = crypto
    .createHmac('sha256', getSecret())
    .update(Buffer.from(domain + deviceCode, 'utf8'))
    .digest();
  return formatCode(digest.subarray(0, 8).toString('hex').toUpperCase());
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); } catch { resolve({}); }
    });
  });
}

module.exports = requireAuth(async (req, res) => {
  if (req.method !== 'POST') {
    return json(res, 405, { error: 'method not allowed' });
  }
  const body = await readBody(req);
  const dev = String(body.device_code || '').trim().toUpperCase();
  if (!DEVICE_RE.test(dev)) {
    return json(res, 400, {
      error: 'Invalid device code (expected ODU-XXXX-XXXX-XXXX)',
    });
  }
  const appCode = mint(dev, 'odu-tracker/app-unlock-v1');
  const voucherCode = mint(dev, 'odu-tracker/unlock-v1');
  const replyTemplate = [
    `Your ODU Tracker unlock code is: ${appCode}`,
    `Open the app, tap "Already paid? Enter your licence code", enter ${appCode}, then tap ACTIVATE.`,
    `The app unlocks permanently on this device (${dev}). Keep this code saved — it re-unlocks after a reinstall.`,
  ].join('\n');

  return json(res, 200, {
    ok: true,
    device_code: dev,
    app_code: appCode,
    voucher_code: voucherCode,
    reply_template: replyTemplate,
  });
});
