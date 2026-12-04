import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyReceipt, verifyReceiptV2, splitSseReceipt, splitSseReceiptV2 } from './receipt-ref.mjs';

const read = (name) => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));
const v1 = read('receipt-vectors.json');
const v2 = read('receipt-vectors-v2.json');
const n1 = read('receipt-negative-vectors.json');
const n2 = read('receipt-negative-vectors-v2.json');
const bytes = (s) => s === undefined ? undefined : Buffer.from(s, 'utf8');

function run(c, defaults, useV2) {
  const override = c.with || {};
  const e = { ...defaults.expect, ...(override.expect || {}) };
  for (const k of override.expect_remove || []) delete e[k];
  let token = c.token, body = bytes(e.body_utf8);
  if (c.stream_utf8 !== undefined) {
    const split = (useV2 ? splitSseReceiptV2 : splitSseReceipt)(bytes(c.stream_utf8));
    if (!split.ok) return split;
    token = split.token;
    body = split.body;
  }
  const expect = { body, request_body: bytes(e.request_body_utf8) };
  for (const k of ['method', 'path', 'network', 'payer', 'payee', 'asset', 'amount_atomic', 'settlement_ref', 'model']) expect[k] = e[k];
  const verify = useV2 && !c.v1 ? verifyReceiptV2 : verifyReceipt;
  return verify(token, { keys: override.keys ?? defaults.keys, iss: override.iss ?? defaults.iss,
    now_seconds: override.now_seconds ?? defaults.now_seconds, max_age_seconds: override.max_age_seconds ?? defaults.max_age_seconds, expect });
}

for (const [name, vectors, useV2] of [['v1', v1, false], ['v2', v2, true], ['v1 negative', n1, false], ['v2 negative', n2, true]]) {
  for (const c of vectors.cases) {
    test(`${name} reference ${c.name}`, () => {
      const result = run(c, vectors.defaults, useV2);
      if (c.expected.ok) assert.equal(result.ok, true, JSON.stringify(result));
      // A negative-vector case marked reason_undefined_by_spec passes on any refusal.
      else if (c.expected.reason_undefined_by_spec) assert.equal(result.ok, false, JSON.stringify(result));
      else assert.deepEqual({ ok: result.ok, reason: result.reason }, c.expected);
    });
  }
}
