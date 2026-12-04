// Runs every file in vectors/ (v1, v2, the negative vectors, the live fixture) and the fetch wrapper. node --test test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import crypto from 'node:crypto';
import { verifyReceipt, verifyReceiptV2, signReceiptV2, splitSseReceipt, splitSseReceiptV2, withReceiptVerification, expectedTokenAccount, KEYS_PATH, SOLANA_NETWORK_ALIASES, b58encode, b58decode } from './index.mjs';

const dir = new URL(process.env.RECEIPT_VECTORS_DIR ? 'file://' + process.env.RECEIPT_VECTORS_DIR.replace(/\/?$/, '/') : '../vectors/', import.meta.url);
const loaded = new Set();
const load = (name) => { loaded.add(name); return JSON.parse(readFileSync(new URL(name, dir), 'utf8')); };
const V = load('receipt-vectors.json');
const F = load('receipt-fixture-live-20261123.json');
const V2 = load('receipt-vectors-v2.json');
const N = load('receipt-negative-vectors.json');
const N2 = load('receipt-negative-vectors-v2.json');
const utf8 = (s) => Buffer.from(s, 'utf8');

function optsFor(c, doc = V) {
  const d = doc.defaults, w = c.with || {};
  const e = { ...d.expect, ...(w.expect || {}) };
  for (const k of w.expect_remove || []) delete e[k];
  return {
    keys: w.keys ?? d.keys, iss: w.iss ?? d.iss, now_seconds: w.now_seconds ?? d.now_seconds,
    max_age_seconds: w.max_age_seconds ?? d.max_age_seconds, e,
  };
}

function runCase(c, doc = V) {
  const { e, ...o } = optsFor(c, doc);
  let token = c.token, body = e.body_utf8 === undefined ? undefined : utf8(e.body_utf8);
  if (c.stream_utf8 !== undefined) {
    const s = splitSseReceipt(utf8(c.stream_utf8));
    if (!s.ok) return s;
    token = s.token; body = s.body;
  }
  const expect = { body, request_body: e.request_body_utf8 === undefined ? undefined : utf8(e.request_body_utf8) };
  for (const k of ['method', 'path', 'network', 'payer', 'payee', 'asset', 'amount_atomic', 'settlement_ref', 'model']) expect[k] = e[k];
  return verifyReceipt(token, { ...o, expect });
}

test('vector file has 54 cases', () => assert.equal(V.cases.length, 54));

for (const c of V.cases) {
  test('vector ' + c.name, () => {
    const r = runCase(c);
    if (c.expected.ok) assert.equal(r.ok, true, JSON.stringify(r));
    else assert.deepEqual({ ok: r.ok, reason: r.reason }, { ok: false, reason: c.expected.reason });
  });
}

// --- v2 (Solana) vectors ---------------------------------------------------
function runCaseV2(c, doc = V2) {
  const d = doc.defaults, w = c.with || {};
  const e = { ...d.expect, ...(w.expect || {}) };
  let token = c.token, body = e.body_utf8 === undefined ? undefined : utf8(e.body_utf8);
  if (c.stream_utf8 !== undefined) {
    const s = splitSseReceiptV2(utf8(c.stream_utf8));
    if (!s.ok) return s;
    token = s.token; body = s.body;
  }
  const expect = { body, request_body: e.request_body_utf8 === undefined ? undefined : utf8(e.request_body_utf8) };
  for (const k of ['method', 'path', 'network', 'payer', 'payee', 'asset', 'amount_atomic', 'settlement_ref', 'model']) expect[k] = e[k];
  if (c.v1) return verifyReceipt(token, { keys: w.keys ?? d.keys, iss: w.iss ?? d.iss, now_seconds: w.now_seconds ?? d.now_seconds, max_age_seconds: w.max_age_seconds ?? d.max_age_seconds, expect });
  return verifyReceiptV2(token, { keys: w.keys ?? d.keys, iss: w.iss ?? d.iss, now_seconds: w.now_seconds ?? d.now_seconds, max_age_seconds: w.max_age_seconds ?? d.max_age_seconds, expect });
}

test('v2 vector file has 27 cases', () => assert.equal(V2.cases.length, 27));

for (const c of V2.cases) {
  test('v2 vector ' + c.name, () => {
    const r = runCaseV2(c);
    if (c.expected.ok) assert.equal(r.ok, true, JSON.stringify(r));
    else assert.deepEqual({ ok: r.ok, reason: r.reason }, { ok: false, reason: c.expected.reason });
  });
}

// receipt-negative-vectors.json and -v2.json, from reference/gen-negative-vectors.mjs. A case marked
// reason_undefined_by_spec passes on any refusal: SPEC.md names no reason for it.
function checkNegative(c, r) {
  if (c.expected.ok) assert.equal(r.ok, true, JSON.stringify(r));
  else if (c.expected.reason_undefined_by_spec) assert.equal(r.ok, false, JSON.stringify(r));
  else assert.deepEqual({ ok: r.ok, reason: r.reason }, { ok: false, reason: c.expected.reason });
}

test('negative vector files have 69 and 28 cases', () => {
  assert.equal(N.cases.length, 69);
  assert.equal(N2.cases.length, 28);
});

for (const c of N.cases) test('negative vector ' + c.name, () => checkNegative(c, runCase(c, N)));
for (const c of N2.cases) test('v2 negative vector ' + c.name, () => checkNegative(c, runCaseV2(c, N2)));

test('every file in the vectors directory is read by this runner', { skip: process.env.RECEIPT_VECTORS_DIR ? 'RECEIPT_VECTORS_DIR is set' : false }, () => {
  assert.deepEqual(readdirSync(dir).sort().filter((f) => !loaded.has(f)), []);
});

test('expectedTokenAccount is deterministic, distinct per owner, and rejects bad keys', () => {
  const d = V2.defaults.expect;
  const ata = expectedTokenAccount(d.payee, d.asset, 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
  assert.equal(ata, expectedTokenAccount(d.payee, d.asset, 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'));
  assert.notEqual(ata, expectedTokenAccount(d.payer, d.asset, 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'));
  assert.throws(() => expectedTokenAccount('0x1234', d.asset, 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'));
});

test('associated token account matches Solana SDK derivation', () => {
  assert.equal(expectedTokenAccount('J2h49Qf8P4kttEUbhkUPdv2zHAXE6pA7QQ2gN65dhEYv', 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'), '3tD7BaYApmBMWr1ayyiKYq4N4fyHPMqZVxmRzVWtRVsc');
});

test('v2 accepts EVM formats and compares hex case insensitively', () => {
  const seed = crypto.createHash('sha256').update(V.test_keys[0].seed_text).digest();
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const s = signReceiptV2(V.non_stream.receipt, key);
  assert.equal(s.ok, true, s.reason);
  const { e, ...opts } = optsFor({});
  const expect = { ...e, body: utf8(e.body_utf8), request_body: utf8(e.request_body_utf8), payer: e.payer.toUpperCase().replace('0X', '0x') };
  assert.equal(verifyReceiptV2(s.token, { ...opts, expect }).ok, true);
});

test('fetch wrapper verifies a Solana v2 receipt', async () => {
  const d = V2.defaults, e = d.expect, token = V2.cases.find((c) => c.name === 'v2_valid_header').token;
  const payment = Buffer.from(JSON.stringify({ success: true, transaction: e.settlement_ref, network: e.network, payer: e.payer })).toString('base64');
  const f = withReceiptVerification(mockFetch(200, { 'content-type': 'application/json', 'outbid-receipt': token, 'payment-response': payment }, e.body_utf8), {
    keys: d.keys, iss: d.iss, maxAgeSeconds: d.max_age_seconds, now: () => d.now_seconds,
    expect: { payee: e.payee, asset: e.asset, amount_atomic: e.amount_atomic },
  });
  const res = await f('https://outbid.example/v1/chat/completions', { method: 'POST', body: e.request_body_utf8 });
  assert.equal(res.receipt.ok, true, JSON.stringify(res.receipt));
});

test('fetch wrapper verifies a Solana v2 stream', async () => {
  const d = V2.defaults, e = d.expect, c = V2.cases.find((v) => v.name === 'v2_valid_stream');
  const payment = Buffer.from(JSON.stringify({ success: true, transaction: e.settlement_ref, network: e.network, payer: e.payer })).toString('base64');
  const f = withReceiptVerification(mockFetch(200, { 'content-type': 'text/event-stream', 'payment-response': payment }, c.stream_utf8), {
    keys: d.keys, iss: d.iss, maxAgeSeconds: d.max_age_seconds, now: () => d.now_seconds,
    expect: { payee: e.payee, asset: e.asset, amount_atomic: e.amount_atomic },
  });
  const res = await f('https://outbid.example/v1/chat/completions', { method: 'POST', body: e.request_body_utf8 });
  assert.equal(res.receipt.reason, 'pending');
  assert.equal(await res.text(), c.stream_utf8);
  const verified = await res.receiptReady;
  assert.equal(verified.ok, true, JSON.stringify(verified));
});

// The valid v2 header vector behind a payment response the test chooses; expect adds to the three payment terms.
const v2Wrapped = async (paymentResponse, expect = {}) => {
  const d = V2.defaults, e = d.expect, token = V2.cases.find((c) => c.name === 'v2_valid_header').token;
  const payment = Buffer.from(JSON.stringify({ success: true, transaction: e.settlement_ref, ...paymentResponse })).toString('base64');
  const f = withReceiptVerification(mockFetch(200, { 'content-type': 'application/json', 'outbid-receipt': token, 'payment-response': payment }, e.body_utf8), {
    keys: d.keys, iss: d.iss, maxAgeSeconds: d.max_age_seconds, now: () => d.now_seconds,
    expect: { payee: e.payee, asset: e.asset, amount_atomic: e.amount_atomic, ...expect },
  });
  return (await f('https://outbid.example/v1/chat/completions', { method: 'POST', body: e.request_body_utf8 })).receipt;
};

test('wrapper: a legacy Solana network name in the payment response is read as its CAIP-2 id', async () => {
  const e = V2.defaults.expect;
  assert.equal(SOLANA_NETWORK_ALIASES.solana, e.network);
  assert.equal((await v2Wrapped({ network: 'solana', payer: e.payer })).ok, true);
  assert.equal((await v2Wrapped({ network: 'solana-devnet', payer: e.payer })).reason, 'mismatch:network');
  assert.equal((await v2Wrapped({ network: 'Solana', payer: e.payer })).reason, 'mismatch:network');
  // Only the two own keys are names: a prototype key stays the text the facilitator sent.
  for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    assert.equal(Object.hasOwn(SOLANA_NETWORK_ALIASES, name), false);
    assert.equal((await v2Wrapped({ network: name, payer: e.payer })).reason, 'mismatch:network');
  }
  // A value the caller passes is compared as given.
  assert.equal((await v2Wrapped({ network: e.network, payer: e.payer }, { network: 'solana' })).reason, 'mismatch:network');
});

test('wrapper: on Solana the buyer names the payer when the payment response leaves it out or names another key', async () => {
  const e = V2.defaults.expect;
  assert.equal((await v2Wrapped({ network: e.network })).reason, 'missing_expectation:payer');
  assert.equal((await v2Wrapped({ network: e.network, payer: e.payee })).reason, 'mismatch:payer');
  assert.equal((await v2Wrapped({ network: e.network }, { payer: e.payer })).ok, true);
  assert.equal((await v2Wrapped({ network: e.network, payer: e.payee }, { payer: e.payer })).ok, true);
});

test('b58encode and b58decode round-trip leading zero bytes; empty bytes are the empty string', () => {
  assert.equal(b58encode(new Uint8Array(0)), '');
  assert.equal(b58encode(Uint8Array.from([0])), '1');
  for (const bytes of [[0], [0, 0, 1], [1], [255, 255], Array(32).fill(0), Array(32).fill(255)]) {
    assert.deepEqual([...b58decode(b58encode(Uint8Array.from(bytes)))], bytes);
  }
  assert.throws(() => b58decode(''));
});

const fixtureExpect = () => ({
  body: Buffer.from(F.expect.body_base64, 'base64'), request_body: utf8(F.expect.request_body_utf8),
  method: F.expect.method, path: F.expect.path, network: F.expect.network, payer: F.expect.payer, payee: F.expect.payee,
  asset: F.expect.asset, amount_atomic: F.expect.amount_atomic, settlement_ref: F.expect.settlement_ref, model: F.expect.model,
});

test('live fixture (house payment, 2026-11-23) verifies', () => {
  const r = verifyReceipt(F.token, { keys: F.keys, iss: F.iss, expect: fixtureExpect(), max_age_seconds: F.max_age_seconds, now_seconds: F.now_seconds });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.kid, F.result.kid);
});

test('live fixture refuses a changed body', () => {
  const ex = fixtureExpect(); ex.body = Buffer.concat([ex.body, utf8(' ')]);
  const r = verifyReceipt(F.token, { keys: F.keys, iss: F.iss, expect: ex, max_age_seconds: F.max_age_seconds, now_seconds: F.now_seconds });
  assert.deepEqual({ ok: r.ok, reason: r.reason }, { ok: false, reason: 'mismatch:body_sha256' });
});

// --- fetch wrapper ---------------------------------------------------------
const paymentResponse = (o) => Buffer.from(JSON.stringify({ success: true, ...o })).toString('base64');
const mockFetch = (status, headers, body) => async () => new Response(body, { status, headers });

const fixtureWrapperOpts = () => ({
  keys: F.keys, iss: F.iss, maxAgeSeconds: F.max_age_seconds, now: () => F.now_seconds,
  expect: { payee: F.expect.payee, asset: F.expect.asset, amount_atomic: F.expect.amount_atomic },
});
const fixtureHeaders = (extra = {}) => ({
  'content-type': 'application/json', 'outbid-receipt': F.token,
  'payment-response': paymentResponse({ transaction: F.expect.settlement_ref, network: F.expect.network, payer: F.expect.payer }), ...extra,
});
const fixtureInit = () => ({ method: 'POST', body: F.expect.request_body_utf8 });

test('wrapper: JSON header receipt ok, body intact', async () => {
  const body = Buffer.from(F.expect.body_base64, 'base64');
  const f = withReceiptVerification(mockFetch(200, fixtureHeaders(), body), fixtureWrapperOpts());
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.equal(res.receipt.ok, true, JSON.stringify(res.receipt));
  assert.deepEqual(Buffer.from(await res.arrayBuffer()), body);
});

const headersWith = (receiptHeaders) => {
  const h = fixtureHeaders(); delete h['outbid-receipt'];
  return { ...h, ...receiptHeaders };
};

test('wrapper: only the new Outbid-Receipt header verifies', async () => {
  const h = headersWith({ 'outbid-receipt': F.token });
  assert.equal('x-outbid-receipt' in h, false);
  const f = withReceiptVerification(mockFetch(200, h, Buffer.from(F.expect.body_base64, 'base64')), fixtureWrapperOpts());
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.deepEqual(res.receipt, { ok: true, reason: null, kid: F.result.kid });
});

test('wrapper: only the old X-Outbid-Receipt header still verifies (alias until 2027-01-31)', async () => {
  const h = headersWith({ 'x-outbid-receipt': F.token });
  assert.equal('outbid-receipt' in h, false);
  const f = withReceiptVerification(mockFetch(200, h, Buffer.from(F.expect.body_base64, 'base64')), fixtureWrapperOpts());
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.deepEqual(res.receipt, { ok: true, reason: null, kid: F.result.kid });
});

test('wrapper: with both headers, Outbid-Receipt is the one read', async () => {
  const body = Buffer.from(F.expect.body_base64, 'base64');
  const good = withReceiptVerification(mockFetch(200, headersWith({ 'outbid-receipt': F.token, 'x-outbid-receipt': 'v1.AAAA.AAAA' }), body), fixtureWrapperOpts());
  assert.equal((await good('https://outbid.sh/v1/chat/completions', fixtureInit())).receipt.ok, true);
  const bad = withReceiptVerification(mockFetch(200, headersWith({ 'outbid-receipt': 'v1.AAAA.AAAA', 'x-outbid-receipt': F.token }), body), fixtureWrapperOpts());
  assert.equal((await bad('https://outbid.sh/v1/chat/completions', fixtureInit())).receipt.ok, false);
});

test('wrapper: KEYS_PATH is the renamed path', () => assert.equal(KEYS_PATH, '/.well-known/outbid-receipt-keys.json'));

test('wrapper: tampered body is still returned, receipt refused', async () => {
  const body = Buffer.concat([Buffer.from(F.expect.body_base64, 'base64'), utf8('x')]);
  const f = withReceiptVerification(mockFetch(200, fixtureHeaders(), body), fixtureWrapperOpts());
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.deepEqual(res.receipt, { ok: false, reason: 'mismatch:body_sha256' });
  assert.deepEqual(Buffer.from(await res.arrayBuffer()), body);
});

test('wrapper: missing payment terms is missing_expectation, not a pass', async () => {
  const o = fixtureWrapperOpts(); delete o.expect;
  const f = withReceiptVerification(mockFetch(200, fixtureHeaders(), Buffer.from(F.expect.body_base64, 'base64')), o);
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.deepEqual(res.receipt, { ok: false, reason: 'missing_expectation:payee' });
});

test('wrapper: paid 200 without a receipt is returned with no_receipt', async () => {
  const f = withReceiptVerification(mockFetch(200, { 'content-type': 'application/json' }, '{"ok":1}'), fixtureWrapperOpts());
  const res = await f('https://outbid.sh/v1/chat/completions', fixtureInit());
  assert.deepEqual(res.receipt, { ok: false, reason: 'no_receipt' });
  assert.equal(await res.text(), '{"ok":1}');
});

test('wrapper: garbage options never throw', async () => {
  const f = withReceiptVerification(mockFetch(200, fixtureHeaders(), 'x'), null);
  const res = await f('https://outbid.sh/v1/chat/completions', { method: 'POST', body: 'x' });
  assert.equal(res.receipt.ok, false);
  assert.equal(await res.text(), 'x');
});

const sseOpts = () => {
  const d = V.defaults;
  return { keys: d.keys, iss: d.iss, maxAgeSeconds: d.max_age_seconds, now: () => d.now_seconds,
    expect: { payee: d.expect.payee, asset: d.expect.asset, amount_atomic: d.expect.amount_atomic } };
};
const sseHeaders = () => ({ 'content-type': 'text/event-stream',
  'payment-response': paymentResponse({ transaction: V.sse.receipt.settlement_ref, network: V.defaults.expect.network, payer: V.defaults.expect.payer }) });

test('wrapper: SSE trailer receipt ok after the stream ends, stream intact', async () => {
  const f = withReceiptVerification(mockFetch(200, sseHeaders(), V.sse.stream_utf8), sseOpts());
  const res = await f('https://outbid.example/v1/chat/completions', { method: 'POST', body: V.sse.request_body_utf8 });
  assert.equal(res.receipt.reason, 'pending');
  const text = await res.text();
  assert.equal(text, V.sse.stream_utf8);
  const v = await res.receiptReady;
  assert.equal(v.ok, true, JSON.stringify(v));
  assert.equal(res.receipt.ok, true);
});

test('wrapper: SSE with digest comment only is no_receipt', async () => {
  const s = V.cases.find((c) => c.name === 'sse_digest_comment_only').stream_utf8;
  const f = withReceiptVerification(mockFetch(200, sseHeaders(), s), sseOpts());
  const res = await f('https://outbid.example/v1/chat/completions', { method: 'POST', body: V.sse.request_body_utf8 });
  assert.equal(await res.text(), s);
  assert.deepEqual(await res.receiptReady, { ok: false, reason: 'no_receipt' });
});
