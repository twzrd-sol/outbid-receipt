// Writes vectors/receipt-vectors-v2.json: the Outbid-Receipt v2 test vectors (spec rev C).
// node reference/make-vectors-v2.mjs            writes the file
// node reference/make-vectors-v2.mjs --check    exits 1 if the file on disk differs from what this script makes
// Deterministic: fixed keys (the v1 test keys), fixed times, values derived from fixed sentences. Ed25519 is deterministic.
import crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { signReceipt, canonicalPayload, verifyReceipt, sseTrailer, sha256Hex, base58Encode, DOMAIN, DOMAIN_V2 } from './receipt-ref.mjs';

const OUT = new URL('../vectors/receipt-vectors-v2.json', import.meta.url);
const V1 = JSON.parse(readFileSync(new URL('../vectors/receipt-vectors.json', import.meta.url), 'utf8'));

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const privateKeyFrom = (seedText) => crypto.createPrivateKey({
  key: Buffer.concat([PKCS8_PREFIX, crypto.createHash('sha256').update(seedText, 'ascii').digest()]), format: 'der', type: 'pkcs8',
});
const [K1, K2] = V1.test_keys;
const pk1 = privateKeyFrom(K1.seed_text);
const pk2 = privateKeyFrom(K2.seed_text);
const pin = ({ seed_text, ...k }) => k;
const b64u = (b) => Buffer.from(b).toString('base64url');
const utf8 = (s) => Buffer.from(s, 'utf8');
const sha = (alg, s) => crypto.createHash(alg).update(s, 'ascii').digest();

// --- test values ------------------------------------------------------------
const SOL_MAINNET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_DEVNET = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';   // mainnet USDC, a real public mint
const key32 = (s) => base58Encode(sha('sha256', 'outbid receipt spec v2 TEST ' + s));
const sig64 = (s) => base58Encode(sha('sha512', 'outbid receipt spec v2 TEST ' + s));
const PAYER = key32('payer wallet, not a real account');
const PAYEE = key32('payee wallet, not a real account');
const OTHER = key32('another wallet, not a real account');
const SETTLE = sig64('settlement signature, not a real transaction');
const SETTLE_SSE = sig64('stream settlement signature, not a real transaction');
const SETTLE_OTHER = sig64('other settlement signature, not a real transaction');

const ISS = V1.defaults.iss;
const ISSUED = 1795392000;
const NOW = 1795392030;
const MODEL = 'paid/model-a';
const PATH = '/v1/chat/completions';
const REQ = V1.non_stream.request_body_utf8;
const BODY = V1.non_stream.response_body_utf8;
const SSE_REQ = V1.sse.request_body_utf8;
const SSE_BODY = V1.sse.body_utf8;
const AMOUNT = '1500';

const base = (over = {}) => ({
  iss: ISS, kid: K1.kid, issued_at: ISSUED,
  request: { method: 'POST', path: PATH, sha256: sha256Hex(utf8(REQ)) },
  network: SOL_MAINNET, payer: PAYER, payee: PAYEE, asset: USDC_MINT, amount_atomic: AMOUNT,
  settlement_ref: SETTLE, resolved_model: MODEL, body_sha256: sha256Hex(utf8(BODY)), ...over,
});
const must = (r) => { if (!r.ok) throw new Error('sign: ' + r.reason); return r.token; };
const v2 = (fields, key = pk1) => must(signReceipt(fields, key, 'v2'));
// Sign any payload text under any domain and prefix. For cases the signer rightly refuses to make.
const raw = (payloadText, { domain = DOMAIN_V2, prefix = 'v2', key = pk1 } = {}) => {
  const p = b64u(utf8(payloadText));
  return prefix + '.' + p + '.' + b64u(crypto.sign(null, Buffer.from(domain + '.' + p, 'ascii'), key));
};
const rawFields = (fields, opts) => raw(canonicalPayload(fields), opts);

// --- worked examples ----------------------------------------------------------
const nsFields = base();
const nsPayloadText = canonicalPayload(nsFields);
const nsToken = v2(nsFields);
const [, nsPayload, nsSig] = nsToken.split('.');

const sseFields = base({
  issued_at: ISSUED + 5, settlement_ref: SETTLE_SSE,
  request: { method: 'POST', path: PATH, sha256: sha256Hex(utf8(SSE_REQ)) }, body_sha256: sha256Hex(utf8(SSE_BODY)),
});
const sseToken = v2(sseFields);
const sseTrailerText = sseTrailer(utf8(SSE_BODY), sseToken);
const sseStream = SSE_BODY + sseTrailerText;
const sseWith = { expect: { request_body_utf8: SSE_REQ, settlement_ref: SETTLE_SSE } };

// The v1 non-stream vector's Base values, for v2-on-EVM cases.
const EVM = V1.defaults.expect;
const evmFields = { ...V1.non_stream.receipt };
const evmWith = { expect: { network: EVM.network, payer: EVM.payer, payee: EVM.payee, asset: EVM.asset, settlement_ref: EVM.settlement_ref } };

// Byte tweaks that keep base64url canonical: change one character of the payload or the signature.
const swapChar = (s, i) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1);
const tamperedPayload = canonicalPayload({ ...nsFields, amount_atomic: '1' });   // a cheaper price, same signature
const changeOneByteSameLength = (s) => s.replace('"content":"ok"', '"content":"no"');

const cases = [
  // ok
  { name: 'valid_solana_non_stream', what: 'A Solana mainnet USDC receipt, as the Outbid-Receipt header value.', token: nsToken, expected: { ok: true } },
  { name: 'valid_solana_sse', what: 'The Solana stream receipt, read from the last SSE comment of the whole stream.', stream_utf8: sseStream, with: sseWith, expected: { ok: true } },
  { name: 'valid_solana_second_pinned_key', what: 'Two pinned keys; the second one signed.', token: v2(base({ kid: K2.kid }), pk2), with: { keys: [pin(K1), pin(K2)] }, expected: { ok: true } },
  { name: 'valid_solana_devnet', what: 'A devnet receipt: the network is the devnet CAIP-2 id.', token: v2(base({ network: SOL_DEVNET })), with: { expect: { network: SOL_DEVNET } }, expected: { ok: true } },
  { name: 'valid_v2_evm', what: 'v2 also carries EVM receipts, in exactly the v1 formats, under the v2 domain.', token: v2(evmFields), with: evmWith, expected: { ok: true } },
  { name: 'valid_v2_evm_uppercase_hex_expectations', what: 'On EVM, the buyer\'s hex expectations are still compared without letter case.', token: v2(evmFields), with: { expect: { ...evmWith.expect, payer: EVM.payer.toUpperCase().replace('0X', '0x'), settlement_ref: EVM.settlement_ref.toUpperCase().replace('0X', '0x') } }, expected: { ok: true } },

  // signature and version
  { name: 'tampered_payload', what: 'The payload says amount 1; the signature is for 1500.', token: 'v2.' + b64u(utf8(tamperedPayload)) + '.' + nsSig, expected: { ok: false, reason: 'bad_signature' } },
  { name: 'tampered_signature', what: 'One character of the signature changed.', token: 'v2.' + nsPayload + '.' + swapChar(nsSig, 10), expected: { ok: false, reason: 'bad_signature' } },
  { name: 'wrong_pinned_key', what: 'Signed by key 1; only key 2 is pinned.', token: nsToken, with: { keys: [pin(K2)] }, expected: { ok: false, reason: 'bad_signature' } },
  { name: 'v2_prefix_v1_domain', what: 'Says v2 but was signed under the v1 domain.', token: rawFields(nsFields, { domain: DOMAIN, prefix: 'v2' }), expected: { ok: false, reason: 'bad_signature' } },
  { name: 'v1_prefix_v2_domain', what: 'A v2 signature relabelled v1: the v1 domain does not verify it.', token: 'v1.' + nsPayload + '.' + nsSig, expected: { ok: false, reason: 'bad_signature' } },
  { name: 'version_v3', what: 'The token says v3.', token: 'v3.' + nsPayload + '.' + nsSig, expected: { ok: false, reason: 'bad_token' } },
  { name: 'v1_only_verifier', what: 'A verifier that accepts only v1 (versions ["v1"]) refuses a v2 token before checking anything else.', token: nsToken, with: { versions: ['v1'] }, expected: { ok: false, reason: 'bad_token' } },

  // one reading
  { name: 'signed_not_canonical', what: 'Signed under v2, but the payload is pretty-printed.', token: raw(JSON.stringify(JSON.parse(nsPayloadText), null, 1)), expected: { ok: false, reason: 'not_canonical' } },
  { name: 'v1_token_solana_fields', what: 'Signed correctly under v1, but v1 is EVM only: a Solana network is not a v1 value.', token: rawFields(nsFields, { domain: DOMAIN, prefix: 'v1' }), expected: { ok: false, reason: 'bad_field:network' } },
  { name: 'signed_legacy_network_name', what: 'network "solana", the x402 v1 name, not the CAIP-2 id.', token: rawFields(base({ network: 'solana' })), expected: { ok: false, reason: 'bad_field:network' } },
  { name: 'signed_unknown_network', what: 'A network that is neither eip155 nor solana.', token: rawFields(base({ network: 'tempo:4217' })), expected: { ok: false, reason: 'bad_field:network' } },
  { name: 'signed_hex_payer_on_solana', what: 'A 0x payer on a Solana receipt.', token: rawFields(base({ payer: EVM.payer })), expected: { ok: false, reason: 'bad_field:payer' } },
  { name: 'signed_lowercased_payer', what: 'The base58 payer lowercased: base58 is case-sensitive, so this is not the key.', token: rawFields(base({ payer: PAYER.toLowerCase() })), expected: { ok: false, reason: 'bad_field:payer' } },
  { name: 'signed_leading_one_payee', what: 'An extra leading "1" adds a zero byte: 33 bytes is not a public key.', token: rawFields(base({ payee: '1' + PAYEE })), expected: { ok: false, reason: 'bad_field:payee' } },
  { name: 'signed_short_payee', what: 'A payee that decodes to 31 bytes.', token: rawFields(base({ payee: base58Encode(sha('sha256', 'short').subarray(0, 31)) })), expected: { ok: false, reason: 'bad_field:payee' } },
  { name: 'signed_symbol_asset', what: 'asset "USDC", a symbol, not a mint.', token: rawFields(base({ asset: 'USDC' })), expected: { ok: false, reason: 'bad_field:asset' } },
  { name: 'signed_short_settlement_ref', what: 'A settlement_ref that decodes to 32 bytes, not a 64-byte signature.', token: rawFields(base({ settlement_ref: OTHER })), expected: { ok: false, reason: 'bad_field:settlement_ref' } },
  { name: 'signed_hex_settlement_ref_on_solana', what: 'A 0x transaction hash on a Solana receipt.', token: rawFields(base({ settlement_ref: EVM.settlement_ref })), expected: { ok: false, reason: 'bad_field:settlement_ref' } },
  { name: 'signed_base58_payer_on_evm', what: 'A v2 EVM receipt with a base58 payer: on eip155 the v1 formats apply.', token: rawFields({ ...evmFields, payer: PAYER }), with: evmWith, expected: { ok: false, reason: 'bad_field:payer' } },

  // what the buyer knows
  { name: 'payer_other_letter_case', what: 'The buyer expects its payer with letters swapped in case: on Solana that is another key.', token: nsToken, with: { expect: { payer: [...PAYER].map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join('') } }, expected: { ok: false, reason: 'mismatch:payer' } },
  { name: 'other_payee', what: 'Paid to another wallet.', token: nsToken, with: { expect: { payee: OTHER } }, expected: { ok: false, reason: 'mismatch:payee' } },
  { name: 'other_network', what: 'The buyer paid on devnet; the receipt says mainnet.', token: nsToken, with: { expect: { network: SOL_DEVNET } }, expected: { ok: false, reason: 'mismatch:network' } },
  { name: 'other_asset', what: 'Another mint.', token: nsToken, with: { expect: { asset: OTHER } }, expected: { ok: false, reason: 'mismatch:asset' } },
  { name: 'other_amount', what: 'Another amount.', token: nsToken, with: { expect: { amount_atomic: '1501' } }, expected: { ok: false, reason: 'mismatch:amount_atomic' } },
  { name: 'other_settlement', what: 'Another transaction signature.', token: nsToken, with: { expect: { settlement_ref: SETTLE_OTHER } }, expected: { ok: false, reason: 'mismatch:settlement_ref' } },
  { name: 'body_changed', what: 'The body the buyer got is not the one the receipt covers.', token: nsToken, with: { expect: { body_utf8: changeOneByteSameLength(BODY) } }, expected: { ok: false, reason: 'mismatch:body_sha256' } },
  { name: 'sse_body_changed', what: 'One byte of the streamed body changed, same length.', stream_utf8: changeOneByteSameLength(SSE_BODY) + sseTrailerText, with: sseWith, expected: { ok: false, reason: 'mismatch:body_sha256' } },
];

const file = {
  spec: 'Outbid-Receipt v2, spec rev C (2026-12-03)',
  warning: V1.warning,
  domain: DOMAIN_V2,
  test_keys: V1.test_keys,
  how_to_run: V1.how_to_run,   // the v1 file's text, which since rev C also explains with.versions
  defaults: {
    keys: [pin(K1)], iss: ISS, now_seconds: NOW, max_age_seconds: 300,
    expect: { body_utf8: BODY, request_body_utf8: REQ, method: 'POST', path: PATH, network: SOL_MAINNET, payer: PAYER, payee: PAYEE, asset: USDC_MINT, amount_atomic: AMOUNT, settlement_ref: SETTLE, model: MODEL },
  },
  non_stream: {
    request_body_utf8: REQ, response_body_utf8: BODY, receipt: nsFields, payload_text: nsPayloadText, payload_b64url: nsPayload,
    signing_input: DOMAIN_V2 + '.' + nsPayload, signature_b64url: nsSig, token: nsToken, header_line: 'Outbid-Receipt: ' + nsToken, token_bytes: nsToken.length,
  },
  sse: { request_body_utf8: SSE_REQ, body_utf8: SSE_BODY, body_bytes: utf8(SSE_BODY).length, receipt: sseFields, payload_text: canonicalPayload(sseFields), token: sseToken, trailer_utf8: sseTrailerText, stream_utf8: sseStream },
  cases,
};

// Self-check with the reference before writing.
const utf8u = (s) => (s === undefined ? undefined : utf8(s));
for (const c of cases) {
  const d = file.defaults, w = c.with || {};
  const e = { ...d.expect, ...(w.expect || {}) };
  const opts = { keys: w.keys ?? d.keys, iss: w.iss ?? d.iss, now_seconds: w.now_seconds ?? d.now_seconds, max_age_seconds: w.max_age_seconds ?? d.max_age_seconds };
  if (w.versions) opts.versions = w.versions;
  let token = c.token, body = utf8u(e.body_utf8);
  if (c.stream_utf8 !== undefined) {
    const { splitSseReceipt } = await import('./receipt-ref.mjs');
    const s = splitSseReceipt(utf8(c.stream_utf8));
    if (!s.ok) throw new Error(c.name + ': ' + s.reason);
    token = s.token; body = s.body;
  }
  const expect = { body, request_body: utf8u(e.request_body_utf8) };
  for (const k of ['method', 'path', 'network', 'payer', 'payee', 'asset', 'amount_atomic', 'settlement_ref', 'model']) expect[k] = e[k];
  const r = verifyReceipt(token, { ...opts, expect });
  const good = c.expected.ok ? r.ok === true : r.ok === false && r.reason === c.expected.reason;
  if (!good) throw new Error(`${c.name}: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(r)}`);
}

const text = JSON.stringify(file, null, 1) + '\n';
if (process.argv.includes('--check')) {
  const onDisk = readFileSync(OUT, 'utf8');
  if (onDisk !== text) { console.error('vectors/receipt-vectors-v2.json differs from what this script makes'); process.exit(1); }
  console.log('vectors/receipt-vectors-v2.json is up to date (' + cases.length + ' cases)');
} else {
  writeFileSync(OUT, text);
  console.log('wrote vectors/receipt-vectors-v2.json (' + cases.length + ' cases)');
}
