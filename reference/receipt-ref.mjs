// Outbid-Receipt v1 and v2 (spec rev C): reference signer and verifier for the spec in this folder.
// v1 is EVM only and unchanged since rev B. v2 is the same twelve keys under its own domain, and adds Solana.
// node:crypto only. Not outbid production code.
// verifyReceipt() and splitSseReceipt() answer { ok: false, reason } on any input and never throw.
import crypto from 'node:crypto';

export const DOMAIN = 'OUTBID:DELIVERY_RECEIPT_V1';
export const DOMAIN_V2 = 'OUTBID:DELIVERY_RECEIPT_V2';
const DOMAINS = { v1: DOMAIN, v2: DOMAIN_V2 };
export const VERSIONS = Object.keys(DOMAINS);
// The issuer serves its public keys here, under iss: iss is exactly the https origin of this URL.
// Alias until 2027-01-31: /.well-known/receipt-keys.json serves identical bytes.
export const KEYS_PATH = '/.well-known/outbid-receipt-keys.json';
export const KEYS = ['iss', 'kid', 'issued_at', 'request', 'network', 'payer', 'payee', 'asset', 'amount_atomic', 'settlement_ref', 'resolved_model', 'body_sha256'];
export const REQUEST_KEYS = ['method', 'path', 'sha256'];

// The same construction as ed25519Verifies() in twzrd-x402-gate: SPKI prefix + raw 32-byte key.
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const str = (re) => (v) => typeof v === 'string' && re.test(v);
const HEX64 = str(/^[0-9a-f]{64}$/);
const ADDRESS = str(/^0x[0-9a-f]{40}$/);

// Base58 (Bitcoin alphabet), as Solana writes keys and signatures. One spelling: a value counts only if it decodes
// to the right byte length and encodes back to exactly the same text, so leading-zero and case variants are refused.
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_INDEX = new Map([...B58].map((c, i) => [c, BigInt(i)]));
export function base58Decode(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 100) return null;
  let n = 0n;
  for (const c of s) { const d = B58_INDEX.get(c); if (d === undefined) return null; n = n * 58n + d; }
  const out = [];
  while (n > 0n) { out.push(Number(n & 0xffn)); n >>= 8n; }
  for (let i = 0; i < s.length && s[i] === '1'; i++) out.push(0);
  return Buffer.from(out.reverse());
}
export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = '1' + out;
  return out;
}
const base58Of = (len, re) => (v) => {
  if (typeof v !== 'string' || !re.test(v)) return false;
  const b = base58Decode(v);
  return b !== null && b.length === len && base58Encode(b) === v;
};
const SOL_KEY = base58Of(32, /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);   // a 32-byte public key: wallet, owner, mint
const SOL_SIG = base58Of(64, /^[1-9A-HJ-NP-Za-km-z]{64,88}$/);   // a 64-byte transaction signature
// [\x21\x23-\x5b\x5d-\x7e] is printable ASCII without space, " and \ : JSON writes such a string as itself.
const FORMAT = {
  iss: str(/^https:\/\/[a-z0-9.-]{1,100}$/),
  kid: str(/^[a-z0-9-]{1,64}$/),
  issued_at: (v) => Number.isSafeInteger(v) && v >= 0,
  network: str(/^eip155:[1-9][0-9]{0,31}$/),
  payer: ADDRESS,
  payee: ADDRESS,
  asset: ADDRESS,
  amount_atomic: str(/^[1-9][0-9]{0,38}$/),
  settlement_ref: str(/^0x[0-9a-f]{64}$/),
  resolved_model: str(/^[\x21\x23-\x5b\x5d-\x7e]{1,200}$/),
  body_sha256: HEX64,
};
// The network decides the formats of the four chain fields. v1 knows only EVM. v2 knows EVM (exactly as v1) and Solana.
const CHAIN_KEYS = ['payer', 'payee', 'asset', 'settlement_ref'];
const SVM_FORMAT = {
  network: str(/^solana:[1-9A-HJ-NP-Za-km-z]{32}$/),   // CAIP-2: solana: and the first 32 characters of the genesis hash
  payer: SOL_KEY,
  payee: SOL_KEY,
  asset: SOL_KEY,
  settlement_ref: SOL_SIG,
};
const isEvm = (network) => FORMAT.network(network);
const REQUEST_FORMAT = {
  method: str(/^[A-Z]{1,16}$/),
  path: str(/^\/[\x21\x24-\x3e\x40-\x5b\x5d-\x7e]{0,199}$/), // as above, and no ? or #: the path without its query
  sha256: HEX64,
};

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isBytes = (v) => v instanceof Uint8Array;
const isStr = (v) => typeof v === 'string';
const no = (reason) => ({ ok: false, reason });
const b64u = (b) => Buffer.from(b).toString('base64url');
export const sha256Hex = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

/** null when r has exactly the twelve keys in the formats of this version and network, else the reason. */
function fieldError(r, version = 'v1') {
  if (!isObj(r) || Object.keys(r).length !== KEYS.length || !KEYS.every((k) => Object.hasOwn(r, k))) return 'bad_keys';
  const q = r.request;
  if (!isObj(q) || Object.keys(q).length !== REQUEST_KEYS.length || !REQUEST_KEYS.every((k) => Object.hasOwn(q, k))) return 'bad_keys';
  let chain = FORMAT;
  for (const k of KEYS) {
    if (k === 'request') continue;
    if (k === 'network') {
      if (isEvm(r.network)) chain = FORMAT;
      else if (version === 'v2' && SVM_FORMAT.network(r.network)) chain = SVM_FORMAT;
      else return 'bad_field:network';
      continue;
    }
    if (!(CHAIN_KEYS.includes(k) ? chain : FORMAT)[k](r[k])) return 'bad_field:' + k;
  }
  for (const k of REQUEST_KEYS) if (!REQUEST_FORMAT[k](q[k])) return 'bad_field:request.' + k;
  return null;
}

/** The one spelling of a receipt: keys in spec order, no whitespace, no escapes, integers in plain decimal. */
export function canonicalPayload(r) {
  return JSON.stringify({
    iss: r.iss, kid: r.kid, issued_at: r.issued_at,
    request: { method: r.request.method, path: r.request.path, sha256: r.request.sha256 },
    network: r.network, payer: r.payer, payee: r.payee, asset: r.asset, amount_atomic: r.amount_atomic,
    settlement_ref: r.settlement_ref, resolved_model: r.resolved_model, body_sha256: r.body_sha256,
  });
}

/**
 * { ok: true, token } or { ok: false, reason }. A caller on a paid path sends the response either way.
 * version 'v1' (the default) signs EVM receipts exactly as rev B did. 'v2' signs under the v2 domain and also takes Solana.
 */
export function signReceipt(fields, privateKey, version = 'v1') {
  try {
    if (!Object.hasOwn(DOMAINS, version)) return no('bad_version');
    const bad = fieldError(fields, version);
    if (bad) return no(bad);
    const payload = b64u(canonicalPayload(fields));
    const sig = crypto.sign(null, Buffer.from(DOMAINS[version] + '.' + payload, 'ascii'), privateKey);
    return { ok: true, token: version + '.' + payload + '.' + b64u(sig) };
  } catch {
    return no('sign_failed');
  }
}

const validKey = (k) => isObj(k) && FORMAT.kid(k.kid) && k.kty === 'OKP' && k.crv === 'Ed25519' && isStr(k.x) && /^[A-Za-z0-9_-]{43}$/.test(k.x);
const publicKey = (x) => crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(x, 'base64url')]), format: 'der', type: 'spki' });

/**
 * token: the Outbid-Receipt value (or the text after ": outbid-receipt=" on a stream).
 * opts.keys: the verifier's pinned key entries. opts.iss: the issuer those keys were pinned for.
 * opts.expect: what the buyer knows about its own request, payment and response. Every entry is required.
 * opts.max_age_seconds: the caller's own limit. opts.now_seconds defaults to the clock.
 * opts.versions: the token versions the caller accepts, default ['v1', 'v2']. ['v1'] is exactly the rev B verifier.
 */
export function verifyReceipt(token, opts) {
  try {
    return verify(token, isObj(opts) ? opts : {});
  } catch {
    return no('verifier_error');
  }
}

function verify(token, { keys, iss, expect, max_age_seconds, now_seconds = Math.floor(Date.now() / 1000), max_future_seconds = 300, versions = VERSIONS }) {
  // 1. Token shape. Nothing is decoded as JSON yet.
  if (!isStr(token) || token.length > 6200) return no('bad_token');
  const parts = token.split('.');
  const [version, payload, sigText] = parts;
  if (parts.length !== 3 || !Object.hasOwn(DOMAINS, version) || !Array.isArray(versions) || !versions.includes(version)) return no('bad_token');
  if (!/^[A-Za-z0-9_-]{1,6000}$/.test(payload) || !/^[A-Za-z0-9_-]{86}$/.test(sigText)) return no('bad_token');
  const payloadBytes = Buffer.from(payload, 'base64url');
  const sig = Buffer.from(sigText, 'base64url');
  if (payloadBytes.toString('base64url') !== payload || sig.toString('base64url') !== sigText) return no('bad_token');

  // 2. Signature over the text exactly as sent, under a pinned key.
  if (!Array.isArray(keys) || keys.length === 0 || !keys.every(validKey)) return no('bad_pinned_keys');
  const message = Buffer.from(DOMAINS[version] + '.' + payload, 'ascii');   // the version picks the domain
  const key = keys.find((k) => crypto.verify(null, message, publicKey(k.x), sig));
  if (!key) return no('bad_signature');

  // 3. One reading: exactly the twelve keys, the formats of this version and network, and the one canonical spelling.
  let r;
  try { r = JSON.parse(payloadBytes.toString('utf8')); } catch { return no('bad_json'); }
  if (!isObj(r)) return no('bad_json');
  const bad = fieldError(r, version);
  if (bad) return no(bad);
  if (!Buffer.from(canonicalPayload(r), 'utf8').equals(payloadBytes)) return no('not_canonical');

  // 4. Issuer and key.
  if (r.kid !== key.kid) return no('mismatch:kid');
  if (!FORMAT.iss(iss)) return no('missing_expectation:iss');
  if (r.iss !== iss) return no('mismatch:iss');
  if (Number.isSafeInteger(key.not_before) && r.issued_at < key.not_before) return no('key_not_valid_at_issued_at');
  if (Number.isSafeInteger(key.retired_at) && r.issued_at >= key.retired_at) return no('key_not_valid_at_issued_at');

  // 5. What the buyer knows. A value the caller did not supply is a check that did not happen, so it is refused.
  const e = isObj(expect) ? expect : {};
  const need = { body: isBytes, request_body: isBytes, method: isStr, path: isStr, network: isStr, payer: isStr, payee: isStr, asset: isStr, amount_atomic: isStr, settlement_ref: isStr, model: isStr };
  for (const [name, test] of Object.entries(need)) if (!test(e[name])) return no('missing_expectation:' + name);
  if (!Number.isSafeInteger(max_age_seconds) || max_age_seconds < 0) return no('missing_expectation:max_age_seconds');
  if (!Number.isSafeInteger(now_seconds)) return no('missing_expectation:now_seconds');
  // 0x addresses and hashes are hex: letter case carries nothing. Base58 is case-sensitive: it is compared exactly.
  const fold = isEvm(r.network) ? (v) => v.toLowerCase() : (v) => v;
  const checks = [
    ['body_sha256', sha256Hex(e.body), r.body_sha256],
    ['request.method', e.method, r.request.method],
    ['request.path', e.path, r.request.path],
    ['request.sha256', sha256Hex(e.request_body), r.request.sha256],
    ['network', e.network, r.network],
    ['payer', fold(e.payer), r.payer],
    ['payee', fold(e.payee), r.payee],
    ['asset', fold(e.asset), r.asset],
    ['amount_atomic', e.amount_atomic, r.amount_atomic],
    ['settlement_ref', fold(e.settlement_ref), r.settlement_ref],
    ['resolved_model', e.model, r.resolved_model],          // exact: the model the buyer named, nothing else
  ];
  for (const [name, want, got] of checks) if (want !== got) return no('mismatch:' + name);

  // 6. Age, by the caller's limit.
  if (r.issued_at - now_seconds > max_future_seconds) return no('issued_in_future');
  if (now_seconds - r.issued_at > max_age_seconds) return no('too_old');
  return { ok: true, receipt: r, kid: key.kid, version };
}

const TRAILER = /^: outbid-sha256=([0-9a-f]{64}) bytes=(0|[1-9][0-9]{0,15})\n: outbid-receipt=(v[12]\.[A-Za-z0-9_-]{1,6000}\.[A-Za-z0-9_-]{86})\n\n$/;

/** The last write of a paid stream: the digest comment outbid sends today, then the receipt comment. */
export function sseTrailer(body, token) {
  return ': outbid-sha256=' + sha256Hex(body) + ' bytes=' + body.length + '\n: outbid-receipt=' + token + '\n\n';
}

/** Splits a whole received stream into { body, digest, token }. body is every byte before the digest comment. */
export function splitSseReceipt(stream) {
  try {
    if (!isBytes(stream)) return no('bad_sse_trailer');
    const buf = Buffer.from(stream.buffer, stream.byteOffset, stream.byteLength);
    const receiptAt = buf.lastIndexOf(': outbid-receipt=');
    if (receiptAt < 0) return no('no_receipt');
    const at = buf.lastIndexOf(': outbid-sha256=', receiptAt);
    if (at < 0) return no('bad_sse_trailer');
    const m = TRAILER.exec(buf.subarray(at).toString('latin1'));
    if (!m || Number(m[2]) !== at) return no('bad_sse_trailer');
    return { ok: true, body: buf.subarray(0, at), digest: m[1], token: m[3] };
  } catch {
    return no('bad_sse_trailer');
  }
}
