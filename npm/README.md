# outbid-receipt-verify

Zero-dependency verifier for Outbid-Receipt v1 and v2, the seller-signed delivery receipt on x402-paid HTTP answers.
`v1` covers EVM payments (Base); `v2` (spec rev C) adds Solana. Pass `versions: ['v1']` to accept only `v1`.
Node 18+ (`node:crypto` only). Spec, reference code and test vectors: https://github.com/twzrd-sol/outbid-receipt

Exports: `DOMAIN`, `DOMAIN_V2`, `VERSIONS`, `KEYS_PATH`, `KEYS`, `REQUEST_KEYS`, `sha256Hex`, `base58Decode`, `base58Encode`, `canonicalPayload`, `signReceipt`, `verifyReceipt`, `sseTrailer`, `splitSseReceipt`, `withReceiptVerification`.

Pin the issuer's keys once from `<iss>/.well-known/outbid-receipt-keys.json`, then verify each receipt offline
against your own request bytes, response bytes, payer, the payment you signed and your age limit. A value you do
not supply is refused (`missing_expectation:<name>`), never passed. No receipt means "no verified receipt",
never "not paid". On Solana, pass the payee and mint exactly as the payment requirement wrote them: base58 is
compared exactly, not lowercased. The `fetch` wrapper reads `Outbid-Receipt` and falls back to `X-Outbid-Receipt` (alias until
2027-01-31).

License: Apache-2.0
