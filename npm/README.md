# outbid-receipt-verify

Zero-dependency verifier for Outbid-Receipt v1 and v2, the seller-signed delivery receipt on x402-paid HTTP answers.
Node 20+ (`node:crypto` only). Spec: https://github.com/twzrd-sol/outbid-receipt/blob/main/SPEC.md.
Reference code and test vectors: https://github.com/twzrd-sol/outbid-receipt

For v1 use `verifyReceipt` and `splitSseReceipt`; for v2 use
`verifyReceiptV2` and `splitSseReceiptV2`. The fetch wrapper selects the
version automatically. `expectedTokenAccount(owner, mint, tokenProgram)`
derives the Solana associated token account without an RPC call.

Pin the issuer's keys once from `<iss>/.well-known/outbid-receipt-keys.json` (outbid: https://outbid.sh/.well-known/outbid-receipt-keys.json), then verify each receipt offline
against your own request bytes, response bytes, payer, the payment you signed and your age limit. From 0.2.1 a pinned
key whose `not_before` or `retired_at` is neither `null` nor Unix seconds refuses the key set (`bad_pinned_keys`);
earlier versions read such a value as no bound. A value you do
not supply is refused (`missing_expectation:<name>`), never passed. No receipt means "no verified receipt",
never "not paid". The `fetch` wrapper reads `Outbid-Receipt` and falls back to `X-Outbid-Receipt` (alias until
2027-01-31).

The `fetch` wrapper fills `network`, `payer` and `settlement_ref` from the seller's `PAYMENT-RESPONSE` header when
you do not pass them in `expect`. That header is not signed. Pass the network you paid on and your own payer as
`expect.network` and `expect.payer`: without them a receipt for another network that agrees with its own header
reads as verified.

## Solana (v2)

- `network` in a receipt is the CAIP-2 id (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` for mainnet). When the
  `PAYMENT-RESPONSE` header still says `solana` or `solana-devnet`, the fetch wrapper reads it as the CAIP-2
  id (`SOLANA_NETWORK_ALIASES`). `verifyReceiptV2` compares exactly the value you pass.
- `payer` is the wallet that owns the token account you paid from, never the facilitator's fee payer. Pass your
  own wallet as `expect.payer`: a payment response may leave the payer out, and the wrapper then answers
  `missing_expectation:payer`.
- `payee` is the seller's wallet, not its token account. `expectedTokenAccount(payee, asset, tokenProgram)`
  gives the account the payment lands in. Pass the token program that owns the mint (for USDC,
  `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`): the helper derives an address for any 32-byte key and does not
  check that it is a token program. `verifyReceiptV2` compares the wallet only.
- Outbid signs v2 for Solana payments only; a Base payment gets a v1 receipt.

License: Apache-2.0
