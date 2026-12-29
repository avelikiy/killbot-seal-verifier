# killbot-seal-verifier

[![Killbot Seal](https://killbot.cash/api/seal/badge/killbot)](https://killbot.cash/seal)

Zero-dependency offline SHA-256 Merkle proof verifier for [Killbot Seal](https://killbot.cash/seal) bundles, implemented in both **Python 3** (stdlib only) and **Node.js 20+ / Browser WebCrypto** (zero npm dependencies).

Verify any exported decision proof locally — with zero database access, zero API keys, and zero trust in our servers.

## Quick start

```bash
# Python 3 (stdlib only)
python3 verify_seal_proof.py sample-proof.json

# Node.js 20+ (WebCrypto, zero dependencies)
node verify_seal_proof.mjs sample-proof.json

# Run built-in tamper tests
node test.mjs
```

Expected output on the real exported sample (`Batch #4`, `Entry #2547`, `VVVUSDT BUY`, `2026-12-28 18:05 UTC`):

```text
VALID proof: entry_id=2547 stream=killbot_live batch_id=4 merkle_root=65871582d2483d11c64401d378b4eac3f4d887659cee78b006943f2576437880
```

## Programmatic usage (ESM / Browser)

```js
import { verifySealBundle } from './verify_seal_proof.mjs';

const result = await verifySealBundle(proofBundle);
if (!result.ok) {
  console.error('Tampered or invalid proof:', result.errors);
}
```

## Proof format & hash spec

Every check is strictly deterministic:

1. **Payload hash:** `payload_sha256 = sha256(canonical_json(entry.payload))`
   - `canonical_json` sorts object keys lexicographically with `,` / `:` separators and no extra whitespace (matching Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
2. **Hash-chain entry hash:** `entry_hash = sha256(f"{entry.prev_hash}|{entry.payload_sha256}|{int(entry.decided_ms)}")`
3. **Merkle root:** start with `cur = entry.entry_hash` and fold each `{ hash, position }` step in `merkle_path` (`sha256(cur + hash)` for `"right"`, `sha256(hash + cur)` for `"left"`). Must equal `batch.merkle_root`.
4. **Base L2 calldata check:** `batch.calldata_hex` must equal `"0x" + hex("KILLBOT_SEAL_V1:" + batch.merkle_root)`.

> **Honest status note:** In `sample-proof.json`, `batch.chain` is `"base-pending"` and `tx_hash` is `null`. The calldata format is ready for Base L2 anchoring, and this sample does not yet claim a mined on-chain transaction.

## Tamper test

Edit a single digit in `sample-proof.json` (for example `entry_price: 35.237` → `35.238`) and re-run:

```bash
python3 -c "
import json
from verify_seal_proof import verify_bundle
b = json.load(open('sample-proof.json'))
b['entry']['payload']['entry_price'] = 35.238
print(verify_bundle(b))
"
```

The verifier immediately exits non-zero and reports `payload_sha256 mismatch`.

## Links

- **Live browser WebCrypto verifier & SVG badge:** [killbot.cash/seal](https://killbot.cash/seal)
- **Hyperliquid Vault & Wallet Reality Check:** [killbot.cash/tools/hl-check](https://killbot.cash/tools/hl-check)
- **24 Live Hyperliquid Vault Audits:** [killbot.cash/vaults](https://killbot.cash/vaults)
- **Public Forward Paper Lab:** [killbot.cash/lab](https://killbot.cash/lab)

## License

[MIT](./LICENSE) © 2026 Killbot (`killbot.cash`)
