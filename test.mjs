import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifySealBundle } from './verify_seal_proof.mjs';

const sample = JSON.parse(readFileSync(new URL('./sample-proof.json', import.meta.url), 'utf8'));

// 1. Valid real exported proof bundle passes
const validResult = await verifySealBundle(sample);
assert.equal(validResult.ok, true, `expected valid bundle, got: ${validResult.errors.join('; ')}`);
assert.equal(validResult.errors.length, 0);

// 2. Tampering entry_price breaks payload_sha256
const tamperedPrice = structuredClone(sample);
tamperedPrice.entry.payload.entry_price = 35.238;
const priceResult = await verifySealBundle(tamperedPrice);
assert.equal(priceResult.ok, false);
assert.ok(
  priceResult.errors.some((e) => e.includes('payload_sha256 mismatch')),
  `expected payload_sha256 mismatch, got: ${priceResult.errors.join('; ')}`,
);

// 3. Tampering 1 hex char of merkle_root breaks merkle_root and calldata_hex
const tamperedRoot = structuredClone(sample);
const lastChar = tamperedRoot.batch.merkle_root.slice(-1);
tamperedRoot.batch.merkle_root =
  tamperedRoot.batch.merkle_root.slice(0, -1) + (lastChar === '0' ? '1' : '0');
const rootResult = await verifySealBundle(tamperedRoot);
assert.equal(rootResult.ok, false);
assert.ok(
  rootResult.errors.some((e) => e.includes('merkle_root mismatch')),
  `expected merkle_root mismatch, got: ${rootResult.errors.join('; ')}`,
);
assert.ok(
  rootResult.errors.some((e) => e.includes('calldata_hex mismatch')),
  `expected calldata_hex mismatch, got: ${rootResult.errors.join('; ')}`,
);

console.log('ALL 3 TESTS PASSED');
