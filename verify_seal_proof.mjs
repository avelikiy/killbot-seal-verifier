#!/usr/bin/env node
/**
 * Zero-dependency offline verifier for Killbot Seal proof bundles
 * using WebCrypto SHA-256 (Node 20+ and modern browsers).
 *
 * Usage:
 *   node verify_seal_proof.mjs <proof.json>
 */

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

/**
 * Matches Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(text) {
  const encoded = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(new Uint8Array(digest));
}

export async function verifySealBundle(bundle) {
  const errors = [];
  const entry = bundle?.entry;
  const batch = bundle?.batch;
  const path = bundle?.merkle_path;

  if (!entry || !batch || !Array.isArray(path)) {
    return {
      ok: false,
      errors: ['Bundle is missing entry, batch, or merkle_path list.'],
      computedPayloadSha: '',
      computedEntryHash: '',
      computedRoot: '',
    };
  }

  const computedPayloadSha = await sha256Hex(canonicalJson(entry.payload));
  if (computedPayloadSha !== entry.payload_sha256) {
    errors.push(
      `payload_sha256 mismatch: computed=${computedPayloadSha} claimed=${String(entry.payload_sha256)}`,
    );
  }

  const computedEntryHash = await sha256Hex(
    `${entry.prev_hash}|${entry.payload_sha256}|${Math.trunc(Number(entry.decided_ms))}`,
  );
  if (computedEntryHash !== entry.entry_hash) {
    errors.push(
      `entry_hash mismatch: computed=${computedEntryHash} claimed=${String(entry.entry_hash)}`,
    );
  }

  let cur = String(entry.entry_hash ?? '');
  for (const step of path) {
    const sib = String(step?.hash ?? '');
    if (step?.position === 'right') {
      cur = await sha256Hex(`${cur}${sib}`);
    } else if (step?.position === 'left') {
      cur = await sha256Hex(`${sib}${cur}`);
    } else {
      errors.push(`invalid merkle_path position: ${String(step?.position)}`);
      break;
    }
  }

  if (cur !== batch.merkle_root) {
    errors.push(`merkle_root mismatch: computed=${cur} claimed=${String(batch.merkle_root)}`);
  }

  const calldataPayload = new TextEncoder().encode(`KILLBOT_SEAL_V1:${batch.merkle_root ?? ''}`);
  const expectedCalldata = `0x${bytesToHex(calldataPayload)}`;
  if (batch.calldata_hex !== expectedCalldata) {
    errors.push('calldata_hex mismatch for merkle_root');
  }

  return {
    ok: errors.length === 0,
    errors,
    computedPayloadSha,
    computedEntryHash,
    computedRoot: cur,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.length !== 1) {
    console.error('usage: verify_seal_proof.mjs <proof.json>');
    process.exit(2);
  }
  const bundle = JSON.parse(readFileSync(args[0], 'utf8'));
  const result = await verifySealBundle(bundle);
  if (result.ok) {
    console.log(
      `VALID proof: entry_id=${bundle.entry.id} stream=${bundle.entry.stream} ` +
        `batch_id=${bundle.batch.batch_id} merkle_root=${bundle.batch.merkle_root}`,
    );
    process.exit(0);
  }
  console.error(`INVALID proof: ${result.errors.join('; ')}`);
  process.exit(1);
}
