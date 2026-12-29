#!/usr/bin/env python3
"""Standalone offline verifier for Killbot Seal proof bundles (zero DB/network access).

Usage:
  python3 verify_seal_proof.py <proof.json>
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def verify_bundle(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    entry = bundle.get("entry") or {}
    batch = bundle.get("batch") or {}
    path = bundle.get("merkle_path")

    if not isinstance(path, list):
        return False, ["missing merkle_path list"]

    expected_payload_sha = sha256_hex(canonical_json(entry.get("payload")))
    if expected_payload_sha != entry.get("payload_sha256"):
        errors.append(
            f"payload_sha256 mismatch: computed={expected_payload_sha} claimed={entry.get('payload_sha256')}"
        )

    expected_entry_hash = sha256_hex(
        f"{entry.get('prev_hash')}|{entry.get('payload_sha256')}|{int(entry.get('decided_ms', -1))}"
    )
    if expected_entry_hash != entry.get("entry_hash"):
        errors.append(
            f"entry_hash mismatch: computed={expected_entry_hash} claimed={entry.get('entry_hash')}"
        )

    cur = entry.get("entry_hash", "")
    for step in path:
        sib = step.get("hash", "")
        pos = step.get("position")
        if pos == "right":
            cur = sha256_hex(f"{cur}{sib}")
        elif pos == "left":
            cur = sha256_hex(f"{sib}{cur}")
        else:
            errors.append(f"invalid merkle_path position: {pos!r}")
            return False, errors

    if cur != batch.get("merkle_root"):
        errors.append(f"merkle_root mismatch: computed={cur} claimed={batch.get('merkle_root')}")

    expected_calldata = "0x" + f"KILLBOT_SEAL_V1:{batch.get('merkle_root', '')}".encode("utf-8").hex()
    if batch.get("calldata_hex") != expected_calldata:
        errors.append("calldata_hex mismatch for merkle_root")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print("usage: verify_seal_proof.py <proof.json>", file=sys.stderr)
        return 2
    bundle = json.loads(Path(args[0]).read_text())
    ok, errors = verify_bundle(bundle)
    if ok:
        print(
            f"VALID proof: entry_id={bundle['entry']['id']} stream={bundle['entry']['stream']} "
            f"batch_id={bundle['batch']['batch_id']} merkle_root={bundle['batch']['merkle_root']}"
        )
        return 0
    print("INVALID proof:", "; ".join(errors), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
