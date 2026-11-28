#!/usr/bin/env python3
"""Detached Cortex integrity-receipt verifier.

This tool deliberately does not import the Flask bridge, Java engine, or the
assessor signing key. It can be copied to another machine and given only a
receipt JSON file, an optional pinned public key, and optionally a brain-state
evidence export.

What it can prove:
  * the receipt JSON was not altered after signing;
  * the signature verifies against the embedded or pinned Ed25519 key;
  * when evidence is supplied, the receipt agrees with recorded chain hashes
    and the chain itself is internally intact.

What it cannot prove:
  * that an embedded key belongs to a trusted assessor unless pinned;
  * independent ledger anchoring, because Cortex does not implement one;
  * any security verdict correctness or compliance certification.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover - dependency is declared in bridge/requirements.txt
    print("Missing dependency: install bridge/requirements.txt (cryptography).", file=sys.stderr)
    raise SystemExit(2)


SCHEMA = "cortex.integrity-receipt.v1"
GENESIS_HASH = hashlib.sha256(b"TRINETRA_GENESIS").hexdigest()
EMPTY_MERKLE = hashlib.sha256(b"CORTEX_EMPTY_ASSESSMENT").hexdigest()
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _receipt_canonical(value: dict[str, Any]) -> bytes:
    """Byte-for-byte match for bridge.assurance._canonical()."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _merkle_root(values: list[str]) -> str:
    """Byte-for-byte match for bridge.assurance._merkle_root()."""
    if not values:
        return EMPTY_MERKLE
    level = [hashlib.sha256(value.encode("ascii", "ignore")).digest() for value in values]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def _java_string(value: str) -> str:
    out = ['"']
    for char in value:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif ord(char) < 0x20:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _java_canonical(value: Any) -> str:
    """Match TrinetraSession.canonicalJson for ordinary evidence values.

    Java sorts map keys by UTF-16 code units. Python's default sort is by code
    point, so an explicit UTF-16 byte key is used for parity. Floats are
    refused because Java Double.toString() and Python repr() are not identical;
    refusing avoids emitting a false chain result.
    """
    if value is None:
        return "null"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda pair: str(pair[0]).encode("utf-16-be"))
        return "{" + ",".join(_java_string(str(key)) + ":" + _java_canonical(item) for key, item in items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_java_canonical(item) for item in value) + "]"
    if isinstance(value, str):
        return _java_string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise ValueError("floating-point evidence is not canonicalized to avoid a false chain result")
    return _java_string(str(value))


def _contains_float(value: Any) -> bool:
    if isinstance(value, float):
        return True
    if isinstance(value, dict):
        return any(_contains_float(k) or _contains_float(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_float(item) for item in value)
    return False


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_json(path: str, label: str) -> Any:
    try:
        raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not read {label}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {label}: {exc}") from exc


def _extract_receipt(payload: Any) -> dict[str, Any]:
    if isinstance(payload, dict) and isinstance(payload.get("receipt"), dict):
        return payload["receipt"]
    if not isinstance(payload, dict):
        raise ValueError("Receipt must be a JSON object.")
    return payload


def _decode_raw_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Public key is not valid strict base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError("Embedded public key must be exactly 32 raw Ed25519 bytes.")
    return raw


def _load_pinned_key(path: str) -> bytes:
    text = Path(path).read_text(encoding="utf-8").strip()
    if "BEGIN PUBLIC KEY" in text:
        key = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Pinned PEM key is not Ed25519.")
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _decode_raw_key(text)


def _extract_brain(payload: Any, session: str, source: str) -> dict[str, Any]:
    candidates: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        if isinstance(payload.get("brain_state"), dict):
            candidates.append(payload["brain_state"])
        candidates.append(payload)
    for candidate in candidates:
        if isinstance(candidate.get("normalized_results"), list):
            return candidate
    raise ValueError(
        f"Evidence from {source} has no normalized_results list. "
        "Supply a brain_state JSON export or its containing directory."
    )


def _load_evidence(path: str, session: str) -> tuple[dict[str, Any], str]:
    candidate = Path(path)
    if candidate.is_dir():
        exact = candidate / f"brain_state_{session}.json"
        if exact.is_file():
            return _extract_brain(_load_json(str(exact), "evidence"), session, str(exact)), str(exact)
        matches = sorted(candidate.glob("brain_state_*.json"))
        if len(matches) == 1:
            return _extract_brain(_load_json(str(matches[0]), "evidence"), session, str(matches[0])), str(matches[0])
        raise ValueError(f"Could not select one brain-state file in {path}; pass the exact file path.")
    return _extract_brain(_load_json(path, "evidence"), session, path), path


def _verify_signature(receipt: dict[str, Any], pinned: bytes | None) -> tuple[bool, str, bytes | None, list[str]]:
    warnings: list[str] = []
    if receipt.get("schema") != SCHEMA:
        return False, f"Unsupported receipt schema: {receipt.get('schema')!r}", None, warnings
    signature = receipt.get("signature")
    public_text = receipt.get("public_key")
    if not isinstance(signature, str) or not isinstance(public_text, str):
        return False, "Receipt signature or public key is missing.", None, warnings
    if receipt.get("signature_algorithm") != "Ed25519":
        return False, "Unsupported signature algorithm.", None, warnings
    try:
        embedded = _decode_raw_key(public_text)
        signature_bytes = base64.b64decode(signature, validate=True)
    except ValueError as exc:
        return False, str(exc), None, warnings
    except (binascii.Error, ValueError) as exc:
        return False, f"Signature is not valid strict base64: {exc}", None, warnings
    if pinned is not None and pinned != embedded:
        return False, "Embedded public key does not match the pinned assessor key.", embedded, warnings
    body = dict(receipt)
    body.pop("signature", None)
    try:
        Ed25519PublicKey.from_public_bytes(embedded).verify(signature_bytes, _receipt_canonical(body))
    except (InvalidSignature, ValueError, TypeError):
        return False, "Signature verification failed. The receipt was altered or is malformed.", embedded, warnings
    if pinned is None:
        warnings.append("Embedded public key is self-asserted; pass --trusted-public-key for an out-of-band pin.")
    return True, "Signature is valid for the embedded assessor public key.", embedded, warnings


def _verify_evidence(receipt: dict[str, Any], brain: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "evidence_matches": False,
        "chain_intact": None,
        "chain_detail": "Not checked.",
        "broken_index": None,
    }
    entries = [item for item in brain.get("normalized_results", []) if isinstance(item, dict)]
    chain_hashes = [str(item.get("chain_hash")) for item in entries if item.get("chain_hash")]
    expected = {
        "entry_count": len(entries),
        "chain_tip": chain_hashes[-1] if chain_hashes else None,
        "merkle_root": _merkle_root(chain_hashes),
        "assessment_id": f"{receipt.get('session')}:{len(entries)}:{_merkle_root(chain_hashes)[:16]}",
    }
    result["evidence_matches"] = all(receipt.get(key) == value for key, value in expected.items())

    if _contains_float(entries):
        result["chain_detail"] = "Deep chain check skipped: floating-point evidence cannot be canonicalized safely."
        return result

    previous = GENESIS_HASH
    broken = None
    for index, entry in enumerate(entries):
        stored = entry.get("chain_hash")
        if not isinstance(stored, str) or not HEX64.fullmatch(stored):
            broken = index
            break
        unsigned = {key: value for key, value in entry.items() if key != "chain_hash"}
        calculated = _sha256_hex(previous + _java_canonical(unsigned))
        if calculated != stored:
            broken = index
            break
        previous = stored
    tracker = brain.get("previous_chain_hash")
    tracker_ok = tracker is None or tracker == previous
    result["broken_index"] = broken
    if broken is not None:
        result["chain_intact"] = False
        result["chain_detail"] = f"entry hash mismatch at index {broken}"
    elif not tracker_ok:
        result["chain_intact"] = False
        result["chain_detail"] = "final chain tracker does not match the recomputed tip"
    else:
        result["chain_intact"] = True
        result["chain_detail"] = "all recorded entry hashes recompute from genesis"
    return result


def verify(receipt_path: str, evidence_path: str | None, pinned_path: str | None) -> dict[str, Any]:
    warnings: list[str] = []
    payload = _load_json(receipt_path, "receipt")
    receipt = _extract_receipt(payload)
    pinned = _load_pinned_key(pinned_path) if pinned_path else None
    signature_valid, detail, embedded, signature_warnings = _verify_signature(receipt, pinned)
    warnings.extend(signature_warnings)

    trust_scope = receipt.get("trust_scope")
    external_anchor = receipt.get("external_anchor")
    if trust_scope != "local_assessor_signature":
        warnings.append("Receipt trust_scope is not the documented local_assessor_signature value.")
    warnings.append("No independently operated ledger anchor is configured; anchor claims cannot be verified here.")
    if external_anchor not in (None, ""):
        warnings.append("Receipt contains an unverified external anchor claim.")
    if receipt.get("chain_verified_before_signing") is not True:
        warnings.append("Receipt does not assert that chain verification preceded signing.")

    result: dict[str, Any] = {
        "valid": signature_valid,
        "detail": detail,
        "signature_valid": signature_valid,
        "key_pinned": pinned is not None,
        "public_key_fingerprint": hashlib.sha256(embedded).hexdigest()[:16] if embedded else None,
        "trust_scope": trust_scope,
        "external_anchor": external_anchor,
        "external_anchor_verified": False,
        "chain_verified_before_signing": receipt.get("chain_verified_before_signing"),
        "evidence_checked": evidence_path is not None,
        "evidence_matches": None,
        "chain_intact": None,
        "chain_detail": "No evidence export supplied; receipt-only verification performed.",
        "broken_index": None,
        "warnings": warnings,
    }

    if signature_valid and evidence_path:
        brain, evidence_source = _load_evidence(evidence_path, str(receipt.get("session", "")))
        evidence = _verify_evidence(receipt, brain)
        result.update(evidence)
        result["evidence_source"] = evidence_source
        result["valid"] = signature_valid and evidence["evidence_matches"] and evidence["chain_intact"] is not False
        result["detail"] = (
            "Signature valid; receipt and evidence agree; chain intact."
            if result["valid"]
            else "Signature valid but evidence comparison or chain verification failed."
        )
    return result


def _print_human(result: dict[str, Any]) -> None:
    status = "VALID" if result["valid"] else "INVALID"
    print(f"Cortex receipt verification: {status}")
    print(f"  {result['detail']}")
    print(f"  Signature: {'valid' if result['signature_valid'] else 'invalid'}")
    print(f"  Key pinning: {'enabled' if result['key_pinned'] else 'not supplied (embedded key is self-asserted)'}")
    if result.get("public_key_fingerprint"):
        print(f"  Public key fingerprint: {result['public_key_fingerprint']}")
    print(f"  Trust scope: {result['trust_scope']}")
    print(f"  External anchor: {result['external_anchor']!r} (verified: false)")
    if result["evidence_checked"]:
        print(f"  Evidence source: {result.get('evidence_source')}")
        print(f"  Evidence matches receipt: {result['evidence_matches']}")
        print(f"  Chain intact: {result['chain_intact']} — {result['chain_detail']}")
        if result.get("broken_index") is not None:
            print(f"  First broken index: {result['broken_index']}")
    else:
        print("  Evidence: not supplied; no Merkle or chain comparison performed.")
    if result["warnings"]:
        print("  Warnings:")
        for warning in result["warnings"]:
            print(f"    - {warning}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Cortex signed integrity receipt without the Cortex server.")
    parser.add_argument("receipt", help="Receipt JSON file, or - for stdin")
    parser.add_argument("--evidence", help="Brain-state JSON file, session directory, or wrapper JSON")
    parser.add_argument("--trusted-public-key", help="Out-of-band pinned raw-base64 or PEM Ed25519 public key")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        result = verify(args.receipt, args.evidence, args.trusted_public_key)
    except ValueError as exc:
        message = f"Verification could not run: {exc}"
        if args.json:
            print(json.dumps({"valid": False, "detail": message}, indent=2))
        else:
            print(message, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_human(result)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
