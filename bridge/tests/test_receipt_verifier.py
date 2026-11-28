"""Tests for the detached integrity-receipt verifier."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from bridge.assurance import _merkle_root, build_receipt  # noqa: E402
from tools import verify_receipt as verifier  # noqa: E402

SCRIPT = ROOT / "tools" / "verify_receipt.py"


def _chain_entry(index: int, device: str, previous: str) -> dict:
    unsigned = {
        "device_id": device,
        "vendor": "Cisco",
        "test_id": "V-003",
        "raw_output": f"line {index}: ssh version 2",
        "normalized_result": "pass",
        "timestamp": f"2026-11-27T12:00:0{index}Z",
    }
    chain_hash = hashlib.sha256((previous + verifier._java_canonical(unsigned)).encode("utf-8")).hexdigest()
    return {**unsigned, "chain_hash": chain_hash}


def _brain(count: int = 3, *, session: str = "verify-demo") -> dict:
    entries = []
    previous = verifier.GENESIS_HASH
    for index in range(count):
        entry = _chain_entry(index, f"device-{index}", previous)
        entries.append(entry)
        previous = entry["chain_hash"]
    return {"session_name": session, "normalized_results": entries, "previous_chain_hash": previous}


def _run(receipt_path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(receipt_path), "--json", *extra],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def signed_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CORTEX_SIGNING_KEY_FILE", str(tmp_path / "assessor.pem"))
    brain = _brain()
    receipt = build_receipt(str(tmp_path), brain["session_name"], brain, chain_verified=True)
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    brain_path = tmp_path / "brain.json"
    brain_path.write_text(json.dumps(brain, indent=2), encoding="utf-8")
    return receipt, receipt_path, brain_path


def test_verifier_accepts_receipt_with_matching_evidence(signed_receipt):
    _, receipt_path, brain_path = signed_receipt
    result = _run(receipt_path, "--evidence", str(brain_path))
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["valid"] is True
    assert payload["signature_valid"] is True
    assert payload["evidence_matches"] is True
    assert payload["chain_intact"] is True
    assert payload["external_anchor_verified"] is False
    assert any("self-asserted" in warning for warning in payload["warnings"])


def test_verifier_detects_tampered_signed_field(signed_receipt):
    receipt, receipt_path, brain_path = signed_receipt
    receipt["entry_count"] = 99
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    result = _run(receipt_path, "--evidence", str(brain_path))
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["valid"] is False
    assert payload["signature_valid"] is False


def test_verifier_detects_evidence_mismatch(signed_receipt, tmp_path: Path):
    _, receipt_path, brain_path = signed_receipt
    brain = json.loads(brain_path.read_text(encoding="utf-8"))
    brain["normalized_results"][0]["normalized_result"] = "fail"
    brain["normalized_results"][0]["chain_hash"] = "0" * 64
    changed = tmp_path / "changed-brain.json"
    changed.write_text(json.dumps(brain), encoding="utf-8")
    result = _run(receipt_path, "--evidence", str(changed))
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["signature_valid"] is True
    assert payload["evidence_matches"] is False
    assert payload["chain_intact"] is False
    assert payload["broken_index"] == 0


def test_verifier_receipt_only_mode_states_its_limits(signed_receipt):
    _, receipt_path, _ = signed_receipt
    result = _run(receipt_path)
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["valid"] is True
    assert payload["evidence_checked"] is False
    assert payload["evidence_matches"] is None
    assert payload["chain_intact"] is None
    assert any("ledger anchor" in warning for warning in payload["warnings"])


def test_verifier_rejects_wrong_pinned_key(signed_receipt, tmp_path: Path):
    _, receipt_path, brain_path = signed_receipt
    other = Ed25519PrivateKey.generate()
    raw = other.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pinned = tmp_path / "other-key.b64"
    pinned.write_text(base64.b64encode(raw).decode("ascii"), encoding="utf-8")
    result = _run(receipt_path, "--evidence", str(brain_path), "--trusted-public-key", str(pinned))
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["signature_valid"] is False
    assert "pinned assessor key" in payload["detail"]


def test_verifier_accepts_matching_pinned_key(signed_receipt, tmp_path: Path):
    _, receipt_path, brain_path = signed_receipt
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    pinned = tmp_path / "assessor.b64"
    pinned.write_text(receipt["public_key"], encoding="utf-8")
    result = _run(receipt_path, "--evidence", str(brain_path), "--trusted-public-key", str(pinned))
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["key_pinned"] is True
    assert payload["valid"] is True


def test_verifier_merkle_root_parity():
    for count in (0, 1, 2, 3, 5):
        values = [f"hash-{index}" for index in range(count)]
        assert verifier._merkle_root(values) == _merkle_root(values)


def test_verifier_preserves_unicode_signature(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CORTEX_SIGNING_KEY_FILE", str(tmp_path / "unicode.pem"))
    brain = _brain(1, session="café-Ω")
    receipt = build_receipt(str(tmp_path), "café-Ω", brain, chain_verified=True)
    path = tmp_path / "unicode-receipt.json"
    path.write_text(json.dumps(receipt, ensure_ascii=False), encoding="utf-8")
    result = _run(path)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["valid"] is True
