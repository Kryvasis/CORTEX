"""Consent TTL, canonical scope, signature and revoke-scope tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from sbc_agent.consent import (
    canonicalize_local_root,
    consent_fingerprint,
    create_consent,
    validate_consent,
)
from sbc_agent.errors import ConsentError
from sbc_agent.keys import generate_private_key, public_key_b64
from sbc_agent.scanner import ScanSession


def _setup(tmp_path):
    allowed = tmp_path / "authorized-configs"
    allowed.mkdir()
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [str(allowed)]}), encoding="utf-8")
    key_path = tmp_path / "device.key"
    key = generate_private_key(key_path)
    return allowed, roots, key_path, public_key_b64(key)


def _fixed_now():
    return datetime(2026, 11, 28, 10, 15, 0, tzinfo=timezone.utc)


def test_local_consent_is_signed_and_expires_after_300_seconds(tmp_path):
    allowed, roots, key_path, public = _setup(tmp_path)
    now = _fixed_now()
    consent = create_consent(
        source_type="local", local_root=allowed, private_key=key_path,
        roots_file=roots, now=now,
    )

    assert consent["schema"] == "cortex.sbc-consent.v1"
    assert consent["scope"]["local_root"] == str(allowed.resolve())
    assert datetime.fromisoformat(consent["expires_at"].replace("Z", "+00:00")) - now == timedelta(seconds=300)
    validate_consent(consent, public, now=now, roots_file=roots)
    with pytest.raises(ConsentError, match="expired"):
        validate_consent(consent, public, now=now + timedelta(seconds=301), roots_file=roots)


def test_tampered_scope_or_signature_is_rejected(tmp_path):
    allowed, roots, key_path, public = _setup(tmp_path)
    consent = create_consent(
        source_type="local", local_root=allowed, private_key=key_path,
        roots_file=roots, now=_fixed_now(),
    )
    tampered = json.loads(json.dumps(consent))
    tampered["scope"]["max_files"] = 500
    with pytest.raises(ConsentError):
        validate_consent(tampered, public, now=_fixed_now(), roots_file=roots)

    tampered = json.loads(json.dumps(consent))
    tampered["signature"] = "AA=="
    with pytest.raises(ConsentError, match="signature"):
        validate_consent(tampered, public, now=_fixed_now(), roots_file=roots)


def test_symlink_escape_and_outside_root_are_rejected(tmp_path):
    allowed, roots, _, _ = _setup(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    escape = allowed / "escape"
    escape.symlink_to(outside, target_is_directory=True)

    with pytest.raises(ConsentError):
        canonicalize_local_root(escape, roots)
    with pytest.raises(ConsentError):
        canonicalize_local_root(outside, roots)
    assert canonicalize_local_root(allowed / ".", roots) == str(allowed.resolve())


def test_github_scope_requires_https_and_pinned_commit(tmp_path):
    _, _, key_path, public = _setup(tmp_path)
    now = _fixed_now()
    consent = create_consent(
        source_type="github", private_key=key_path, roots_file=tmp_path / "roots.json",
        repo_url="https://github.com/acme/configs", repo_subdir="configs/prod",
        resolved_commit="a" * 40, now=now,
    )
    assert consent["scope"]["repo_url"] == "https://github.com/acme/configs.git"
    validate_consent(consent, public, now=now)

    with pytest.raises(ConsentError):
        create_consent(
            source_type="github", private_key=key_path,
            repo_url="http://github.com/acme/configs",
            resolved_commit="a" * 40, now=now,
        )
    with pytest.raises(ConsentError):
        create_consent(
            source_type="github", private_key=key_path,
            repo_url="https://github.com/acme/configs",
            resolved_commit="main", now=now,
        )


def test_revoke_clears_consent_without_touching_evidence(tmp_path):
    allowed, roots, key_path, _ = _setup(tmp_path)
    scanner = ScanSession(key_path, roots)
    scanner.create_consent(
        source_type="local", local_root=allowed, private_key=key_path,
        roots_file=roots, now=_fixed_now(),
    )
    assert scanner.consent is not None
    assert scanner.revoke()["revoked"] is True
    assert scanner.consent is None
    assert scanner.status()["state"] == "IDLE"


def test_consent_carries_signed_device_identity(tmp_path):
    allowed, roots, key_path, public = _setup(tmp_path)
    consent = create_consent(
        source_type="local", local_root=allowed, private_key=key_path,
        roots_file=roots, device_id="sbc-edge-02", now=_fixed_now(),
    )
    assert consent["device_id"] == "sbc-edge-02"
    validate_consent(consent, public, now=_fixed_now(), roots_file=roots)
    tampered = json.loads(json.dumps(consent))
    tampered["device_id"] = "sbc-edge-03"
    with pytest.raises(ConsentError, match="signature"):
        validate_consent(tampered, public, now=_fixed_now(), roots_file=roots)


def test_consent_fingerprint_is_stable(tmp_path):
    allowed, roots, key_path, _ = _setup(tmp_path)
    consent = create_consent(
        source_type="local", local_root=allowed, private_key=key_path,
        roots_file=roots, now=_fixed_now(),
    )
    assert consent_fingerprint(consent) == consent_fingerprint(json.loads(json.dumps(consent)))
