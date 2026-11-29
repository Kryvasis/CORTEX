#!/usr/bin/env python3
"""Minimal RFID tap client. It asks only two things: laptop URL and card UID.

Defaults: hash = SHA-256(UID), session = rfid-scan, TLS verification on.
Optional environment variables (no prompt):
    CORTEX_CA=/path/to/cortex.crt   trust a self-signed laptop certificate
    CORTEX_INSECURE=1               disable TLS verification (lab only)

Exit codes: 0 = auth 1, 3 = auth 0, 2 = bad input, 4 = connection problem.
"""
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

DEFAULT_SERVER = "https://127.0.0.1:5000"
DEFAULT_SESSION = "rfid-scan"


def canonical_uid(raw):
    value = re.sub(r"[\s:_-]", "", str(raw or "")).upper()
    if not re.fullmatch(r"[0-9A-F]{4,32}", value):
        raise ValueError("UID must be 4-32 hexadecimal characters")
    return value


def derive_hash(uid):
    """The hash the SBC derives from the UID and the laptop verifies."""
    return hashlib.sha256(canonical_uid(uid).encode("ascii")).hexdigest()


def tap(server, uid, session=DEFAULT_SESSION, *, ca=None, insecure=False):
    """Derive the hash on the SBC and send {uid, hash} to the laptop."""
    canonical = canonical_uid(uid)
    digest = derive_hash(uid)
    endpoint = server.rstrip("/") + "/api/rfid/scan"
    payload = json.dumps({
        "uid": canonical,
        "hash": digest,
        "session": session,
        "source": "sbc-https",
    }).encode("utf-8")

    context = None
    if endpoint.lower().startswith("https://"):
        context = ssl.create_default_context(cafile=ca or os.getenv("CORTEX_CA") or None)
        if insecure or os.getenv("CORTEX_INSECURE") == "1":
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

    request = urllib.request.Request(
        endpoint, data=payload, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60, context=context) as response:
        return json.loads(response.read().decode("utf-8"))


def main():
    server = input(f"Laptop URL [{DEFAULT_SERVER}]: ").strip() or DEFAULT_SERVER
    uid = input("Card UID: ").strip()
    if not uid:
        print("A card UID is required.", file=sys.stderr)
        return 2
    try:
        result = tap(
            server, uid,
            ca=os.getenv("CORTEX_CA"),
            insecure=os.getenv("CORTEX_INSECURE") == "1",
        )
    except ValueError as exc:
        print(f"Bad input: {exc}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        print(f"Could not reach the laptop: {exc}", file=sys.stderr)
        if "certificate" in str(exc).lower():
            print("Set CORTEX_CA=/path/to/cortex.crt (lab only: CORTEX_INSECURE=1).", file=sys.stderr)
        return 4

    auth = int(result.get("auth", 0))
    print(f"auth={auth} — {result.get('reason', 'unknown')}: {result.get('message', '')}")
    if result.get("flag"):
        print(f"flag={result['flag']}  session={result.get('session')}")
    return 0 if auth == 1 else 3


if __name__ == "__main__":
    raise SystemExit(main())
