#!/usr/bin/env python3
"""One-command RFID gate demo. It asks only two things: card UID and laptop URL.

Run this on the laptop. It stores the UID with a NULL hash if it is new,
writes the exact JSON payload to config/rfid_tap.json, sends the tap over
HTTPS, and prints auth=1/0. On the UNO Q, use tools/sbc_rfid_tap.py instead.

Optional environment variables (no prompt):
    CORTEX_CA=/path/to/cortex.crt   trust a self-signed laptop certificate
    CORTEX_INSECURE=1               disable TLS verification (lab only)
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bridge import rfid_store            # noqa: E402
from tools.sbc_rfid_tap import tap       # noqa: E402


def main():
    first = rfid_store.uid1()
    prompt = f"Card UID [{first}]: " if first else "Card UID: "
    uid = input(prompt).strip() or first
    server = input("Laptop URL [https://127.0.0.1:5000]: ").strip() or "https://127.0.0.1:5000"
    canonical = rfid_store.normalize_uid(uid)
    if not canonical:
        print("UID must be 4-32 hexadecimal characters.", file=sys.stderr)
        print("Set UID1 in bridge/rfid_store.py or enter a UID above.", file=sys.stderr)
        return 2

    cards = {card["uid"]: card for card in rfid_store.list_cards(mask=False)}
    if canonical not in cards:
        rfid_store.provision_card(canonical, label="Hardcoded RFID card")
        cards[canonical] = next(card for card in rfid_store.list_cards(mask=False)
                                if card["uid"] == canonical)
    print(f"UID {canonical} stored ({'hash already bound' if cards[canonical]['bound'] else 'hash = NULL'})")

    digest = rfid_store.hash_uid(canonical)
    payload = {"uid": canonical, "hash": digest, "session": "rfid-scan"}
    tap_file = ROOT / "config" / "rfid_tap.json"
    tap_file.parent.mkdir(parents=True, exist_ok=True)
    tap_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"JSON payload: {tap_file.relative_to(ROOT)}")

    try:
        result = tap(server, canonical, ca=os.getenv("CORTEX_CA"),
                     insecure=os.getenv("CORTEX_INSECURE") == "1")
    except Exception as exc:
        print(f"Could not reach {server}: {exc}", file=sys.stderr)
        print("Start the server first: make start (set TRINETRA_TLS_CERT/KEY for HTTPS).", file=sys.stderr)
        return 4

    print(f"auth={result.get('auth')} — {result.get('reason', 'unknown')}: {result.get('message', '')}")
    if result.get("flag"):
        print(f"flag={result['flag']}  session={result.get('session')}")
    card = next(card for card in rfid_store.list_cards(mask=False) if card["uid"] == canonical)
    print(f"Local DB: UID {canonical} {'bound' if card['bound'] else 'unbound'}")
    return 0 if result.get("auth") == 1 else 3


if __name__ == "__main__":
    raise SystemExit(main())
