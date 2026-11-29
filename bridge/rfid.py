"""CLI entry point for the UID-first local RFID gate.

Usage: python -m bridge.rfid {uid1,hash,provision,unbind,revoke,list,events}
"""
from bridge.rfid_store import main

if __name__ == "__main__":
    raise SystemExit(main())
