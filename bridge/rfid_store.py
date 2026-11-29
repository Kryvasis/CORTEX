"""UID-first RFID gate: provisioned UIDs, nullable hashes and auth 0/1 decisions.

The decentralised database (a local SQLite file for this deployment) stores the
fixed card UID first and its hash as NULL. The SBC derives SHA-256(UID) on each
tap and sends {uid, hash} to the laptop over HTTPS. The first valid tap for a
provisioned UID binds the hash; later taps must present the identical hash.
Every attempt returns an explicit ``auth`` value: 1 authorized, 0 denied.

Set ``UID1`` below to the first card UID before starting. Further UIDs can be
added step by step with ``python -m bridge.rfid provision <uid>``.

This is a local flow-control gate for a single-user tool: a UID/hash pair proves
possession of a card, not user identity, SSO or multi-user authentication. The
Java engine remains authoritative for assessment verdicts.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent

# Hardcoded input location: <CORTEX root>/test. Overrides exist only for
# isolated tests; shipped defaults are fixed paths under the project root.
TEST_INPUT_DIR = Path(os.getenv("TRINETRA_TEST_INPUT_DIR", str(_DEFAULT_ROOT / "test")))
RFID_DB_PATH = Path(os.getenv("TRINETRA_RFID_DB", str(_DEFAULT_ROOT / "rfid_auth.db")))
FLAG_PATH = Path(os.getenv("TRINETRA_RFID_FLAG_FILE", str(_DEFAULT_ROOT / ".cortex" / "rfid-auth-flag.json")))

# Hardcode your first card UID here (4-32 hex characters, colons accepted).
# Leave it empty to add the first UID later with `python -m bridge.rfid provision`.
# Its hash stays NULL in the database until the first tap binds it.
UID1 = "11111111"
UID1_LABEL = "UID1 - first provisioned card"

UID_RE = re.compile(r"^[0-9A-F]{4,32}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SUFFIXES = (".txt", ".cfg", ".conf", ".log", ".xml", ".json", ".csv")
MAX_CONFIG_BYTES = 1024 * 1024
DEVICE_ID_RE = re.compile(r"[^A-Za-z0-9._-]")
VENDOR_HINTS = (
    ("cisco", "Cisco"),
    ("forti", "FortiOS"),
    ("juniper", "Juniper"),
    ("panos", "PAN-OS"),
    ("pan-", "PAN-OS"),
    ("aws", "AWS"),
    ("sonic", "SONiC"),
)

_LOCK = threading.RLock()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_uid(value) -> str:
    """Canonical UID: uppercase hex, 4–32 chars, no separators or whitespace."""
    if not isinstance(value, str):
        return ""
    candidate = re.sub(r"[\s:_\-]", "", value).upper()
    return candidate if UID_RE.fullmatch(candidate) else ""


def normalize_hash(value) -> str:
    """Canonical 64-hex SHA-256 digest; optional sha256: prefix is accepted."""
    if not isinstance(value, str):
        return ""
    candidate = value.strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[len("sha256:"):].strip()
    candidate = candidate.replace(" ", "").replace("-", "")
    return candidate if HASH_RE.fullmatch(candidate) else ""


def hash_uid(uid: str) -> str:
    """The deterministic hash the SBC derives from a canonical UID."""
    canonical = normalize_uid(uid)
    if not canonical:
        raise ValueError("uid must be 4–32 hex characters")
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def uid1() -> str:
    """Canonical hardcoded first UID, or '' when it has not been set yet."""
    return normalize_uid(UID1)


def uid1_hash() -> str:
    """Expected SBC hash for UID1, or '' when UID1 is not configured."""
    return hash_uid(uid1()) if uid1() else ""


def mask_hash(card_hash) -> str:
    value = str(card_hash or "")
    return f"{value[:8]}...{value[-4:]}" if len(value) >= 12 else "unbound"


def _connect() -> sqlite3.Connection:
    path = Path(RFID_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    is_new = not path.exists()
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    if is_new:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS rfid_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cards (
          uid TEXT PRIMARY KEY,
          card_hash TEXT,
          label TEXT NOT NULL DEFAULT '',
          active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
          provisioned_at TEXT NOT NULL,
          bound_at TEXT
        );
        CREATE TABLE IF NOT EXISTS card_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          uid TEXT NOT NULL,
          decision INTEGER NOT NULL CHECK (decision IN (0, 1)),
          reason TEXT NOT NULL,
          received_hash TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'https',
          session TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS auth_flags (
          session TEXT PRIMARY KEY,
          uid TEXT NOT NULL,
          card_hash TEXT NOT NULL,
          flag TEXT NOT NULL,
          files_json TEXT NOT NULL DEFAULT '[]',
          status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS card_events_created ON card_events(created_at);
        """
    )
    seeded = connection.execute(
        "SELECT 1 FROM rfid_meta WHERE key = 'uid1_seeded'"
    ).fetchone()
    first = uid1()
    if seeded is None and first:
        connection.execute(
            "INSERT OR IGNORE INTO cards (uid, card_hash, label, active, provisioned_at, bound_at) "
            "VALUES (?, NULL, ?, 1, ?, NULL)",
            (first, UID1_LABEL, utc_now()),
        )
        connection.execute(
            "INSERT INTO rfid_meta (key, value) VALUES ('uid1_seeded', ?)", (utc_now(),)
        )
        connection.commit()
    return connection


@contextmanager
def _db():
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def provision_card(uid: str, label: str = "") -> dict:
    """Store a fixed UID with a NULL hash. Re-provisioning preserves any bind."""
    canonical = normalize_uid(uid)
    if not canonical:
        raise ValueError("uid must be 4–32 hex characters, optionally colon-separated")
    if not isinstance(label, str) or len(label) > 120:
        raise ValueError("label must be at most 120 characters")
    with _LOCK, _db() as connection:
        connection.execute(
            "INSERT INTO cards (uid, card_hash, label, active, provisioned_at, bound_at) "
            "VALUES (?, NULL, ?, 1, ?, NULL) "
            "ON CONFLICT(uid) DO UPDATE SET label = excluded.label, active = 1",
            (canonical, label.strip(), utc_now()),
        )
    return {"uid": canonical, "label": label.strip(), "bound": False}


def unbind_card(uid: str) -> bool:
    """Administrative reset: clear a bound hash so the next tap re-binds it."""
    canonical = normalize_uid(uid)
    if not canonical:
        raise ValueError("uid must be 4–32 hex characters")
    with _LOCK, _db() as connection:
        cursor = connection.execute(
            "UPDATE cards SET card_hash = NULL, bound_at = NULL WHERE uid = ?", (canonical,)
        )
    return cursor.rowcount > 0


def revoke_card(uid: str) -> bool:
    canonical = normalize_uid(uid)
    if not canonical:
        raise ValueError("uid must be 4–32 hex characters")
    with _LOCK, _db() as connection:
        cursor = connection.execute("UPDATE cards SET active = 0 WHERE uid = ?", (canonical,))
    return cursor.rowcount > 0


def list_cards(mask: bool = True) -> list[dict]:
    with _LOCK, _db() as connection:
        rows = connection.execute(
            "SELECT uid, card_hash, label, active, provisioned_at, bound_at "
            "FROM cards ORDER BY provisioned_at, uid"
        ).fetchall()
    return [
        {
            "uid": row["uid"],
            "hash": mask_hash(row["card_hash"]) if mask else (row["card_hash"] or None),
            "bound": row["card_hash"] is not None,
            "active": bool(row["active"]),
            "label": row["label"],
            "provisioned_at": row["provisioned_at"],
            "bound_at": row["bound_at"],
        }
        for row in rows
    ]


def record_event(uid: str, decision: int, reason: str, received_hash: str = "",
                 source: str = "https", session: str = "", detail: str = "") -> dict:
    """Persist every tap decision. No raw secret material is stored."""
    canonical = normalize_uid(uid)
    if not canonical:
        canonical = "invalid:" + hashlib.sha256(str(uid or "").encode("utf-8", "replace")).hexdigest()[:16]
    event = {
        "uid": canonical,
        "decision": 1 if decision else 0,
        "reason": str(reason)[:40],
        "received_hash": mask_hash(received_hash) if received_hash else "none",
        "source": str(source)[:32],
        "session": str(session)[:64],
        "detail": str(detail)[:300],
        "created_at": utc_now(),
    }
    with _LOCK, _db() as connection:
        connection.execute(
            "INSERT INTO card_events "
            "(uid, decision, reason, received_hash, source, session, detail, created_at) "
            "VALUES (:uid, :decision, :reason, :received_hash, :source, :session, :detail, :created_at)",
            event,
        )
    return event


def evaluate_tap(uid, card_hash, session: str = "", source: str = "https") -> dict:
    """Bind a first hash or verify a later one; return an explicit auth 0/1."""
    canonical = normalize_uid(uid)
    digest = normalize_hash(card_hash)

    def outcome(decision: int, reason: str, message: str, *, uid_value=None) -> dict:
        return {
            "auth": int(decision), "authorized": bool(decision), "reason": reason,
            "uid": (uid_value if uid_value is not None else canonical) or None,
            "hash": mask_hash(digest) if digest else None,
            "message": message,
        }

    if not canonical:
        safe_uid = "invalid:" + hashlib.sha256(
            str(uid or "").encode("utf-8", "replace")
        ).hexdigest()[:16]
        result = outcome(0, "invalid_uid", "UID must be 4–32 hex characters", uid_value=safe_uid)
        record_event(safe_uid, 0, "invalid_uid", digest, source, session, result["message"])
        return result
    if not digest:
        result = outcome(0, "invalid_hash", "Hash must be a 64-character hex SHA-256 digest")
        record_event(canonical, 0, "invalid_hash", "", source, session, result["message"])
        return result

    with _LOCK, _db() as connection:
        row = connection.execute(
            "SELECT uid, card_hash, active FROM cards WHERE uid = ?", (canonical,)
        ).fetchone()
        if row is None:
            decision, reason, message = 0, "unknown_uid", "UID is not provisioned in the decentralised database"
        elif not row["active"]:
            decision, reason, message = 0, "revoked_uid", "UID has been revoked"
        elif not hmac.compare_digest(digest, hash_uid(canonical)):
            # The SBC derivation is SHA-256(UID), so the laptop can verify it
            # independently. This stops a wrong first hash from being bound.
            decision, reason, message = 0, "hash_mismatch", "Hash is not SHA-256 of the provisioned UID"
        elif row["card_hash"] is None:
            connection.execute(
                "UPDATE cards SET card_hash = ?, bound_at = ? WHERE uid = ?",
                (digest, utc_now(), canonical),
            )
            decision, reason = 1, "first_bind"
            message = "First tap: hash initialised for this UID"
        elif hmac.compare_digest(row["card_hash"], digest):
            decision, reason, message = 1, "hash_match", "Hash matches the UID binding"
        else:
            decision, reason, message = 0, "hash_mismatch", "Hash does not match the UID binding"

        connection.execute(
            "INSERT INTO card_events "
            "(uid, decision, reason, received_hash, source, session, detail, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (canonical, decision, reason, mask_hash(digest), source, session, message, utc_now()),
        )
    return outcome(decision, reason, message)


def recent_events(limit: int = 25) -> list[dict]:
    limit = max(1, min(int(limit), 100))
    with _LOCK, _db() as connection:
        rows = connection.execute(
            "SELECT uid, decision, reason, received_hash, source, session, detail, created_at "
            "FROM card_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def _flag_value(card_hash: str) -> str:
    return f"CORTEX-RFID-{normalize_hash(card_hash)[:12].upper()}"


def set_flag(uid: str, card_hash: str, session: str, files: list[str]) -> dict:
    """Trigger the persistent flag *before* any input file is read."""
    canonical = normalize_uid(uid)
    digest = normalize_hash(card_hash)
    if not canonical or not digest:
        raise ValueError("flag requires a valid UID and hash")
    flag = {
        "flag": _flag_value(digest),
        "uid": canonical,
        "card_hash": mask_hash(digest),
        "session": str(session)[:64],
        "files": [str(name)[:128] for name in files],
        "status": "active",
        "created_at": utc_now(),
        "flag_file": str(FLAG_PATH),
    }
    path = Path(FLAG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".rfid-flag-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(flag, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    with _LOCK, _db() as connection:
        connection.execute(
            "INSERT INTO auth_flags (session, uid, card_hash, flag, files_json, status, created_at) "
            "VALUES (:session, :uid, :card_hash, :flag, :files_json, :status, :created_at) "
            "ON CONFLICT(session) DO UPDATE SET "
            "uid = excluded.uid, card_hash = excluded.card_hash, flag = excluded.flag, "
            "files_json = excluded.files_json, status = excluded.status, created_at = excluded.created_at",
            {
                "session": flag["session"], "uid": canonical, "card_hash": digest,
                "flag": flag["flag"], "files_json": json.dumps(flag["files"]),
                "status": flag["status"], "created_at": flag["created_at"],
            },
        )
    return flag


def set_flag_status(session: str, status: str) -> None:
    with _LOCK, _db() as connection:
        connection.execute(
            "UPDATE auth_flags SET status = ? WHERE session = ?",
            (str(status)[:32], str(session)[:64]),
        )


def get_flag(session: str = "") -> dict:
    with _LOCK, _db() as connection:
        if session:
            row = connection.execute(
                "SELECT * FROM auth_flags WHERE session = ?", (session,)
            ).fetchone()
        else:
            row = connection.execute(
                "SELECT * FROM auth_flags ORDER BY created_at DESC, session DESC LIMIT 1"
            ).fetchone()
    if row is None:
        return {"flag": None, "uid": None, "session": None, "status": "locked", "files": []}
    return {
        "flag": row["flag"],
        "uid": row["uid"],
        "session": row["session"],
        "card_hash": mask_hash(row["card_hash"]),
        "files": json.loads(row["files_json"] or "[]"),
        "status": row["status"],
        "created_at": row["created_at"],
        "flag_file": str(FLAG_PATH),
        "flag_file_exists": Path(FLAG_PATH).is_file(),
    }


def _device_id(filename: str) -> str:
    value = DEVICE_ID_RE.sub("-", Path(filename).stem).strip("-._")[:64]
    return value or "device"


def _vendor_hint(filename: str) -> str:
    lowered = Path(filename).name.lower()
    for token, vendor in VENDOR_HINTS:
        if token in lowered:
            return vendor
    return "auto"


def discover_input_files(directory=None) -> list[dict]:
    """Enumerate eligible hardcoded-input files, including their content hash."""
    root = Path(directory or TEST_INPUT_DIR)
    if not root.is_dir():
        return []
    discovered = []
    seen_device_ids: set[str] = set()
    for path in sorted(root.rglob("*"), key=lambda item: str(item).lower()):
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.startswith(".") or path.suffix.lower() not in ALLOWED_SUFFIXES:
            continue
        try:
            size = path.stat().st_size
            if size == 0 or size > MAX_CONFIG_BYTES:
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not content.strip():
            continue
        device_id = _device_id(path.name)
        if device_id in seen_device_ids:
            device_id = f"{device_id[:58].rstrip('-')}-{len(seen_device_ids) + 1:02d}"[:64]
        seen_device_ids.add(device_id)
        discovered.append({
            "path": str(path.resolve()),
            "filename": path.name,
            "device_id": device_id,
            "vendor": _vendor_hint(path.name),
            "suffix": path.suffix.lower(),
            "size_bytes": size,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        })
    return discovered


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bridge.rfid",
        description="Manage provisioned RFID UIDs and their SBC-derived hashes.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("uid1", help="print the hardcoded first UID")
    hash_parser = commands.add_parser("hash", help="print SHA-256(canonical UID)")
    hash_parser.add_argument("uid")
    provision = commands.add_parser("provision", help="store a UID with a NULL hash")
    provision.add_argument("uid")
    provision.add_argument("--label", default="")
    unbind = commands.add_parser("unbind", help="reset a UID's hash to NULL")
    unbind.add_argument("uid")
    revoke = commands.add_parser("revoke", help="deactivate a UID")
    revoke.add_argument("uid")
    commands.add_parser("list", help="show provisioned UIDs and bind state")
    commands.add_parser("events", help="show recent tap decisions")
    args = parser.parse_args(argv)

    if args.command == "uid1":
        first = uid1()
        if not first:
            print("UID1 is empty; set UID1 in bridge/rfid_store.py first.", file=sys.stderr)
            return 2
        print(first)
    elif args.command == "hash":
        try:
            print(hash_uid(args.uid))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    elif args.command == "provision":
        card = provision_card(args.uid, args.label)
        print(f"provisioned {card['uid']} with NULL hash ({card['label'] or 'no label'})")
    elif args.command == "unbind":
        print("hash cleared" if unbind_card(args.uid) else "UID was not provisioned")
    elif args.command == "revoke":
        print("revoked" if revoke_card(args.uid) else "UID was not provisioned")
    elif args.command == "list":
        for card in list_cards(mask=False):
            state = "bound" if card["bound"] else "unbound"
            active = "active" if card["active"] else "revoked"
            print(f"{card['uid']}  {state:7} {active:7}  {card['hash'] or '-'}  {card['label']}")
    elif args.command == "events":
        for event in recent_events():
            print(f"{event['created_at']}  auth={event['decision']} {event['reason']:14} {event['uid']} {event['session']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
