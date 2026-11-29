"""Authorized-RFID trigger: ingest the hardcoded ``test/`` directory and run checks.

The subprocess runners are injected by the Flask bridge so this module stays
free of framework and process-global state, and can be exercised with fakes.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

try:
    from bridge import rfid_store
    from bridge.config_validation import is_web_document, looks_like_html
except ImportError:
    import rfid_store
    from config_validation import is_web_document, looks_like_html


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_rfid_scan(uid: str, card_hash: str, session: str, run_trinetra, run_java_helper,
                  root, test_ids=None, workers: int = 1, input_dir=None,
                  run_tests: bool = False) -> dict:
    """Run the full input-to-scan flow after a successful card check.

    Returns a structured summary. ``status`` is ``completed``, ``partial`` or
    ``failed``; individual device errors never stop the remaining input files.
    """
    files = rfid_store.discover_input_files(input_dir)
    flag = rfid_store.set_flag(uid, card_hash, session, [item["filename"] for item in files])
    summary = {
        "uid": uid,
        "authorized": True,
        "flag": flag["flag"],
        "flag_file": flag["flag_file"],
        "session": session,
        "input_dir": str(input_dir or rfid_store.TEST_INPUT_DIR),
        "files_discovered": len(files),
        "files_ingested": 0,
        "files_failed": 0,
        "tests_executed": 0,
        "tests_failed": 0,
        "tests_skipped": 0,
        "live_tests_requested": bool(run_tests),
        "devices": [],
        "status": "completed",
        "created_at": utc_now(),
    }
    if not files:
        summary.update(status="failed", error="No eligible input files found in the hardcoded test directory")
        rfid_store.set_flag_status(session, "failed")
        return summary

    session_dir = Path(root) / "sessions" / session
    if not session_dir.is_dir():
        target = f"RFID-triggered assessment of {summary['input_dir']}"
        rc, out, err = run_trinetra(["-new", session, target], timeout=60)
        if rc != 0 and not session_dir.is_dir():
            summary.update(
                status="failed",
                error=(err.strip() or out.strip() or "failed to create session")[:500],
            )
            rfid_store.set_flag_status(session, "failed")
            return summary

    normalized_tests = [str(value).upper() for value in (test_ids or []) if str(value).strip()]
    for item in files:
        device = {
            "filename": item["filename"],
            "device_id": item["device_id"],
            "sha256": item["sha256"],
            "status": "failed",
        }
        temporary_path = None
        try:
            content = Path(item["path"]).read_text(encoding="utf-8")
            if is_web_document(content) or looks_like_html(content):
                raise ValueError("web documents are not accepted as device configurations")
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=item["suffix"], delete=False, encoding="utf-8"
            ) as handle:
                handle.write(content)
                temporary_path = handle.name
            args = [
                "ingest-config", session, item["device_id"], item.get("vendor", "auto"),
                temporary_path, "_", "_", "_", "config_upload",
            ]
            rc, out, err = run_java_helper(
                "TrinetraBridgeHelper", args, timeout=120
            )
            if rc != 0:
                raise RuntimeError((err.strip() or out.strip() or "ingest failed")[:500])
            payload = json.loads(out.strip())
            device.update({
                "status": "ingested",
                "vendor": payload.get("vendor"),
                "assessment_id": payload.get("assessment_id"),
                "total_checks": payload.get("total_checks", 0),
                "passed": payload.get("passed", 0),
                "failed": payload.get("failed", 0),
                "unrecognized_count": payload.get("unrecognized_count", 0),
            })
            summary["files_ingested"] += 1
        except Exception as exc:
            device["error"] = str(exc)[:500]
            summary["files_failed"] += 1
        finally:
            if temporary_path and os.path.exists(temporary_path):
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass

        if device["status"] == "ingested" and run_tests:
            test_args = ["-stat", "run-all", session, item["device_id"]]
            if normalized_tests:
                test_args += ["--tests", ",".join(normalized_tests)]
            test_args += ["--workers", str(max(1, min(int(workers), 32)))]
            try:
                rc, out, err = run_trinetra(test_args, timeout=300)
                if rc != 0:
                    raise RuntimeError((err.strip() or out.strip() or "stat run failed")[:500])
                device["tests_executed"] = True
                summary["tests_executed"] += 1
            except Exception as exc:
                device["tests_executed"] = False
                device["tests_error"] = str(exc)[:500]
                summary["tests_failed"] += 1
        summary["devices"].append(device)

    summary["tests_skipped"] = len(files) - summary["tests_executed"] - summary["tests_failed"]
    if summary["files_failed"] or summary["tests_failed"]:
        summary["status"] = "partial"
    rfid_store.set_flag_status(session, summary["status"])
    return summary
