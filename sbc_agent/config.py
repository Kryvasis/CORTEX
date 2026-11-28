"""Bounded constants for the SBC-edge agent."""

import os
import re
from pathlib import Path

CONSENT_SCHEMA = "cortex.sbc-consent.v1"
CANDIDATES_SCHEMA = "cortex.sbc-candidates.v1"
BUNDLE_SCHEMA = "cortex.device-bundle.v1"

CONSENT_TTL_SECONDS = 300
MAX_FILES = 50
MAX_FILE_BYTES = 1024 * 1024
MAX_SCAN_BYTES = 50 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".txt", ".cfg", ".conf", ".log", ".json", ".xml",
    ".yaml", ".yml", ".cli", ".sh",
}
SKIP_DIR_NAMES = {".git", "node_modules", "venv", ".venv", "__pycache__"}
SKIP_FILE_PREFIXES = (".env", "id_rsa")
SKIP_FILE_SUFFIXES = (".pem",)

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
VENDOR_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GITHUB_REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")
INJECTION_CHARS = set(";|&$`><\\'\"*\n\r")

DEFAULT_ROOTS_FILE = Path(os.getenv("CORTEX_SBC_ROOTS_FILE", "/etc/cortex-sbc/roots.json"))
DEFAULT_KEYS_DIR = Path(os.getenv("CORTEX_SBC_KEYS_DIR", "/etc/cortex-SBC"))
