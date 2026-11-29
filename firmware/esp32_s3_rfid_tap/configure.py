#!/usr/bin/env python3
"""Configure esp32_s3_rfid_tap.ino from environment variables on the laptop.

Required:
    WIFI_SSID, WIFI_PASSWORD, LAPTOP_IP, CARD_UID
Optional:
    USE_TLS_VALUE (default 0), ENABLE_OTA_VALUE (default 0),
    LAPTOP_PORT (default 5000), SESSION_VALUE (default rfid-scan),
    OTA_PASSWORD_VALUE (default cortex-ota)
"""
import json
import os
import re
import sys
from pathlib import Path

SKETCH = Path(__file__).with_name("esp32_s3_rfid_tap.ino")


def quoted(value):
    return json.dumps(str(value))


def set_define(text, name, value, comment=""):
    pattern = rf'(#define\s+{name}\s+).*'
    if not re.search(pattern, text):
        raise SystemExit(f"Missing #define {name} in {SKETCH}")
    suffix = f" {comment}" if comment else ""
    return re.sub(pattern, lambda m: m.group(1) + str(value) + suffix, text, count=1)


def required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"Set {name} before running this script")
    return value


def main():
    text = SKETCH.read_text()

    text = set_define(text, "WIFI_SSID", quoted(required("WIFI_SSID")))
    text = set_define(text, "WIFI_PASSWORD", quoted(required("WIFI_PASSWORD")))
    text = set_define(text, "LAPTOP_HOST", quoted(required("LAPTOP_IP")),
                      "// laptop LAN IP, not 127.0.0.1")
    text = set_define(text, "CARD_UID", quoted(required("CARD_UID")),
                      "// same UID1 as bridge/rfid_store.py")

    text = set_define(text, "LAPTOP_PORT",
                      os.environ.get("LAPTOP_PORT", "5000").strip())
    text = set_define(text, "SESSION_NAME", quoted(os.environ.get("SESSION_VALUE", "rfid-scan")))

    use_tls = os.environ.get("USE_TLS_VALUE", "0").strip()
    if use_tls not in {"0", "1"}:
        raise SystemExit("USE_TLS_VALUE must be 0 or 1")
    text = set_define(text, "USE_TLS", use_tls,
                      "// 0 = HTTP lab mode, 1 = HTTPS with pinned CA below")

    enable_ota = os.environ.get("ENABLE_OTA_VALUE", "0").strip()
    if enable_ota not in {"0", "1"}:
        raise SystemExit("ENABLE_OTA_VALUE must be 0 or 1")
    text = set_define(text, "ENABLE_OTA", enable_ota,
                      "// 1 = allow Wi-Fi reflashing after the first USB flash")
    text = set_define(text, "OTA_PASSWORD",
                      quoted(os.environ.get("OTA_PASSWORD_VALUE", "cortex-ota")),
                      "// lab-only; change before real deployment")

    if use_tls == "1":
        cert_path = Path.home() / ".cortex-rfid/cortex.crt"
        if not cert_path.exists():
            raise SystemExit(f"Missing {cert_path}; generate the certificate first")
        cert = cert_path.read_text().strip()
        start = text.index('R"PEM(') + len('R"PEM(')
        end = text.index(')PEM"', start)
        text = text[:start] + "\n" + cert + "\n" + text[end:]

    SKETCH.write_text(text)
    print(f"Configured {SKETCH}")
    print(f"USE_TLS={use_tls} ENABLE_OTA={enable_ota} LAPTOP_HOST={os.environ['LAPTOP_IP']}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, IndexError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
