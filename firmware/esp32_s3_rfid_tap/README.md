# ESP32-S3 RFID tap firmware

Minimal Arduino sketch for the CORTEX RFID gate. It needs **no SSH, no scp and no Python on the device**. The ESP32-S3 connects to Wi‑Fi, derives `SHA-256(UID)` locally, and sends the JSON tap to the laptop.

```text
POST http(s)://<laptop-ip>:5000/api/rfid/scan
{"uid":"<UID>","hash":"<sha256(UID)>","session":"rfid-scan","source":"esp32-s3"}
```

`USE_TLS` controls transport:

| `USE_TLS` | Sketch URL | Laptop startup | Use when |
|---|---|---|---|
| `0` | `http://...` | `make start` | weak Wi‑Fi / lab debugging |
| `1` | `https://...` | `make start-https` with TLS vars | stable network / production-style |

HTTP mode is a local lab fallback; the UID/hash gate is unchanged.

## 1. Laptop: set UID1 and start the receiver

In `bridge/rfid_store.py`:

```python
UID1 = "<your first card UID>"   # 4-32 hex characters
```

Fresh database and server for **HTTP lab mode**:

```bash
cd ~/CORTEX
rm -f rfid_auth.db .cortex/rfid-auth-flag.json
python -m bridge.rfid list

make start
```

`make start` now binds `0.0.0.0:5000` and clears stale `TRINETRA_TLS_*` values, so no extra exports are needed for the HTTP device flow. Use `export TRINETRA_BRIDGE_HOST=127.0.0.1 make start` only if you deliberately want loopback-only.

For **HTTPS mode**, generate a certificate containing the laptop LAN IP and start with TLS:

```bash
export LAPTOP_IP=192.168.0.201
mkdir -p ~/.cortex-rfid
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout ~/.cortex-rfid/cortex.key \
  -out ~/.cortex-rfid/cortex.crt \
  -subj "/CN=$LAPTOP_IP" \
  -addext "subjectAltName=IP:$LAPTOP_IP,DNS:$(hostname)"

export TRINETRA_TLS_CERT=$HOME/.cortex-rfid/cortex.crt
export TRINETRA_TLS_KEY=$HOME/.cortex-rfid/cortex.key
make start-https
```

## 2. Configure the sketch on the laptop

Edit `esp32_s3_rfid_tap.ino`:

```cpp
#define WIFI_SSID      "YOUR_WIFI_SSID"
#define WIFI_PASSWORD  "YOUR_WIFI_PASSWORD"
#define LAPTOP_HOST    "192.168.0.201"      // laptop IP, not 127.0.0.1
#define CARD_UID       "<your first card UID>"
#define USE_TLS        0                   // 0 = HTTP lab mode, 1 = HTTPS
#define WIFI_TIMEOUT_MS 60000UL
```

If `USE_TLS` is `1`, paste `~/.cortex-rfid/cortex.crt` into `CORTEX_CA_PEM`:

```bash
cat ~/.cortex-rfid/cortex.crt
```

Copy everything from `-----BEGIN CERTIFICATE-----` to `-----END CERTIFICATE-----` between the raw-string markers. If the certificate changes, re-upload the sketch.

Safe auto-fill from the laptop terminal:

```bash
export WIFI_SSID='YOUR_WIFI_NAME'
export WIFI_PASSWORD='YOUR_WIFI_PASSWORD'
export LAPTOP_IP='192.168.0.201'
export CARD_UID='1122334455667788'
export USE_TLS_VALUE='0'
export ENABLE_OTA_VALUE='0'

python3 ~/CORTEX/firmware/esp32_s3_rfid_tap/configure.py
```

For Wi‑Fi reflashing after the first USB flash, set `ENABLE_OTA_VALUE='1'` before that first flash.

Verify:

```bash
grep -nE 'WIFI_SSID|WIFI_PASSWORD|LAPTOP_HOST|CARD_UID|USE_TLS|ENABLE_OTA|POST:' \
  ~/CORTEX/firmware/esp32_s3_rfid_tap/esp32_s3_rfid_tap.ino
```

## 3. Fix Arduino CLI first

If `arduino-cli` was installed with Snap, it often fails with:

```text
Platform 'esp32:esp32' not found
```

Use the official binary instead:

```bash
curl -fsSL https://downloads.arduino.cc/arduino-cli/arduino-cli_latest_Linux_64bit.tar.gz -o /tmp/opencode/arduino-cli.tar.gz
mkdir -p /tmp/opencode/arduino-cli-extract
tar -xzf /tmp/opencode/arduino-cli.tar.gz -C /tmp/opencode/arduino-cli-extract
mkdir -p ~/.local/bin
install -m 755 /tmp/opencode/arduino-cli-extract/arduino-cli ~/.local/bin/arduino-cli

export PATH="$HOME/.local/bin:$PATH"
hash -r
arduino-cli version
```

Then install the ESP32 core with that same binary:

```bash
arduino-cli config init --overwrite
arduino-cli config set board_manager.additional_urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
arduino-cli core update-index
arduino-cli core install esp32:esp32@2.0.17
arduino-cli core list
```

Pinning `2.0.17` avoids the very large RISC-V toolchain pulled by the newest 3.x core. Expected:

```text
esp32:esp32  2.0.17  esp32
```

## 4. Build and upload

```bash
cd ~/CORTEX
arduino-cli board list

arduino-cli compile --fqbn esp32:esp32:esp32s3 firmware/esp32_s3_rfid_tap
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32s3 firmware/esp32_s3_rfid_tap
```

Replace `/dev/ttyUSB0` with your actual port. Arduino IDE works too: open the folder, select ESP32-S3 and the port, then upload.

**Important:** `arduino-cli upload` normally requires the ESP32 to be connected by USB serial. Wi‑Fi is used by the firmware for the RFID tap after flashing; it is not a replacement for the first firmware upload. Once the sketch is running, OTA uploads can be added, but the first flash still needs a serial connection.

### Wi-Fi-only reflashing after the first USB flash

1. Flash once over USB with `ENABLE_OTA 1` in the sketch.
2. Watch Serial at `115200`; you should see `OTA: ready (cortex-rfid, password required)`.
3. Find the board IP on your router or in the Serial output (`WiFi connected, IP: ...`).
4. Upload over Wi‑Fi with Arduino IDE by selecting the network port `cortex-rfid`, or with CLI:

```bash
arduino-cli upload -p <esp32-ip> --protocol network \
  --upload-field password=cortex-ota \
  --fqbn esp32:esp32:esp32s3 firmware/esp32_s3_rfid_tap
```

The OTA password is `cortex-ota`. Change `OTA_PASSWORD` in the sketch before any real deployment. If you have no USB connection at all, you cannot install the first sketch; OTA only works after a firmware image is already running.

## 5. Two-laptop setup (WSL2 on your laptop, USB on the friend's laptop)

This is the layout that actually works here:

```text
Friend's laptop --same Wi‑Fi-- Windows Wi‑Fi IP 192.168.0.201
      |                              |
   USB to ESP32              Windows port proxy
                                    |
                             WSL2 172.20.56.165
                                    |
                              CORTEX on :5000
```

**Critical:** `172.20.56.165` is the WSL2 virtual adapter. It is *not* reachable from the friend's laptop. Use the Windows Wi‑Fi IP (`192.168.0.201` here) and forward ports `5000` and `8443` from Windows to WSL2.

### 5a. Start the two servers inside WSL2

Terminal 1 — CORTEX in HTTP lab mode:

```bash
pkill -f '[b]ridge.app' 2>/dev/null || true
cd ~/CORTEX
make start        # binds 0.0.0.0:5000 and forces HTTP lab mode
```

Terminal 2 — firmware file share:

```bash
cd ~/CORTEX
tar -czf ~/rfid-share/esp32_s3_rfid_tap.tar.gz -C firmware esp32_s3_rfid_tap
python3 ~/rfid-https-server.py    # listens on 0.0.0.0:8443 inside WSL2
```

### 5b. On Windows, open PowerShell as Administrator

Run these once (replace the WSL IP if `ip -4 -br addr` shows a different one):

```powershell
netsh interface portproxy reset
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=5000 connectaddress=172.20.56.165 connectport=5000
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=8443 connectaddress=172.20.56.165 connectport=8443
netsh advfirewall firewall add rule name="Cortex RFID HTTP 5000" dir=in action=allow protocol=TCP localport=5000
netsh advfirewall firewall add rule name="Cortex RFID share 8443" dir=in action=allow protocol=TCP localport=8443
netsh interface portproxy show all
```

If Windows asks for a firewall prompt on the first connection, allow **Private networks**.

Verify from WSL2:

```bash
curl -i --max-time 5 http://192.168.0.201:5000/api/rfid/status | head -12
curl -k -I --max-time 5 https://192.168.0.201:8443/esp32_s3_rfid_tap.tar.gz | head -10
```

### 5c. On the friend's laptop

```bash
curl -k -I --max-time 10 https://192.168.0.201:8443/esp32_s3_rfid_tap.tar.gz
curl -i --max-time 10 http://192.168.0.201:5000/api/rfid/status
```

Both must succeed. Then:

```bash
cd ~
wget --no-check-certificate https://192.168.0.201:8443/esp32_s3_rfid_tap.tar.gz
tar -xzf esp32_s3_rfid_tap.tar.gz
cd esp32_s3_rfid_tap
```

Configure with **Windows Wi‑Fi IP**, not the WSL IP:

```bash
export WIFI_SSID='YOUR_WIFI_NAME'
export WIFI_PASSWORD='YOUR_WIFI_PASSWORD'
export LAPTOP_IP='192.168.0.201'
export CARD_UID='11111111'       # same as UID1 in bridge/rfid_store.py
export USE_TLS_VALUE='0'
export ENABLE_OTA_VALUE='1'

python3 configure.py
grep -nE 'WIFI_SSID|LAPTOP_HOST|CARD_UID|USE_TLS|ENABLE_OTA' esp32_s3_rfid_tap.ino
```

Then follow sections 3–4 on the friend's laptop to install the ESP32 core and flash once over USB.

## 6. Serial monitor

```bash
arduino-cli monitor -p /dev/ttyUSB0 -c baudrate=115200
```

Press RESET/EN on the ESP32. First tap in HTTP mode:

```text
WiFi connected, IP: 192.168.0.57
UID:  ...
HASH: ...
POST: http://192.168.0.201:5000/api/rfid/scan
NOTE: HTTP lab mode; start the laptop without TLS_CERT/TLS_KEY.
HTTP 200
{"auth":1,"reason":"first_bind",...}
AUTH=1 — tap accepted
```

Press RESET again:

```text
{"auth":1,"reason":"hash_match",...}
```

## 7. Verify on the laptop

```bash
cd ~/CORTEX
python -m bridge.rfid list
python -m bridge.rfid events
```

## Troubleshooting

| Problem | Fix |
|---|---|
| WiFi never connects | Use a 2.4 GHz SSID; check password; move closer to AP |
| Friend cannot reach `172.20.56.165` | That is WSL2 NAT. Use Windows Wi‑Fi IP `192.168.0.201` plus the portproxy rules in section 5b |
| `403 remote API access is disabled` | Restart CORTEX after the boundary fix: `pkill -f '[b]ridge.app'` then `make start` |
| Connection refused on port 5000 | Start `make start` on laptop, check `LAPTOP_HOST`, and verify Windows portproxy/firewall |
| Certificate error in HTTPS mode | Regenerate cert with laptop IP SAN, set `USE_TLS=1`, re-upload |
| `auth=0 unknown_uid` | Set correct `UID1` or `python -m bridge.rfid provision <uid>` |
| `auth=0 hash_mismatch` | `CARD_UID` differs from server UID; fix and re-upload |

## 8. Add more cards

```bash
python -m bridge.rfid provision <UID2> --label "Card 2"
```

Flash with `CARD_UID` set to `<UID2>`, or replace the hardcoded value with your RFID reader library’s UID later. First tap binds, later taps match.
