/*
 * ESP32-S3 RFID tap client for CORTEX.
 *
 * No SSH, no scp, no Python on the device. The microcontroller reads a fixed
 * UID, derives SHA-256(UID) locally, and POSTs the JSON tap to the laptop:
 *
 *   POST https://<laptop-ip>:5000/api/rfid/scan   (USE_TLS 1)
 *   POST http://<laptop-ip>:5000/api/rfid/scan    (USE_TLS 0, lab fallback)
 *   {"uid":"...","hash":"...","session":"rfid-scan","source":"esp32-s3"}
 *
 * First valid tap binds the NULL hash on the laptop; later taps must match.
 * USE_TLS 0 is recommended while diagnosing weak Wi-Fi; switch to 1 later.
 */
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <ArduinoOTA.h>
#include <mbedtls/md.h>
#include <ctype.h>
#include <string.h>

// ─────────────────────────── EDIT THESE ───────────────────────────
#define WIFI_SSID        "YOUR_WIFI_SSID"
#define WIFI_PASSWORD    "YOUR_WIFI_PASSWORD"
#define LAPTOP_HOST      "192.168.0.201" // laptop LAN IP, not 127.0.0.1
#define LAPTOP_PORT      5000
#define CARD_UID         "11111111" // same UID1 as bridge/rfid_store.py
#define SESSION_NAME     "rfid-scan"
#define USE_TLS          0 // 0 = HTTP lab mode, 1 = HTTPS with pinned CA below
#define WIFI_TIMEOUT_MS  60000UL
#define ENABLE_OTA       1 // 1 = allow Wi-Fi reflashing after the first USB flash
#define OTA_PASSWORD     "cortex-ota" // lab-only; change before real deployment
// ───────────────────────────────────────────────────────────────────

// Only used when USE_TLS is 1. Paste the full contents of
// ~/.cortex-rfid/cortex.crt between the markers. The certificate must be
// generated with the laptop IP in its SAN.
static const char* CORTEX_CA_PEM = R"PEM(
-----BEGIN CERTIFICATE-----
PASTE_THE_CONTENTS_OF_cortex.crt_HERE
-----END CERTIFICATE-----
)PEM";

static String canonicalUid(const char* raw) {
  String out;
  out.reserve(32);
  for (const char* p = raw; *p != '\0'; ++p) {
    unsigned char c = static_cast<unsigned char>(*p);
    if (c == ':' || c == '-' || c == '_' || isspace(c)) {
      continue;
    }
    c = toupper(c);
    if (!isxdigit(c)) {
      return "";
    }
    out += static_cast<char>(c);
  }
  return out;
}

static String sha256Hex(const String& value) {
  byte digest[32];
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (info == nullptr) {
    return "";
  }

  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  bool ok = mbedtls_md_setup(&ctx, info, 0) == 0
         && mbedtls_md_starts(&ctx) == 0
         && mbedtls_md_update(&ctx,
                              reinterpret_cast<const unsigned char*>(value.c_str()),
                              static_cast<size_t>(value.length())) == 0
         && mbedtls_md_finish(&ctx, digest) == 0;
  mbedtls_md_free(&ctx);
  if (!ok) {
    return "";
  }

  static const char* hex = "0123456789abcdef";
  String out;
  out.reserve(64);
  for (size_t i = 0; i < sizeof(digest); ++i) {
    out += hex[digest[i] >> 4];
    out += hex[digest[i] & 0x0f];
  }
  return out;
}

static bool authOk(const String& body) {
  return body.indexOf("\"auth\":1") >= 0 || body.indexOf("\"auth\": 1") >= 0;
}

static void connectWiFi() {
  Serial.printf("Connecting to WiFi '%s'", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  WiFi.setAutoReconnect(true);
  const unsigned long deadline = millis() + WIFI_TIMEOUT_MS;
  while (WiFi.status() != WL_CONNECTED && millis() < deadline) {
    delay(500);
    Serial.print('.');
  }
  Serial.println();

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("FAIL: WiFi did not connect.");
    for (;;) {
      delay(1000);
    }
  }
  Serial.print("WiFi connected, IP: ");
  Serial.println(WiFi.localIP());
}

static void startOta() {
#if ENABLE_OTA
  ArduinoOTA.setHostname("cortex-rfid");
  ArduinoOTA.setPassword(OTA_PASSWORD);
  ArduinoOTA.onStart([]() { Serial.println("OTA: starting"); });
  ArduinoOTA.onEnd([]() { Serial.println("OTA: done, rebooting"); });
  ArduinoOTA.onProgress([](unsigned int done, unsigned int total) {
    Serial.printf("OTA: %u%%\r", (done * 100U) / total);
  });
  ArduinoOTA.onError([](ota_error_t err) {
    Serial.printf("OTA: error %u\n", static_cast<unsigned int>(err));
  });
  ArduinoOTA.begin();
  Serial.println("OTA: ready (cortex-rfid, password required)");
#else
  Serial.println("OTA: disabled (first flash uses USB serial)");
#endif
}

static void doTap() {
  const String uid = canonicalUid(CARD_UID);
  if (uid.length() < 4 || uid.length() > 32) {
    Serial.println("FAIL: CARD_UID must be 4-32 hex characters.");
    return;
  }
#if USE_TLS
  if (strstr(CORTEX_CA_PEM, "PASTE_THE_CONTENTS") != nullptr) {
    Serial.println("FAIL: paste cortex.crt into CORTEX_CA_PEM, then re-upload.");
    return;
  }
#endif

  const String digest = sha256Hex(uid);
  if (digest.length() != 64) {
    Serial.println("FAIL: SHA-256 derivation failed.");
    return;
  }

  const String payload = "{\"uid\":\"" + uid + "\","
                         "\"hash\":\"" + digest + "\","
                         "\"session\":\"" + SESSION_NAME + "\","
                         "\"source\":\"esp32-s3\"}";

#if USE_TLS
  const String url = "https://" + String(LAPTOP_HOST) + ":"
                     + String(LAPTOP_PORT) + "/api/rfid/scan";
#else
  const String url = "http://" + String(LAPTOP_HOST) + ":"
                     + String(LAPTOP_PORT) + "/api/rfid/scan";
#endif

  Serial.println("UID:  " + uid);
  Serial.println("HASH: " + digest);
  Serial.println("POST: " + url);
#if !USE_TLS
  Serial.println("NOTE: HTTP lab mode; start the laptop without TLS_CERT/TLS_KEY.");
#endif

  HTTPClient http;
  bool started = false;
#if USE_TLS
  WiFiClientSecure client;
  client.setCACert(CORTEX_CA_PEM);
  client.setTimeout(20);
  started = http.begin(client, url);
#else
  WiFiClient client;
  client.setTimeout(20);
  started = http.begin(client, url);
#endif
  if (!started) {
    Serial.println("FAIL: could not start HTTP client.");
    return;
  }
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(45000);

  const int status = http.POST(payload);
  const String body = http.getString();
  http.end();

  Serial.printf("HTTP %d\n", status);
  Serial.println(body);

  if (status == 200 && authOk(body)) {
    Serial.println("AUTH=1 — tap accepted");
  } else {
    Serial.println("AUTH=0 — tap denied; check UID/hash and laptop status");
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
  connectWiFi();
  startOta();
  doTap();
  Serial.println("Done. Press RESET to tap again.");
}

void loop() {
#if ENABLE_OTA
  ArduinoOTA.handle();
  delay(10);
#else
  delay(10000);
#endif
}
