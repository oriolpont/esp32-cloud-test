#pragma once

#include <WiFi.h>
#include <WiFiManager.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <Update.h>
#include <ArduinoJson.h>
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#ifndef FW_VERSION
#define FW_VERSION "0.0.0-dev"
#endif

// =========================================================================
// OVERRIDABLE CONFIG MACROS (define in firmware.ino before #include)
// =========================================================================
#ifndef OTA_AP_NAME
#define OTA_AP_NAME "ESP32-OTA-Setup"
#endif

#ifndef OTA_RESET_PIN
#define OTA_RESET_PIN 9  // Onboard BOOT button on ESP32-C3 and ESP32-C6 (-1 to disable)
#endif

#ifndef OTA_CHECK_INTERVAL_MS
#define OTA_CHECK_INTERVAL_MS 300000UL  // 5 minutes
#endif

#ifdef DEBUG_SERIAL
  #define OTA_SERIAL_INIT()  do { Serial.begin(115200); delay(1500); } while(0)
  #define OTA_SERIAL_FLUSH() Serial.flush()
  #define OTA_LOG(x)         Serial.println(x)
  #define OTA_LOGF(...)      Serial.printf(__VA_ARGS__)
#else
  #define OTA_SERIAL_INIT()  ((void)0)
  #define OTA_SERIAL_FLUSH() ((void)0)
  #define OTA_LOG(x)         ((void)0)
  #define OTA_LOGF(...)      ((void)0)
#endif

// =========================================================================
// BOARD NOTE (ESP32-C3 vs ESP32-C6):
// Identical C++ code for both chips. Only change --fqbn in build-ota.yml:
//   - ESP32-C3: esp32:esp32:esp32c3:CDCOnBoot=cdc
//   - ESP32-C6: esp32:esp32:esp32c6:CDCOnBoot=cdc
// =========================================================================

static const char* OTA_MANIFEST_URL = "https://github.com/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

static const char* OTA_PUBLIC_KEY_PRIMARY = R"EOF(
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEowvhwKeTBuW5poB3X+XOT5EJX5oj
zkT0rsTENH7MhezVNXwLPuPLeGzwbBTf1+kRXHSdNavAfWCy5VOg+6/M1w==
-----END PUBLIC KEY-----
)EOF";

static const char* OTA_PUBLIC_KEY_BACKUP = "";

static unsigned long _lastOtaCheck = 0;

static int _hexStringToBytes(const char* hex, uint8_t* bytes, size_t maxLen) {
  size_t len = strlen(hex);
  if (len % 2 != 0 || (len / 2) > maxLen) return -1;
  for (size_t i = 0; i < len / 2; i++) {
    unsigned int byteVal;
    if (sscanf(hex + 2 * i, "%2x", &byteVal) != 1) return -1;
    bytes[i] = (uint8_t)byteVal;
  }
  return len / 2;
}

static bool _verifyWithSingleKey(const char* pubKeyPem, const uint8_t* hash, const uint8_t* sigBytes, int sigLen) {
  if (!pubKeyPem || strlen(pubKeyPem) < 20) return false;

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ret = mbedtls_pk_parse_public_key(&pk, (const unsigned char*)pubKeyPem, strlen(pubKeyPem) + 1);
  if (ret != 0) {
    mbedtls_pk_free(&pk);
    return false;
  }

  ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sigBytes, sigLen);
  mbedtls_pk_free(&pk);
  return (ret == 0);
}

static bool _verifyOtaSignature(const uint8_t* hash, const char* sigHex) {
  uint8_t sigBytes[128];
  int sigLen = _hexStringToBytes(sigHex, sigBytes, sizeof(sigBytes));
  if (sigLen <= 0) {
    OTA_LOG("[OTA] Invalid signature hex format.");
    return false;
  }

  if (_verifyWithSingleKey(OTA_PUBLIC_KEY_PRIMARY, hash, sigBytes, sigLen)) {
    OTA_LOG("[OTA] Primary ECDSA signature verified!");
    return true;
  }

  if (_verifyWithSingleKey(OTA_PUBLIC_KEY_BACKUP, hash, sigBytes, sigLen)) {
    OTA_LOG("[OTA] Backup ECDSA signature verified!");
    return true;
  }

  OTA_LOG("[OTA] SIGNATURE VERIFICATION FAILED against all trusted keys!");
  return false;
}

static void _checkResetButton() {
#if OTA_RESET_PIN >= 0
  static unsigned long pressStart = 0;
  if (digitalRead(OTA_RESET_PIN) == LOW) {
    if (pressStart == 0) {
      pressStart = millis();
    } else if (millis() - pressStart >= 3000) {
      OTA_LOG("[WiFi] Reset button held for 3s -> wiping Wi-Fi & rebooting...");
      WiFiManager wm;
      wm.resetSettings();
      OTA_SERIAL_FLUSH();
      ESP.restart();
    }
  } else {
    pressStart = 0;
  }
#endif
}

static void checkAndApplyOTA() {
  if (WiFi.status() != WL_CONNECTED) return;

  WiFiClientSecure client;
  client.setInsecure();

  HTTPClient http;
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

  OTA_LOG("[OTA] Checking GitHub for updates...");
  if (!http.begin(client, OTA_MANIFEST_URL)) return;

  if (http.GET() != 200) {
    http.end();
    return;
  }

  String payload = http.getString();
  http.end();

  JsonDocument doc;
  if (deserializeJson(doc, payload)) return;

  const char* remoteVersion = doc["version"];
  const char* binUrl = doc["url"];
  const char* signatureHex = doc["signature"];

  if (!remoteVersion || !binUrl || !signatureHex) {
    OTA_LOG("[OTA] Missing version, url, or signature in manifest.");
    return;
  }

  if (String(remoteVersion) == String(FW_VERSION)) {
    OTA_LOGF("[OTA] Up to date (v%s).\n", FW_VERSION);
    return;
  }

  OTA_LOGF("[OTA] New version v%s found (current v%s)! Downloading...\n", remoteVersion, FW_VERSION);

  WiFiClientSecure binClient;
  binClient.setInsecure();

  HTTPClient binHttp;
  binHttp.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

  if (!binHttp.begin(binClient, binUrl) || binHttp.GET() != 200) {
    binHttp.end();
    return;
  }

  int contentLength = binHttp.getSize();
  if (contentLength <= 0 || !Update.begin(contentLength)) {
    OTA_LOG("[OTA] Not enough flash space.");
    binHttp.end();
    return;
  }

  mbedtls_sha256_context shaCtx;
  mbedtls_sha256_init(&shaCtx);
  mbedtls_sha256_starts(&shaCtx, 0);

  WiFiClient* stream = binHttp.getStreamPtr();
  uint8_t buff[1024];
  size_t totalWritten = 0;

  while (binHttp.connected() && totalWritten < (size_t)contentLength) {
    size_t avail = stream->available();
    if (avail) {
      size_t toRead = avail > sizeof(buff) ? sizeof(buff) : avail;
      size_t bytesRead = stream->readBytes(buff, toRead);
      mbedtls_sha256_update(&shaCtx, buff, bytesRead);
      if (Update.write(buff, bytesRead) != bytesRead) {
        OTA_LOG("[OTA] Flash write error.");
        Update.abort();
        mbedtls_sha256_free(&shaCtx);
        binHttp.end();
        return;
      }
      totalWritten += bytesRead;
    }
    yield();
  }

  uint8_t hash[32];
  mbedtls_sha256_finish(&shaCtx, hash);
  mbedtls_sha256_free(&shaCtx);
  binHttp.end();

  if (totalWritten != (size_t)contentLength) {
    OTA_LOG("[OTA] Incomplete download. Aborting.");
    Update.abort();
    return;
  }

  if (!_verifyOtaSignature(hash, signatureHex)) {
    OTA_LOG("[OTA] Untrusted firmware rejected! Aborting.");
    Update.abort();
    return;
  }

  if (Update.end() && Update.isFinished()) {
    OTA_LOG("[OTA] Update successful! Rebooting...");
    OTA_SERIAL_FLUSH();
    ESP.restart();
  } else {
    OTA_LOGF("[OTA] Update failed: #%d\n", Update.getError());
  }
}

inline void setupSecureOTA() {
  OTA_SERIAL_INIT();
  OTA_LOGF("\n--- Booted Firmware v%s ---\n", FW_VERSION);

#if OTA_RESET_PIN >= 0
  pinMode(OTA_RESET_PIN, INPUT_PULLUP);
#endif

  WiFiManager wm;
#ifndef DEBUG_SERIAL
  wm.setDebugOutput(false);
#endif
  wm.setConfigPortalTimeout(180);

  if (!wm.autoConnect(OTA_AP_NAME)) {
    OTA_LOG("[WiFi] Portal timeout -> rebooting to retry saved Wi-Fi...");
    OTA_SERIAL_FLUSH();
    ESP.restart();
  }

  OTA_LOGF("[WiFi] Connected! IP: %s\n", WiFi.localIP().toString().c_str());

  checkAndApplyOTA();
  _lastOtaCheck = millis();
}

inline void loopSecureOTA() {
  _checkResetButton();

  if (WiFi.status() != WL_CONNECTED) {
    static unsigned long lastReconnect = 0;
    if (millis() - lastReconnect > 15000) {
      lastReconnect = millis();
      WiFi.reconnect();
    }
    return;
  }

  if (millis() - _lastOtaCheck >= OTA_CHECK_INTERVAL_MS) {
    _lastOtaCheck = millis();
    checkAndApplyOTA();
  }
}
