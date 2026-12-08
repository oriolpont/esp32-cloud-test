#include <WiFi.h>
#include <WiFiManager.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <Update.h>
#include <ArduinoJson.h>
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#define LED_PIN 8  // ESP32-C3 SuperMini onboard blue LED (active LOW)

#ifndef FW_VERSION
#define FW_VERSION "0.0.0-dev"
#endif

// Paste your own ota_public.pem contents inside R"EOF(...)EOF"
const char* PUBLIC_KEY = R"EOF(
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEowvhwKeTBuW5poB3X+XOT5EJX5oj
zkT0rsTENH7MhezVNXwLPuPLeGzwbBTf1+kRXHSdNavAfWCy5VOg+6/M1w==
-----END PUBLIC KEY-----
)EOF";

const char* manifest_url = "https://github.com/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

int hexStringToBytes(const char* hex, uint8_t* bytes, size_t maxLen) {
  size_t len = strlen(hex);
  if (len % 2 != 0 || (len / 2) > maxLen) return -1;
  for (size_t i = 0; i < len / 2; i++) {
    unsigned int byteVal;
    if (sscanf(hex + 2 * i, "%2x", &byteVal) != 1) return -1;
    bytes[i] = (uint8_t)byteVal;
  }
  return len / 2;
}

bool verifySignature(const uint8_t* hash, const char* sigHex) {
  uint8_t sigBytes[128];
  int sigLen = hexStringToBytes(sigHex, sigBytes, sizeof(sigBytes));
  if (sigLen <= 0) {
    Serial.println("Invalid signature hex format.");
    return false;
  }

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ret = mbedtls_pk_parse_public_key(&pk, (const unsigned char*)PUBLIC_KEY, strlen(PUBLIC_KEY) + 1);
  if (ret != 0) {
    Serial.printf("Failed to parse public key: -0x%04x\n", -ret);
    mbedtls_pk_free(&pk);
    return false;
  }

  ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sigBytes, sigLen);
  mbedtls_pk_free(&pk);

  if (ret != 0) {
    Serial.printf("SIGNATURE VERIFICATION FAILED! (-0x%04x)\n", -ret);
    return false;
  }

  Serial.println("ECDSA signature verified successfully!");
  return true;
}

void checkAndApplyOTA() {
  WiFiClientSecure client;
  client.setInsecure();

  HTTPClient http;
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

  Serial.println("Checking GitHub for updates...");
  if (!http.begin(client, manifest_url)) return;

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
    Serial.println("Missing version, url, or signature in firmware.json");
    return;
  }

  if (String(remoteVersion) == String(FW_VERSION)) {
    Serial.printf("Already up to date (v%s).\n", FW_VERSION);
    return;
  }

  Serial.printf("New version v%s found! Downloading & verifying...\n", remoteVersion);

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
    Serial.println("Not enough flash space for OTA.");
    binHttp.end();
    return;
  }

  // Stream download into flash while computing SHA-256 hash simultaneously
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
        Serial.println("Flash write error.");
        Update.abort();
        mbedtls_sha256_free(&shaCtx);
        binHttp.end();
        return;
      }
      totalWritten += bytesRead;
    }
    delay(1);
  }

  uint8_t hash[32];
  mbedtls_sha256_finish(&shaCtx, hash);
  mbedtls_sha256_free(&shaCtx);
  binHttp.end();

  if (totalWritten != (size_t)contentLength) {
    Serial.println("Incomplete download. Aborting OTA.");
    Update.abort();
    return;
  }

  // Verify ECDSA signature BEFORE committing the new firmware!
  if (!verifySignature(hash, signatureHex)) {
    Serial.println("Untrusted firmware rejected! Aborting OTA.");
    Update.abort();
    return;
  }

  if (Update.end() && Update.isFinished()) {
    Serial.println("Signed OTA update successful! Rebooting...");
    delay(1000);
    ESP.restart();
  } else {
    Serial.printf("Update.end() failed: #%d\n", Update.getError());
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, HIGH);
  delay(3000);

  Serial.printf("\n--- Booted Signed ESP32-C3 SuperMini v%s ---\n", FW_VERSION);

  WiFiManager wm;
  if (!wm.autoConnect("ESP32-OTA-Setup")) {
    delay(3000);
    ESP.restart();
  }

  Serial.print("WiFi connected! IP: ");
  Serial.println(WiFi.localIP());
}

void loop() {
  digitalWrite(LED_PIN, LOW);
  delay(200);
  digitalWrite(LED_PIN, HIGH);

  checkAndApplyOTA();
  delay(30000);
}
