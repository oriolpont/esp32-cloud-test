#pragma once

#include <WiFi.h>

#ifndef DEBUG_SERIAL
#define WM_NODEBUG  // Strips WiFiManager's internal debug strings at compile time
#endif
#include <WiFiManager.h>

#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <Update.h>
#include <vector>
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#ifdef OTA_VERIFY_TLS
  #include <time.h>
  #include <esp_sntp.h>
  // Mozilla Root CA bundle symbols already compiled inside the esp32:esp32 Arduino core
  extern const uint8_t rootca_crt_bundle_start[] asm("_binary_x509_crt_bundle_start");
  extern const uint8_t rootca_crt_bundle_end[]   asm("_binary_x509_crt_bundle_end");
  static volatile bool _ntpSynced = false;
#endif

// Injected automatically by GitHub Actions (-DFW_VERSION="1.0.6"); fallback for local USB tests
#ifndef FW_VERSION
#define FW_VERSION "0.0.0-dev"
#endif

// =========================================================================
// HARDWARE & BOARD ASSUMPTIONS:
// - Designed for standard ESP32-C3, ESP32-C6, and ESP32-S3 dev boards
//   (e.g. SuperMini, DevKitM/C), which include the onboard BOOT button.
// - Identical C++ code across C3, C6, and S3; only switch --fqbn in build-ota.yml:
//     ESP32-C3: esp32:esp32:esp32c3:CDCOnBoot=cdc,PartitionScheme=min_spiffs
//     ESP32-C6: esp32:esp32:esp32c6:CDCOnBoot=cdc,PartitionScheme=min_spiffs
//     ESP32-S3: esp32:esp32:esp32s3:CDCOnBoot=cdc,PartitionScheme=min_spiffs
// - Cryptographic protocol: ECDSA with NIST P-256 curve, SHA-256 digest,
//   ASN.1 DER signature encoding, and PEM SubjectPublicKeyInfo public key.
// =========================================================================

// =========================================================================
// PUBLIC KEY GUARD:
// Paste your PEM public key into OTA_PUBLIC_KEY_PRIMARY in firmware.ino
// and #define OTA_PUBKEY_SET before #include "SecureOTA.h".
// =========================================================================
#ifndef OTA_PUBKEY_SET
  #error "OTA public key not set! Paste your PEM public key into OTA_PUBLIC_KEY_PRIMARY and #define OTA_PUBKEY_SET before #include \"SecureOTA.h\"."
#endif

// =========================================================================
// OVERRIDABLE CONFIG MACROS (define in firmware.ino BEFORE #include)
// =========================================================================
// #define DEBUG_SERIAL              // Enable USB Serial logging (zero overhead when omitted)
// #define OTA_DISABLE_LOCAL_UPDATE  // Disable ECDSA-verified /update page in AP portal
// #define OTA_VERIFY_TLS            // Enable NTP clock sync + Mozilla Root CA TLS verification (~60 KB flash)
// #define OTA_MANIFEST_URL "..."    // Auto-injected by GitHub Actions; define manually for initial USB flash

#ifndef OTA_AP_NAME
#define OTA_AP_NAME "ESP32-OTA-Setup"
#endif

#ifndef OTA_AP_PASSWORD
#define OTA_AP_PASSWORD nullptr  // Auto-injected if OTA_AP_PASSWORD GitHub Secret is set (8+ chars), else open AP
#endif

#ifndef OTA_RESET_PIN
#define OTA_RESET_PIN 9  // Onboard BOOT button on standard C3/C6 dev boards (GPIO 0 on S3; -1 to disable)
#endif

#ifndef OTA_CHECK_INTERVAL_MS
#define OTA_CHECK_INTERVAL_MS 300000UL  // Check GitHub every 5 minutes (avoids rate limits & CPU churn)
#endif

#ifndef OTA_PORTAL_TIMEOUT_S
#define OTA_PORTAL_TIMEOUT_S 180  // Wait 3 mins in setup AP before rebooting to retry saved Wi-Fi
#endif

#ifndef OTA_WIFI_RECONNECT_MS
#define OTA_WIFI_RECONNECT_MS 15000UL  // Wait 15s between reconnect attempts so DHCP handshake can finish
#endif

#ifndef OTA_DOWNLOAD_TIMEOUT_MS
#define OTA_DOWNLOAD_TIMEOUT_MS 15000UL  // Network inactivity & socket close timeout in ms
#endif

#ifndef OTA_MAX_MANIFEST_BYTES
#define OTA_MAX_MANIFEST_BYTES 2048  // Cap manifest at 2 KB to prevent heap exhaustion on bad responses
#endif

// =========================================================================
// SERIAL LOGGING MACROS:
// When DEBUG_SERIAL is omitted, every Serial call compiles to ((void)0),
// saving flash space, RAM, and boot time on headless home devices.
// =========================================================================
#ifdef DEBUG_SERIAL
  #define OTA_SERIAL_INIT()  Serial.begin(115200)
  #define OTA_SERIAL_FLUSH() Serial.flush()  // Wait for TX FIFO to drain before ESP.restart()
  #define OTA_LOG(x)         Serial.println(x)
  #define OTA_LOGF(...)      Serial.printf(__VA_ARGS__)
#else
  #define OTA_SERIAL_INIT()  ((void)0)
  #define OTA_SERIAL_FLUSH() ((void)0)
  #define OTA_LOG(x)         ((void)0)
  #define OTA_LOGF(...)      ((void)0)
#endif

// Optional callbacks triggered when OTA flash begins and finishes/aborts
static void (*onOTAStart)() = nullptr;
static void (*onOTAEnd)(bool success) = nullptr;

static unsigned long _lastOtaCheck = 0;

// Cross-core spinlock guard ensuring single-threaded OTA execution on single- and dual-core ESP32s (S3)
static portMUX_TYPE _otaMux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool _otaBusy = false;

static bool _tryClaimOta() {
  bool claimed = false;
  portENTER_CRITICAL(&_otaMux);
  if (!_otaBusy && !Update.isRunning()) {
    _otaBusy = true;
    claimed = true;
  }
  portEXIT_CRITICAL(&_otaMux);
  return claimed;
}

static void _releaseOta() {
  portENTER_CRITICAL(&_otaMux);
  _otaBusy = false;
  portEXIT_CRITICAL(&_otaMux);
}

// Strict single-character hex decoder (rejects malformed strings like "1G" that sscanf accepts)
static int _hexCharToVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Accepts const String& by reference (pointer-sized, zero copy) and indexes hex[i] natively
static int _hexStringToBytes(const String& hex, uint8_t* bytes, size_t maxLen) {
  size_t len = hex.length();
  if (len == 0 || (len % 2) != 0 || (len / 2) > maxLen) return -1;

  for (size_t i = 0; i < len / 2; i++) {
    int hi = _hexCharToVal(hex[2 * i]);
    int lo = _hexCharToVal(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return -1;
    bytes[i] = (uint8_t)((hi << 4) | lo);
  }
  return (int)(len / 2);
}

// Verifies a 32-byte SHA-256 hash against a PEM public key using mbedTLS
static bool _verifyWithSingleKey(const char* pubKeyPem, const uint8_t* hash, const uint8_t* sigBytes, int sigLen) {
  if (!pubKeyPem || strlen(pubKeyPem) < 20) return false;

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ret = mbedtls_pk_parse_public_key(&pk, (const unsigned char*)pubKeyPem, strlen(pubKeyPem) + 1);
  if (ret != 0) {
    mbedtls_pk_free(&pk);
    return false;
  }

  // Expects ASN.1 DER encoded ECDSA signature (standard output of `openssl dgst -sha256 -sign`)
  ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sigBytes, sigLen);
  mbedtls_pk_free(&pk);
  return (ret == 0);
}

static bool _verifyOtaSignature(const uint8_t* hash, const String& sigHex) {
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

// Polls the BOOT button during normal runtime; holding for 3s wipes saved Wi-Fi and opens setup AP.
// Note: Do not hold the strapping pin before power-on, as that traps the chip in the ROM bootloader.
static void _checkResetButton() {
#if OTA_RESET_PIN >= 0
  static bool isPressing = false;
  static unsigned long pressStart = 0;

  if (digitalRead(OTA_RESET_PIN) == LOW) {
    if (!isPressing) {
      isPressing = true;
      pressStart = millis();
    } else if (millis() - pressStart >= 3000) {
      OTA_LOG("[WiFi] Reset button held for 3s -> wiping Wi-Fi & rebooting...");
      WiFiManager wm;
      wm.resetSettings();  // Synchronous NVS write; safe to reboot immediately after
      OTA_SERIAL_FLUSH();
      ESP.restart();
    }
  } else {
    isPressing = false;
  }
#endif
}

#ifndef OTA_DISABLE_LOCAL_UPDATE
// Replaces WiFiManager's built-in unsigned /update endpoint with an ECDSA-verified uploader.
// Signature verification runs in the HTTP_POST completion handler after the entire multipart
// request has been parsed, avoiding any form-field ordering ambiguity across browsers.
static void _registerSignedLocalUpdate(WiFiManager& wm) {
  static mbedtls_sha256_context localShaCtx;
  static uint8_t localShaHash[32];
  static bool localHashReady = false;
  static bool localSlotClaimed = false;

  wm.server->on("/update", HTTP_GET, [&wm]() {
    String html =
      "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
      "<title>Signed OTA Update</title></head><body style='font-family:sans-serif;max-width:420px;margin:2em auto'>"
      "<h2>Signed Firmware Update</h2>"
      "<p style='font-size:0.9em;color:#555'>Note: Captive portal browsers on phones often block file uploads. "
      "If the file picker does not open, visit <b>http://" + WiFi.softAPIP().toString() + "/update</b> in a regular browser.</p>"
      "<form method='POST' action='/update' enctype='multipart/form-data'>"
      "<p><label>ECDSA Signature (hex from firmware.txt):<br>"
      "<input type='text' name='sig' maxlength='256' required style='width:100%;padding:6px'></label></p>"
      "<p><label>Firmware Binary (.bin):<br>"
      "<input type='file' name='firmware' accept='.bin' required></label></p>"
      "<p><button type='submit' style='padding:8px 16px'>Verify &amp; Flash</button></p>"
      "</form></body></html>";
    wm.server->send(200, "text/html", html);
  });

  wm.server->on("/update", HTTP_POST,
    [&wm]() {
      String sig = wm.server->arg("sig");
      sig.trim();

      if (localSlotClaimed && localHashReady && Update.isRunning() &&
          sig.length() > 0 && sig.length() <= 256 &&
          _verifyOtaSignature(localShaHash, sig) &&
          Update.end(true) && Update.isFinished()) {
        if (onOTAEnd) onOTAEnd(true);
        wm.server->sendHeader("Connection", "close");
        wm.server->send(200, "text/plain", "Signed OTA update successful! Rebooting...");

        // Wait for peer to acknowledge HTTP 200 and close TCP connection (bounded by OTA_DOWNLOAD_TIMEOUT_MS)
        WiFiClient client = wm.server->client();
        unsigned long start = millis();
        while (client.connected() && (millis() - start < OTA_DOWNLOAD_TIMEOUT_MS)) {
          yield();
        }
        client.stop();

        OTA_LOG("[Local OTA] Update successful! Rebooting...");
        OTA_SERIAL_FLUSH();
        ESP.restart();
      } else {
        bool wasRunning = Update.isRunning();
        Update.abort();
        if (wasRunning && onOTAEnd) onOTAEnd(false);
        wm.server->sendHeader("Connection", "close");
        wm.server->send(403, "text/plain", "OTA rejected: invalid signature, busy, or flash error.");
        OTA_LOG("[Local OTA] Update rejected!");
      }
      localHashReady = false;
      if (localSlotClaimed) {
        localSlotClaimed = false;
        _releaseOta();
      }
    },
    [&wm]() {
      HTTPUpload& upload = wm.server->upload();
      if (upload.status == UPLOAD_FILE_START) {
        if (!_tryClaimOta()) {
          OTA_LOG("[Local OTA] Another OTA operation is already in progress.");
          return;
        }
        localSlotClaimed = true;
        localHashReady = false;
        OTA_LOGF("[Local OTA] Receiving: %s\n", upload.filename.c_str());
        if (!Update.begin(UPDATE_SIZE_UNKNOWN)) {
          OTA_LOG("[Local OTA] Not enough flash space.");
          localSlotClaimed = false;
          _releaseOta();
          return;
        }
        if (onOTAStart) onOTAStart();
        mbedtls_sha256_init(&localShaCtx);
        mbedtls_sha256_starts(&localShaCtx, 0);
      } else if (upload.status == UPLOAD_FILE_WRITE) {
        if (localSlotClaimed && Update.isRunning()) {
          mbedtls_sha256_update(&localShaCtx, upload.buf, upload.currentSize);
          if (Update.write(upload.buf, upload.currentSize) != upload.currentSize) {
            OTA_LOG("[Local OTA] Flash write error.");
            Update.abort();
            if (onOTAEnd) onOTAEnd(false);
          }
        }
      } else if (upload.status == UPLOAD_FILE_END) {
        if (localSlotClaimed) {
          if (Update.isRunning()) {
            mbedtls_sha256_finish(&localShaCtx, localShaHash);
            localHashReady = true;
          }
          mbedtls_sha256_free(&localShaCtx);
        }
      } else if (upload.status == UPLOAD_FILE_ABORTED) {
        if (localSlotClaimed) {
          bool wasRunning = Update.isRunning();
          Update.abort();
          if (wasRunning && onOTAEnd) onOTAEnd(false);
          mbedtls_sha256_free(&localShaCtx);
          localHashReady = false;
          localSlotClaimed = false;
          _releaseOta();
        }
      }
    }
  );
}
#endif

#ifdef OTA_MANIFEST_URL
// Configures TLS either with full Mozilla Root CA bundle (once SNTP syncs UTC time)
// or transport-only encryption (default, relies on ECDSA signature + WAN IP check).
static bool _configureTlsClient(WiFiClientSecure& client) {
#ifdef OTA_VERIFY_TLS
  if (!_ntpSynced) return false;
  client.setCACertBundle(rootca_crt_bundle_start, rootca_crt_bundle_end - rootca_crt_bundle_start);
  return true;
#else
  client.setInsecure();
  return true;
#endif
}

// Returns true ONLY if ip is a routable public WAN IPv4 address (blocks IPv6, RFC1918, loopback, link-local, CGNAT, multicast)
static bool _isPublicWanIP(const IPAddress& ip) {
  if (ip.type() != IPv4) return false;
  uint8_t b0 = ip[0], b1 = ip[1];
  if (b0 == 0) return false;                              // 0.0.0.0/8 (current network)
  if (b0 == 10) return false;                             // 10.0.0.0/8 (RFC1918 private)
  if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return false; // 100.64.0.0/10 (Carrier-grade NAT)
  if (b0 == 127) return false;                            // 127.0.0.0/8 (loopback)
  if (b0 == 169 && b1 == 254) return false;               // 169.254.0.0/16 (link-local)
  if (b0 == 172 && (b1 >= 16 && b1 <= 31)) return false;  // 172.16.0.0/12 (RFC1918 private)
  if (b0 == 192 && b1 == 168) return false;               // 192.168.0.0/16 (RFC1918 private)
  if (b0 >= 224) return false;                            // 224.0.0.0/4+ (multicast & reserved)
  return true;
}

// Extracts hostname from an https:// URL, resolves DNS, and verifies it points to a public WAN IP
static bool _isWanUrl(const String& url) {
  if (!url.startsWith("https://")) return false;
  int hostStart = 8; // strlen("https://")
  int slashIdx = url.indexOf('/', hostStart);
  int colonIdx = url.indexOf(':', hostStart);
  int hostEnd = url.length();
  if (slashIdx > 0 && slashIdx < hostEnd) hostEnd = slashIdx;
  if (colonIdx > 0 && colonIdx < hostEnd) hostEnd = colonIdx;

  String host = url.substring(hostStart, hostEnd);
  if (host.length() == 0) return false;

  IPAddress resolvedIp;
  if (!WiFi.hostByName(host.c_str(), resolvedIp)) {
    OTA_LOGF("[OTA] DNS resolution failed for %s\n", host.c_str());
    return false;
  }

  if (!_isPublicWanIP(resolvedIp)) {
    OTA_LOGF("[OTA] Blocked non-WAN target %s (%s)!\n", host.c_str(), resolvedIp.toString().c_str());
    return false;
  }
  return true;
}

// Performs an HTTPS GET while manually following up to 4 redirects and verifying every hop resolves to WAN
static int _wanGet(WiFiClientSecure& client, HTTPClient& http, const String& initialUrl) {
  String currentUrl = initialUrl;
  const char* headerKeys[] = {"Location"};

  for (int hop = 0; hop < 5; hop++) {
    if (!_isWanUrl(currentUrl)) return -1;

    // Reset SSL context cleanly between redirect hops so CA bundle state is preserved
    client = WiFiClientSecure();
    if (!_configureTlsClient(client)) return -1;

    http.collectHeaders(headerKeys, 1);
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    http.setTimeout(OTA_DOWNLOAD_TIMEOUT_MS);
    http.setUserAgent("ESP32-SecureOTA/" FW_VERSION);

    if (!http.begin(client, currentUrl)) return -1;

    int code = http.GET();
    if (code < 0) {
#ifdef DEBUG_SERIAL
      char errBuf[128];
      int tlsErr = client.lastError(errBuf, sizeof(errBuf));
      Serial.printf("[OTA] TLS/HTTP error on %s -> HTTP=%d, mbedTLS=-0x%04x (%s)\n",
                    currentUrl.c_str(), code, -tlsErr, errBuf);
#endif
    } else if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
      String nextUrl = http.header("Location");
      http.end();
      if (nextUrl.length() == 0) return -1;
      currentUrl = nextUrl;
      continue;
    }
    return code; // Caller handles 200 (and calls http.end() when finished reading stream)
  }

  OTA_LOG("[OTA] Too many redirects.");
  return -1;
}

// Extracts the value for "key=" from a newline-delimited key=value manifest
static String _getManifestValue(const String& payload, const char* key) {
  String prefix = String(key) + "=";
  int start = 0;
  while (start < (int)payload.length()) {
    int end = payload.indexOf('\n', start);
    if (end < 0) end = payload.length();
    String line = payload.substring(start, end);
    line.trim();
    if (line.startsWith(prefix)) {
      return line.substring(prefix.length());
    }
    start = end + 1;
  }
  return "";
}

static void checkAndApplyOTA() {
  if (WiFi.status() != WL_CONNECTED) return;
  if (!_tryClaimOta()) {
    OTA_LOG("[OTA] Another OTA operation is already in progress.");
    return;
  }

  WiFiClientSecure client;
  HTTPClient http;
  OTA_LOG("[OTA] Checking GitHub for updates...");

  int status = _wanGet(client, http, OTA_MANIFEST_URL);
  if (status != 200) {
    OTA_LOGF("[OTA] Manifest check failed (code %d: %s)\n", status, http.errorToString(status).c_str());
    http.end();
    _releaseOta();
    return;
  }

  // Require a valid Content-Length within bounds so chunked/huge responses cannot exhaust RAM
  int manifestLen = http.getSize();
  if (manifestLen <= 0 || manifestLen > OTA_MAX_MANIFEST_BYTES) {
    OTA_LOG("[OTA] Invalid manifest size, aborting.");
    http.end();
    _releaseOta();
    return;
  }

  String payload = http.getString();
  http.end();

  if (payload.length() > OTA_MAX_MANIFEST_BYTES) {
    _releaseOta();
    return;
  }

  String remoteVersion = _getManifestValue(payload, "version");
  String binUrl        = _getManifestValue(payload, "url");
  String signatureHex  = _getManifestValue(payload, "signature");

  if (remoteVersion.length() == 0 || binUrl.length() == 0 || signatureHex.length() == 0) {
    OTA_LOG("[OTA] Missing version, url, or signature in manifest.");
    _releaseOta();
    return;
  }

  // Allows both upgrades and intentional rollbacks whenever the latest GitHub tag differs
  if (remoteVersion == FW_VERSION) {
    OTA_LOGF("[OTA] Up to date (v%s).\n", FW_VERSION);
    _releaseOta();
    return;
  }

  OTA_LOGF("[OTA] New version v%s found (current v%s)! Downloading...\n", remoteVersion.c_str(), FW_VERSION);

  WiFiClientSecure binClient;
  HTTPClient binHttp;
  int binStatus = _wanGet(binClient, binHttp, binUrl);
  if (binStatus != 200) {
    OTA_LOGF("[OTA] Binary download failed (code %d: %s)\n", binStatus, binHttp.errorToString(binStatus).c_str());
    binHttp.end();
    _releaseOta();
    return;
  }

  // Require a valid Content-Length so we know exact flash allocation size upfront
  int contentLength = binHttp.getSize();
  if (contentLength <= 0 || !Update.begin(contentLength)) {
    OTA_LOG("[OTA] Invalid size or not enough flash space.");
    binHttp.end();
    _releaseOta();
    return;
  }

  // Invoke shutdown hook only after download is connected and Update.begin() has succeeded
  if (onOTAStart) {
    onOTAStart();
  }

  // Stream download into the inactive OTA partition while computing SHA-256 in a single pass
  mbedtls_sha256_context shaCtx;
  mbedtls_sha256_init(&shaCtx);
  mbedtls_sha256_starts(&shaCtx, 0);

  WiFiClient* stream = binHttp.getStreamPtr();
  uint8_t buff[1024];
  size_t totalWritten = 0;
  unsigned long lastDataTime = millis();

  while (binHttp.connected() && totalWritten < (size_t)contentLength) {
    size_t avail = stream->available();
    if (avail) {
      // Clamp read size so we never read beyond the declared Content-Length
      size_t remaining = (size_t)contentLength - totalWritten;
      size_t toRead = avail > sizeof(buff) ? sizeof(buff) : avail;
      if (toRead > remaining) toRead = remaining;

      size_t bytesRead = stream->readBytes(buff, toRead);
      if (bytesRead > 0) {
        lastDataTime = millis();
        mbedtls_sha256_update(&shaCtx, buff, bytesRead);
        if (Update.write(buff, bytesRead) != bytesRead) {
          OTA_LOG("[OTA] Flash write error.");
          Update.abort();
          if (onOTAEnd) onOTAEnd(false);
          mbedtls_sha256_free(&shaCtx);
          binHttp.end();
          _releaseOta();
          return;
        }
        totalWritten += bytesRead;
      }
    } else if (millis() - lastDataTime > OTA_DOWNLOAD_TIMEOUT_MS) {
      OTA_LOG("[OTA] Download stalled (timeout). Aborting.");
      Update.abort();
      if (onOTAEnd) onOTAEnd(false);
      mbedtls_sha256_free(&shaCtx);
      binHttp.end();
      _releaseOta();
      return;
    }
    // Unconditional yield keeps FreeRTOS Wi-Fi/TCP tasks and Task Watchdog fed during bursts
    yield();
  }

  uint8_t hash[32];
  mbedtls_sha256_finish(&shaCtx, hash);
  mbedtls_sha256_free(&shaCtx);
  binHttp.end();

  if (totalWritten != (size_t)contentLength) {
    OTA_LOG("[OTA] Incomplete download. Aborting.");
    Update.abort();
    if (onOTAEnd) onOTAEnd(false);
    _releaseOta();
    return;
  }

  // Verify ECDSA signature BEFORE calling Update.end() so unverified code is never activated
  if (!_verifyOtaSignature(hash, signatureHex)) {
    OTA_LOG("[OTA] Untrusted firmware rejected! Aborting.");
    Update.abort();
    if (onOTAEnd) onOTAEnd(false);
    _releaseOta();
    return;
  }

  if (Update.end() && Update.isFinished()) {
    OTA_LOG("[OTA] Update successful! Rebooting...");
    if (onOTAEnd) onOTAEnd(true);
    OTA_SERIAL_FLUSH();
    ESP.restart();
  } else {
    OTA_LOGF("[OTA] Update failed: #%d\n", Update.getError());
    if (onOTAEnd) onOTAEnd(false);
    _releaseOta();
  }
}

// Allows the main sketch to trigger an immediate out-of-schedule update check (e.g. via MQTT/button)
inline void forceOtaCheck() {
  _lastOtaCheck = millis();
  checkAndApplyOTA();
}
#endif

inline void setupSecureOTA() {
  OTA_SERIAL_INIT();
  OTA_LOGF("\n--- Booted Firmware v%s ---\n", FW_VERSION);

#if OTA_RESET_PIN >= 0
  pinMode(OTA_RESET_PIN, INPUT_PULLUP);
#endif

  // Scope WiFiManager so its WebServer/DNSServer buffers are freed before TLS handshakes
  {
    WiFiManager wm;

#ifndef OTA_DISABLE_LOCAL_UPDATE
    std::vector<const char*> menu = {"wifi", "info", "update", "exit"};
    wm.setMenu(menu);
    wm.setWebServerCallback([&wm]() { _registerSignedLocalUpdate(wm); });
#else
    // Strip WiFiManager's built-in unsigned /update endpoint from the captive portal
    std::vector<const char*> menu = {"wifi", "info", "exit"};
    wm.setMenu(menu);
#endif

    wm.setConfigPortalTimeout(OTA_PORTAL_TIMEOUT_S);

    if (!wm.autoConnect(OTA_AP_NAME, OTA_AP_PASSWORD)) {
      OTA_LOG("[WiFi] Portal timeout -> rebooting to retry saved Wi-Fi...");
      OTA_SERIAL_FLUSH();
      ESP.restart();
    }
  }

#ifdef OTA_MANIFEST_URL
  #ifdef OTA_VERIFY_TLS
    // Triggered asynchronously by LwIP SNTP the instant UTC time is acquired
    sntp_set_time_sync_notification_cb([](struct timeval* tv) {
      _ntpSynced = true;
    });
    configTime(0, 0, "pool.ntp.org", "time.nist.gov");
    // Schedule an immediate OTA check in loopSecureOTA() as soon as _ntpSynced flips true
    _lastOtaCheck = millis() - OTA_CHECK_INTERVAL_MS;
  #else
    forceOtaCheck();
  #endif
#else
  OTA_LOG("[OTA] OTA_MANIFEST_URL not defined -> remote GitHub OTA disabled.");
#endif
}

inline void loopSecureOTA() {
  _checkResetButton();

  // Non-blocking Wi-Fi auto-recovery if the home router drops temporarily
  if (WiFi.status() != WL_CONNECTED) {
    static unsigned long lastReconnect = 0;
    if (millis() - lastReconnect > OTA_WIFI_RECONNECT_MS) {
      lastReconnect = millis();
      WiFi.reconnect();
    }
    return;
  }

#ifdef OTA_MANIFEST_URL
  #ifdef OTA_VERIFY_TLS
    if (!_ntpSynced) return;
  #endif
  if (millis() - _lastOtaCheck >= OTA_CHECK_INTERVAL_MS) {
    forceOtaCheck();
  }
#endif
}
