# ESP32 Secure Cloud OTA Template

A minimal, single-header (`SecureOTA.h`) template for **ESP32-C3** and **ESP32-C6** dev boards that compiles, signs, and distributes Over-The-Air firmware updates via **GitHub Actions** and **GitHub Releases**.

## Features
* **Zero-Secret Repo:** Wi-Fi credentials are provisioned on-device via `WiFiManager` captive portal (hold `BOOT` / `GPIO 9` for 3s to reset).
* **Cryptographic Authenticity:** Binaries are SHA-256 hashed and signed with **ECDSA P-256** (`OTA_PRIVATE_KEY` in GitHub Secrets) and verified on-device via `mbedTLS` before flashing.
* **Zero-Config Builds:** Tagging a release (`v*`) automatically injects `FW_VERSION` and `OTA_MANIFEST_URL` at compile time.
* **C3 & C6 Ready:** Switch targets in `.github/workflows/build-ota.yml` by toggling the `--fqbn` flag (`esp32c3` / `esp32c6`).

## Usage
1. Generate an ECDSA P-256 key pair:
   ```bash
   openssl ecparam -name prime256v1 -genkey -noout -out ota_private.pem
   openssl ec -in ota_private.pem -pubout -out ota_public.pem
   ```
2. Configure your keys:
   * Add `ota_private.pem` to **Settings > Secrets and variables > Actions** as `OTA_PRIVATE_KEY`.
   * Paste `ota_public.pem` into `OTA_PUBLIC_KEY_PRIMARY` in `firmware/firmware.ino` and uncomment `#define OTA_PUBKEY_SET` (compilation fails with `#error` until set).
3. Publish a GitHub Release tagged `v1.0.0`, flash the initial `.bin` once over USB (with **USB CDC On Boot: Enabled** and **Partition Scheme: Minimal SPIFFS (1.9MB APP with OTA/190KB SPIFFS)**), and push future updates purely via GitHub Releases.

## Configuration Macros

Define any of these in `firmware.ino` **before** `#include "SecureOTA.h"` to override defaults:

| Macro | Default | Description |
| :--- | :--- | :--- |
| `OTA_PUBKEY_SET` | *undefined* | **Required.** Confirms `OTA_PUBLIC_KEY_PRIMARY` has been populated with a real PEM key; prevents accidental dummy builds. |
| `DEBUG_SERIAL` | *undefined* | Enables USB Serial logging (`115200` baud). When omitted, all `Serial` calls compile out completely. |
| `OTA_DISABLE_LOCAL_UPDATE` | *undefined* | Does not enable an ECDSA-verified `/update` upload page inside the WiFiManager captive portal for offline updates. WifiManager's own unverified `/update` is always disabled either way. |
| `OTA_AP_NAME` | `"ESP32-OTA-Setup"` | SSID of the fallback Wi-Fi provisioning hotspot. |
| `OTA_AP_PASSWORD` | `nullptr` | Optional WPA2 password (8+ chars) for the setup hotspot (`nullptr` = open AP). |
| `OTA_RESET_PIN` | `9` | GPIO pin for the 3-second Wi-Fi wipe button (`GPIO 9` = `BOOT` on C3/C6 dev boards; `-1` to disable). |
| `OTA_CHECK_INTERVAL_MS` | `300000UL` | Interval in milliseconds between GitHub update checks (default: 5 minutes). |
| `OTA_PORTAL_TIMEOUT_S` | `180` | Captive portal timeout in seconds before rebooting to retry saved Wi-Fi (default: 3 minutes). |
| `OTA_WIFI_RECONNECT_MS` | `15000UL` | Minimum interval in milliseconds between Wi-Fi reconnect attempts if connection drops. |
| `OTA_DOWNLOAD_TIMEOUT_MS` | `15000UL` | Inactivity timeout in milliseconds before aborting a stalled firmware download. |
| `OTA_MAX_MANIFEST_BYTES` | `2048` | Maximum allowed `firmware.json` size in bytes. |
| `OTA_MANIFEST_URL` | *undefined* | Manifest URL for remote GitHub OTA (auto-injected by GitHub Actions; define in `firmware.ino` for initial USB flashes, or omit to disable remote OTA). |
| `OTA_VERIFY_TLS` | *undefined* | Enables NTP time sync and Mozilla Root CA bundle TLS verification (~60 KB flash). Omit for field/tethered devices that must work without NTP. |

## Key rotation

Generate and set an optional backup public key for key rotation `OTA_PUBLIC_KEY_BACKUP` in `firmware/firmware.ino` (defaults to empty string if omitted).
Key rotation procedure:
  1. Define OTA_PUBLIC_KEY_BACKUP with the new public key (keep old key in PRIMARY).
  2. Publish a transitional release signed with the OLD private key.
  3. Once devices update, swap OTA_PRIVATE_KEY in GitHub Secrets to the new private key.
  4. In a follow-up release, promote the new key to OTA_PUBLIC_KEY_PRIMARY and remove BACKUP so the retired key is no longer trusted.

## OTA callback

The OTA procedure is synchronous; it yields to the scheduler, but it will block the main app loop while it runs. The callback hook `onOTAStart` can be used for, e.g., cleaning up before the upgrade-reboot. See the following `firmware.ino` example.

```
// Optional overrides before #include "SecureOTA.h"
// #define DEBUG_SERIAL

#include "SecureOTA.h"

#define RELAY_PIN 4
#define STATUS_LED 8

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, LOW);
  pinMode(STATUS_LED, OUTPUT);
  digitalWrite(STATUS_LED, HIGH);

  // Register the hook BEFORE setupSecureOTA() so boot-time updates trigger it too
  onOTAStart = []() {
    // Safe-shutdown function called automatically right after Update.begin() succeeds
    digitalWrite(RELAY_PIN, LOW);   // Turn off heater/motor so it isn't stuck ON during reboot
    digitalWrite(STATUS_LED, LOW);  // Turn on LED solid to indicate firmware flash in progress
  };

  setupSecureOTA();
}

void loop() {
  loopSecureOTA();

  // Normal device logic (e.g., thermostat control)
}
```
