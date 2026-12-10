// Optional overrides (must appear BEFORE #include "SecureOTA.h"):
#define DEBUG_SERIAL
#define OTA_AP_NAME "LivingRoom-Sensor-Setup"
#define OTA_AP_PASSWORD "Aegitag7"
#define OTA_ENABLE_LOCAL_UPDATE
#define OTA_VERIFY_TLS
// 1. Paste your ota_public.pem directly between R"EOF( and )EOF"
// 2. Uncomment #define OTA_PUBKEY_SET to allow compilation
#define OTA_PUBKEY_SET
const char* OTA_PUBLIC_KEY_PRIMARY = R"EOF(
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEowvhwKeTBuW5poB3X+XOT5EJX5oj
zkT0rsTENH7MhezVNXwLPuPLeGzwbBTf1+kRXHSdNavAfWCy5VOg+6/M1w==
-----END PUBLIC KEY-----
)EOF";
// Leave empty "" unless actively rotating keys
const char* OTA_PUBLIC_KEY_BACKUP = "";
#include "SecureOTA.h"

#define STATUS_LED 8  // Active-LOW blue LED on ESP32-C3 SuperMini

void setup() {
  // 1. Initialize hardware pins FIRST so onOTAStart can use them during boot-time OTA
  pinMode(STATUS_LED, OUTPUT);
  digitalWrite(STATUS_LED, HIGH);  // LED OFF initially

  // 2. Register hook BEFORE setupSecureOTA()
  onOTAStart = []() {
    digitalWrite(STATUS_LED, LOW);   // Solid ON while downloading & flashing firmware
  };

  setupSecureOTA();
}

void loop() {
  loopSecureOTA();
  // Your device logic here
}
