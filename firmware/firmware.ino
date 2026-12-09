// Optional overrides (must appear BEFORE #include "SecureOTA.h"):
#define DEBUG_SERIAL
// #define OTA_AP_NAME "LivingRoom-Sensor-Setup"
// #define OTA_RESET_PIN 9
#define OTA_ENABLE_LOCAL_UPDATE

#include "SecureOTA.h"

void setup() {
  setupSecureOTA();
  // Your device setup here
}

void loop() {
  loopSecureOTA();
  // Your device logic here
}
