The following is an example `firmware.ino` in which we use the onOTAStart hook.

```
// Optional overrides before #include "SecureOTA.h"
// #define DEBUG_SERIAL
// #define OTA_ENABLE_LOCAL_UPDATE

#include "SecureOTA.h"

#define RELAY_PIN 4
#define STATUS_LED 8

// Safe-shutdown function called automatically right after Update.begin() succeeds
void prepareForOTA() {
  digitalWrite(RELAY_PIN, LOW);   // Turn off heater/motor so it isn't stuck ON during reboot
  digitalWrite(STATUS_LED, LOW);  // Turn on LED solid to indicate firmware flash in progress
}

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, LOW);
  pinMode(STATUS_LED, OUTPUT);
  digitalWrite(STATUS_LED, HIGH);

  // Register the hook BEFORE setupSecureOTA() so boot-time updates trigger it too
  onOTAStart = prepareForOTA;

  setupSecureOTA();
}

void loop() {
  loopSecureOTA();

  // Normal device logic (e.g., thermostat control)
}
```
