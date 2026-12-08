#include <WiFi.h>
#include <WiFiManager.h>
#include <esp32FOTA.hpp>

#define LED_PIN 2  // Built-in blue LED on most ESP32 boards
const char* FW_VERSION = "1.0.3";

esp32FOTA esp32FOTA("esp32-device", FW_VERSION, false);

String manifest_url = String("https://github.") + "com/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);

  Serial.print("Booting firmware version: ");
  Serial.println(FW_VERSION);

  WiFiManager wm;
  if (!wm.autoConnect("ESP32-OTA-Setup")) {
    Serial.println("Failed to connect. Restarting...");
    delay(3000);
    ESP.restart();
  }

  Serial.println("WiFi connected!");
  esp32FOTA.setManifestURL(manifest_url.c_str());
}

void loop() {
  // Fast blink (5 times) = running version 1.0.3
  for (int i = 0; i < 5; i++) {
    digitalWrite(LED_PIN, HIGH);
    delay(150);
    digitalWrite(LED_PIN, LOW);
    delay(150);
  }

  Serial.println("Checking for OTA update...");
  if (esp32FOTA.execHTTPcheck()) {
    Serial.println("New firmware found! Downloading and installing...");
    esp32FOTA.execOTA();
  } else {
    Serial.println("Already up to date (or check failed).");
  }

  delay(60000);
}
