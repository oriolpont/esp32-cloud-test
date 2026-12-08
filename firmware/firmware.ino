#include <WiFi.h>
#include <WiFiManager.h>
#include <esp32FOTA.hpp>

#define LED_PIN 8  // ESP32-C3 SuperMini onboard blue LED (active LOW)
const char* FW_VERSION = "1.0.4";

esp32FOTA esp32FOTA("esp32-c3-supermini", FW_VERSION, false);

String manifest_url = String("https://github.") + "com/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, HIGH); // LED OFF initially (inverted logic on C3 SuperMini)
  delay(3000);

  Serial.print("Booting ESP32-C3 SuperMini v");
  Serial.println(FW_VERSION);

  WiFiManager wm;
  if (!wm.autoConnect("ESP32-OTA-Setup")) {
    Serial.println("Failed to connect. Restarting...");
    delay(3000);
    ESP.restart();
  }

  Serial.print("WiFi connected! IP: ");
  Serial.println(WiFi.localIP());
  esp32FOTA.setManifestURL(manifest_url.c_str());
}

void loop() {
  // Blink 4 times to confirm version 1.0.4 is running
  for (int i = 0; i < 4; i++) {
    digitalWrite(LED_PIN, LOW);  // LED ON
    delay(150);
    digitalWrite(LED_PIN, HIGH); // LED OFF
    delay(150);
  }

  Serial.println("Checking for OTA update...");
  if (esp32FOTA.execHTTPcheck()) {
    Serial.println("New firmware found! Downloading and installing...");
    esp32FOTA.execOTA();
  } else {
    Serial.println("Already up to date.");
  }

  delay(30000);
}
