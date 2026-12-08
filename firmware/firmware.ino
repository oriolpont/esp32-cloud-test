#include <WiFi.h>
#include <WiFiManager.h>
#include <esp32FOTA.hpp>

// Update this version number to match every new release tag (e.g., "1.0.2" for tag "v1.0.2")
esp32FOTA esp32FOTA("esp32-device", "1.0.2", false);

String manifest_url = String("https://github.") + "com/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

void setup() {
  Serial.begin(115200);

  WiFiManager wm;
  bool connected = wm.autoConnect("ESP32-OTA-Setup");

  if (!connected) {
    Serial.println("Failed to connect. Restarting...");
    delay(3000);
    ESP.restart();
  }

  Serial.println("WiFi connected!");
  esp32FOTA.setManifestURL(manifest_url.c_str());
}

void loop() {
  if (esp32FOTA.execHTTPcheck()) {
    Serial.println("New firmware found! Downloading and installing...");
    esp32FOTA.execOTA();
  }
  delay(60000);
}
