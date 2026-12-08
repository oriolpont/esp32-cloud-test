#include <WiFi.h>
#include <WiFiManager.h>
#include <esp32FOTA.h>

// Device type name, current firmware version, and certificate validation
esp32FOTA esp32FOTA("esp32-device", "1.0.0", false);

// Replace YOUR_USER and YOUR_REPO with your GitHub details
const char* manifest_url = "https://github.com";

void setup() {
  Serial.begin(115200);

  WiFiManager wm;
  // Optional: uncomment the line below ONLY if you ever need to wipe saved Wi-Fi settings for testing
  // wm.resetSettings();

  // Connects to saved Wi-Fi, or creates an open AP named "ESP32-OTA-Setup" if none is saved
  bool connected = wm.autoConnect("ESP32-OTA-Setup");

  if (!connected) {
    Serial.println("Failed to connect and hit timeout. Restarting...");
    delay(3000);
    ESP.restart();
  }

  Serial.println("WiFi connected!");
  esp32FOTA.setManifestURL(manifest_url);
}

void loop() {
  // Check GitHub Releases for a newer version every 60 seconds
  if (esp32FOTA.execHTTPcheck()) {
    Serial.println("New firmware found! Downloading and installing...");
    esp32FOTA.execOTA();
  }
  delay(60000);
}
