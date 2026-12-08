#include <WiFi.h>
#include <WiFiManager.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <Update.h>
#include <ArduinoJson.h>

#define LED_PIN 8  // ESP32-C3 SuperMini onboard blue LED (active LOW)
#ifndef FW_VERSION
  #define FW_VERSION "0.0.0-dev"
#endif

// Two adjacent string literals are merged at compile time into one clean URL
const char* manifest_url = "https://github.com" "/oriolpont/esp32-cloud-test/releases/latest/download/firmware.json";

void checkAndApplyOTA() {
  WiFiClientSecure client;
  client.setInsecure();

  HTTPClient http;
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

  Serial.println("Checking GitHub for updates...");
  if (!http.begin(client, manifest_url)) {
    Serial.println("Failed to connect to manifest URL.");
    return;
  }

  int httpCode = http.GET();
  if (httpCode != 200) {
    Serial.printf("Manifest check failed, HTTP code: %d\n", httpCode);
    http.end();
    return;
  }

  String payload = http.getString();
  http.end();

  JsonDocument doc;
  if (deserializeJson(doc, payload)) {
    Serial.println("Failed to parse firmware.json");
    return;
  }

  const char* remoteVersion = doc["version"];
  const char* binUrl = doc["url"];

  if (!remoteVersion || !binUrl) {
    Serial.println("Invalid JSON fields.");
    return;
  }

  if (String(remoteVersion) == String(FW_VERSION)) {
    Serial.printf("Already up to date (v%s).\n", FW_VERSION);
    return;
  }

  Serial.printf("New version v%s found (current v%s)! Downloading...\n", remoteVersion, FW_VERSION);

  WiFiClientSecure binClient;
  binClient.setInsecure();

  HTTPClient binHttp;
  binHttp.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

  if (!binHttp.begin(binClient, binUrl)) {
    Serial.println("Failed to connect to binary URL.");
    return;
  }

  int binCode = binHttp.GET();
  if (binCode != 200) {
    Serial.printf("Binary download failed, HTTP code: %d\n", binCode);
    binHttp.end();
    return;
  }

  int contentLength = binHttp.getSize();
  if (contentLength <= 0 || !Update.begin(contentLength)) {
    Serial.println("Not enough flash space for OTA.");
    binHttp.end();
    return;
  }

  WiFiClient* stream = binHttp.getStreamPtr();
  size_t written = Update.writeStream(*stream);

  if (written == (size_t)contentLength && Update.end() && Update.isFinished()) {
    Serial.println("OTA update successful! Rebooting...");
    binHttp.end();
    delay(1000);
    ESP.restart();
  } else {
    Serial.printf("OTA failed. Error #%d\n", Update.getError());
    binHttp.end();
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, HIGH); // LED OFF (inverted logic on C3 SuperMini)
  delay(3000);

  Serial.printf("\n--- Booted ESP32-C3 SuperMini v%s ---\n", FW_VERSION);

  WiFiManager wm;
  if (!wm.autoConnect("ESP32-OTA-Setup")) {
    Serial.println("WiFi failed, restarting...");
    delay(3000);
    ESP.restart();
  }

  Serial.print("WiFi connected! IP: ");
  Serial.println(WiFi.localIP());
}

void loop() {
  // Blink blue LED 5 times to visually confirm v1.0.5 is running
  for (int i = 0; i < 5; i++) {
    digitalWrite(LED_PIN, LOW);  // ON
    delay(150);
    digitalWrite(LED_PIN, HIGH); // OFF
    delay(150);
  }

  checkAndApplyOTA();
  delay(30000); // Check every 30 seconds
}
