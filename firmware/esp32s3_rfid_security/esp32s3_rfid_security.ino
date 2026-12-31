// ============================================================================
// Firmware Utama Sistem Akses RFID IoT Berbasis ESP32-S3 (Skenario S1 - S4)
// Evaluasi Kombinasi TLS 1.2/1.3 dan HMAC-SHA256 pada Komunikasi MQTT
//
// Perintah Serial Monitor (115200 baud):
//   s1 / s2 / s3 / s4  -> Ganti skenario keamanan secara langsung tanpa upload ulang
//   tap                -> Simulasi 1x tap kartu (UID: A1B2C3D4)
//   batch 30           -> Kirim 30x uji otomatis untuk pengumpulan data grafik
//   batch 50           -> Kirim 50x uji otomatis untuk pengumpulan data grafik
//   status             -> Tampilkan status Wi-Fi, MQTT, skenario, dan RAM
// ============================================================================

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <SPI.h>
#include <MFRC522.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <mbedtls/md.h>
#include <esp_timer.h>
#include <esp_random.h>

#include "config.h"
#include "ca_cert.h"

constexpr uint8_t SCREEN_WIDTH = 128;
constexpr uint8_t SCREEN_HEIGHT = 64;

Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);
MFRC522 mfrc522(PIN_RC522_SS, PIN_RC522_RST);

WiFiClient plainClient;
WiFiClientSecure tlsClient;
PubSubClient mqttClient(plainClient);

String activeScenario = DEFAULT_SCENARIO;
uint8_t hmacKeyBytes[32];
uint32_t seqCounter = 0;

bool oledReady = false;
bool rc522Ready = false;

// Sinkronisasi waktu dari broker (rfid/system/time) agar anti-replay tetap jalan offline di LAN
int64_t serverEpochBase = 0;
uint32_t serverEpochSyncMs = 0;

// State balasan server (ALLOW / DENY)
volatile bool responseReceived = false;
String lastDecision = "";
String lastReason = "";
String lastUid = "";

// Timer auto-kembali ke Standby ("Selamat Datang")
bool showingResult = false;
unsigned long resultShownAtMs = 0;

// ============================================================================
// Helper RGB Bawaan (GPIO 48) — Mode Lengkap
// ============================================================================
void setRGB(uint8_t r, uint8_t g, uint8_t b) {
  rgbLedWrite(PIN_RGB_LED, r, g, b);
}

void setStandbyRGB() {
  if (activeScenario == "S1") {
    setRGB(22, 22, 22);  // Putih redup (Plaintext)
  } else if (activeScenario == "S2") {
    setRGB(30, 22, 0);   // Kuning redup (HMAC Only)
  } else if (activeScenario == "S3") {
    setRGB(0, 12, 35);   // Biru redup (TLS Only)
  } else {
    setRGB(25, 0, 35);   // Ungu redup (TLS + HMAC)
  }
}

// ============================================================================
// Helper Passive Buzzer (GPIO 6)
// ============================================================================
void beepTap() {
  tone(PIN_BUZZER, 1600, 45);
  delay(50);
  noTone(PIN_BUZZER);
}

void beepAllow() {
  tone(PIN_BUZZER, 1800, 90);
  delay(105);
  tone(PIN_BUZZER, 2500, 130);
  delay(145);
  noTone(PIN_BUZZER);
}

void beepDeny() {
  tone(PIN_BUZZER, 650, 160);
  delay(200);
  tone(PIN_BUZZER, 500, 220);
  delay(235);
  noTone(PIN_BUZZER);
}

void beepStartup() {
  tone(PIN_BUZZER, 1200, 70);
  delay(85);
  tone(PIN_BUZZER, 1800, 90);
  delay(100);
  noTone(PIN_BUZZER);
}

// ============================================================================
// Helper OLED SSD1306 (Blue-Yellow)
// ============================================================================
void showStandbyOLED() {
  setStandbyRGB();
  showingResult = false;
  if (!oledReady) return;

  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);

  // Zona Kuning (16px atas)
  display.setTextSize(1);
  display.setCursor(4, 3);
  display.printf("SISTEM AKSES [%s]", activeScenario.c_str());
  display.drawLine(0, 14, 127, 14, SSD1306_WHITE);

  // Zona Biru (48px bawah)
  display.setCursor(18, 23);
  display.println("Selamat Datang");
  display.setCursor(12, 39);
  display.println("Tempelkan Kartu...");
  display.setCursor(4, 53);
  display.printf("MQTT:%s %s", mqttClient.connected() ? "OK" : "OFF",
                 (activeScenario == "S3" || activeScenario == "S4") ? "TLS" : "PLAIN");
  display.display();
}

void showProcessingOLED(const String& uid) {
  setRGB(0, 35, 35);  // Cyan saat proses/kirim
  if (!oledReady) return;

  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(8, 3);
  display.printf("MEMPROSES [%s]...", activeScenario.c_str());
  display.drawLine(0, 14, 127, 14, SSD1306_WHITE);

  display.setCursor(0, 24);
  display.printf("UID: %s", uid.c_str());
  display.setCursor(0, 40);
  display.println("Mengirim ke server...");
  display.display();
}

void showResultOLED(bool allowed, const String& uid, const String& note) {
  showingResult = true;
  resultShownAtMs = millis();

  if (allowed) {
    setRGB(0, 55, 0);  // Hijau terang
  } else {
    setRGB(60, 0, 0);  // Merah terang
  }

  if (!oledReady) return;
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);

  // Zona Kuning (16px atas)
  display.setCursor(allowed ? 18 : 16, 3);
  display.println(allowed ? "TERVERIFIKASI" : "AKSES DITOLAK");
  display.drawLine(0, 14, 127, 14, SSD1306_WHITE);

  // Zona Biru (48px bawah)
  display.setCursor(0, 22);
  display.printf("UID: %s", uid.c_str());
  display.setCursor(0, 36);
  display.printf("Mode: %s", activeScenario.c_str());
  display.setCursor(0, 50);
  display.println(note.substring(0, 21));
  display.display();
}

// ============================================================================
// Helper Kriptografi (HMAC-SHA256 + Nonce + Waktu)
// ============================================================================
bool hexToBytes(const char* hexStr, uint8_t* outBuf, size_t expectedLen) {
  size_t len = strlen(hexStr);
  if (len != expectedLen * 2) return false;
  for (size_t i = 0; i < expectedLen; i++) {
    char hi = hexStr[i * 2];
    char lo = hexStr[i * 2 + 1];
    auto nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int h = nibble(hi), l = nibble(lo);
    if (h < 0 || l < 0) return false;
    outBuf[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}

String generateNonceHex() {
  uint8_t raw[8];
  esp_fill_random(raw, sizeof(raw));
  char out[17];
  for (int i = 0; i < 8; i++) {
    snprintf(out + i * 2, 3, "%02x", raw[i]);
  }
  return String(out);
}

int64_t getCurrentEpoch() {
  if (serverEpochBase > 0) {
    return serverEpochBase + (int64_t)((millis() - serverEpochSyncMs) / 1000UL);
  }
  time_t now = time(nullptr);
  if (now > 1700000000) return (int64_t)now;
  return (int64_t)(millis() / 1000UL);
}

String computeHmacSha256Hex(const String& message, int64_t& elapsedUs) {
  uint8_t digest[32];
  int64_t t0 = esp_timer_get_time();

  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mdInfo, 1);
  mbedtls_md_hmac_starts(&ctx, hmacKeyBytes, sizeof(hmacKeyBytes));
  mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char*>(message.c_str()), message.length());
  mbedtls_md_hmac_finish(&ctx, digest);
  mbedtls_md_free(&ctx);

  elapsedUs = esp_timer_get_time() - t0;

  char hexOut[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hexOut + i * 2, 3, "%02x", digest[i]);
  }
  return String(hexOut);
}

// ============================================================================
// MQTT Callback & Koneksi
// ============================================================================
void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  String topicStr(topic);
  String msg;
  msg.reserve(length + 1);
  for (unsigned int i = 0; i < length; i++) {
    msg += (char)payload[i];
  }

  if (topicStr == "rfid/system/time") {
    int64_t epoch = strtoll(msg.c_str(), nullptr, 10);
    if (epoch > 1700000000) {
      serverEpochBase = epoch;
      serverEpochSyncMs = millis();
    }
    return;
  }

  String expectedRespTopic = String("rfid/response/") + DEVICE_ID;
  if (topicStr == expectedRespTopic) {
    JsonDocument doc;
    if (deserializeJson(doc, msg) == DeserializationError::Ok) {
      lastDecision = String(doc["decision"] | "DENY");
      lastReason = String(doc["reason"] | "");
      responseReceived = true;
    }
  }
}

void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
    Serial.printf("\n[WiFi] Disconnected, reason=%d\n", info.wifi_sta_disconnected.reason);
  }
}

bool connectWiFi(unsigned long timeoutMs = 15000) {
  if (WiFi.status() == WL_CONNECTED) return true;
  Serial.printf("[WiFi] Menghubungkan ke %s ...\n", WIFI_SSID);
  setRGB(0, 0, 0);
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  WiFi.setTxPower(WIFI_POWER_5dBm);

  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < timeoutMs) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("[WiFi] Terhubung! IP ESP32-S3: %s | RSSI: %d dBm\n",
                  WiFi.localIP().toString().c_str(), WiFi.RSSI());
    return true;
  }
  Serial.printf("[WiFi] Gagal terhubung (status=%d). Scan AP sekitar:\n", (int)WiFi.status());
  int n = WiFi.scanNetworks();
  for (int i = 0; i < n; i++) {
    Serial.printf("  [%d] SSID=%s | RSSI=%d | Ch=%d | Auth=%d\n",
                  i + 1, WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i), (int)WiFi.encryptionType(i));
  }
  return false;
}

bool connectMqttForScenario() {
  if (WiFi.status() != WL_CONNECTED && !connectWiFi()) {
    return false;
  }

  mqttClient.disconnect();
  bool useTls = (activeScenario == "S3" || activeScenario == "S4");
  uint16_t port = useTls ? MQTT_PORT_TLS : MQTT_PORT_PLAIN;

  if (useTls) {
    tlsClient.setCACert(CA_CERT);
    mqttClient.setClient(tlsClient);
  } else {
    mqttClient.setClient(plainClient);
  }

  mqttClient.setServer(MQTT_BROKER_IP, port);
  mqttClient.setBufferSize(1024);
  mqttClient.setCallback(onMqttMessage);

  String clientId = String(DEVICE_ID) + "-" + activeScenario + "-" + String((uint32_t)esp_random(), HEX);
  Serial.printf("[MQTT] Menghubungkan ke %s:%u (%s)...\n",
                MQTT_BROKER_IP, port, useTls ? "TLS 1.2/1.3" : "Plaintext");

  if (mqttClient.connect(clientId.c_str())) {
    String respTopic = String("rfid/response/") + DEVICE_ID;
    mqttClient.subscribe(respTopic.c_str(), 1);
    mqttClient.subscribe("rfid/system/time", 0);
    mqttClient.publish("rfid/system/time_req", "1");
    Serial.printf("[MQTT] Terhubung! Skenario aktif: %s\n", activeScenario.c_str());
    return true;
  }

  Serial.printf("[MQTT] Gagal konek (state=%d)\n", mqttClient.state());
  return false;
}

void switchScenario(const String& newScenario) {
  activeScenario = newScenario;
  Serial.printf("\n>>> BERPINDAH KE SKENARIO %s <<<\n", activeScenario.c_str());
  connectMqttForScenario();
  showStandbyOLED();
}

// ============================================================================
// Kirim Transaksi RFID ke Broker & Tunggu Keputusan Server
// ============================================================================
void sendRfidAccess(const String& uid, bool quietMode = false) {
  if (WiFi.status() != WL_CONNECTED) {
    if (!quietMode) {
      showResultOLED(false, uid, "WiFi Putus!");
      beepDeny();
    }
    return;
  }
  if (!mqttClient.connected()) {
    if (!connectMqttForScenario()) {
      if (!quietMode) {
        showResultOLED(false, uid, "MQTT Putus!");
        beepDeny();
      }
      return;
    }
  }

  if (!quietMode) {
    beepTap();
    showProcessingOLED(uid);
  }

  seqCounter++;
  bool useHmac = (activeScenario == "S2" || activeScenario == "S4");
  int64_t hmacUs = 0;
  uint32_t memUsedBytes = ESP.getHeapSize() - ESP.getFreeHeap();

  JsonDocument doc;
  doc["device_id"] = DEVICE_ID;
  doc["scenario"] = activeScenario;
  doc["uid"] = uid;
  doc["seq"] = seqCounter;

  if (useHmac) {
    int64_t ts = getCurrentEpoch();
    String nonce = generateNonceHex();
    String canonical = String(DEVICE_ID) + "|" + activeScenario + "|" + uid + "|" +
                       String(seqCounter) + "|" + String(ts) + "|" + nonce;
    String hmacHex = computeHmacSha256Hex(canonical, hmacUs);

    doc["ts"] = ts;
    doc["nonce"] = nonce;
    doc["hmac"] = hmacHex;
  }

  doc["hmac_us"] = hmacUs;
  doc["mem_used_bytes"] = memUsedBytes;

  String payload;
  serializeJson(doc, payload);
  String topic = String("rfid/access/") + activeScenario;

  responseReceived = false;
  lastDecision = "";
  lastReason = "";
  lastUid = uid;

  bool ok = mqttClient.publish(topic.c_str(), payload.c_str());
  Serial.printf("[%s] #%lu UID=%s | Payload=%u B | HMAC=%lld us | RAM=%lu B | Pub=%s\n",
                activeScenario.c_str(),
                (unsigned long)seqCounter,
                uid.c_str(),
                (unsigned int)payload.length(),
                (long long)hmacUs,
                (unsigned long)memUsedBytes,
                ok ? "OK" : "FAIL");

  // Tunggu balasan server (maks 3 detik)
  unsigned long waitStart = millis();
  while (!responseReceived && millis() - waitStart < 3000) {
    mqttClient.loop();
    delay(10);
  }

  bool allowed = (responseReceived && lastDecision == "ALLOW");
  String note = responseReceived ? lastReason : "Timeout server";
  Serial.printf("     -> Server: %s (%s)\n",
                responseReceived ? lastDecision.c_str() : "TIMEOUT",
                note.c_str());

  if (!quietMode) {
    showResultOLED(allowed, uid, note);
    if (allowed) beepAllow();
    else beepDeny();
  }
}

void runBatchBenchmark(int count) {
  Serial.printf("\n=== MULAI BATCH BENCHMARK %dx (%s) ===\n", count, activeScenario.c_str());
  for (int i = 1; i <= count; i++) {
    sendRfidAccess("F5E4D605", true);
    delay(150);
  }
  Serial.printf("=== SELESAI BATCH %dx (%s) ===\n", count, activeScenario.c_str());
  beepAllow();
  showStandbyOLED();
}

void handleSerialCommands() {
  if (!Serial.available()) return;
  String cmd = Serial.readStringUntil('\n');
  cmd.trim();
  cmd.toLowerCase();
  if (cmd.isEmpty()) return;

  if (cmd == "s1") switchScenario("S1");
  else if (cmd == "s2") switchScenario("S2");
  else if (cmd == "s3") switchScenario("S3");
  else if (cmd == "s4") switchScenario("S4");
  else if (cmd == "tap") sendRfidAccess("F5E4D605", false);
  else if (cmd.startsWith("batch ")) {
    int n = cmd.substring(6).toInt();
    if (n > 0 && n <= 200) runBatchBenchmark(n);
    else Serial.println("Gunakan: batch 30 atau batch 50 (1-200)");
  } else if (cmd == "scan") {
    Serial.println("[WiFi] Scanning AP 2.4 GHz...");
    int n = WiFi.scanNetworks();
    for (int i = 0; i < n; i++) {
      Serial.printf("  [%d] SSID=%s | RSSI=%d | Ch=%d | Auth=%d\n",
                    i + 1, WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i), (int)WiFi.encryptionType(i));
    }
    if (n <= 0) Serial.println("  (Tidak ada AP terdeteksi)");
  } else if (cmd == "reconnect") {
    if (connectWiFi(15000)) {
      connectMqttForScenario();
      showStandbyOLED();
    }
  } else if (cmd == "status") {
    Serial.printf("Scenario=%s | WiFi=%s | MQTT=%s | Epoch=%lld | HeapUsed=%lu B\n",
                  activeScenario.c_str(),
                  WiFi.status() == WL_CONNECTED ? "OK" : "OFF",
                  mqttClient.connected() ? "OK" : "OFF",
                  (long long)getCurrentEpoch(),
                  (unsigned long)(ESP.getHeapSize() - ESP.getFreeHeap()));
  } else {
    Serial.println("Perintah: s1 | s2 | s3 | s4 | tap | batch 30 | batch 50 | scan | reconnect | status");
  }
}

// ============================================================================
// Setup & Main Loop
// ============================================================================
void setup() {
  Serial.begin(115200);
  delay(800);
  pinMode(PIN_BUZZER, OUTPUT);

  Serial.println("\n========================================================");
  Serial.println("  ESP32-S3 RFID SECURITY (MQTT + TLS + HMAC-SHA256)");
  Serial.println("========================================================");

  if (!hexToBytes(HMAC_SECRET_KEY_HEX, hmacKeyBytes, 32)) {
    Serial.println("[ERROR] HMAC_SECRET_KEY_HEX harus 64 karakter hex!");
  }

  // Init OLED
  Wire.begin(PIN_OLED_SDA, PIN_OLED_SCL);
  for (uint8_t addr : {0x3C, 0x3D}) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0 && display.begin(SSD1306_SWITCHCAPVCC, addr)) {
      oledReady = true;
      Serial.printf("[OK] OLED SSD1306 (0x%02X)\n", addr);
      break;
    }
  }

  // Init WiFi event logger & connect BEFORE RC522 RF coil powers up
  WiFi.onEvent(onWiFiEvent);
  if (connectWiFi(15000)) {
    connectMqttForScenario();
  }

  // Init RC522
  SPI.begin(PIN_RC522_SCK, PIN_RC522_MISO, PIN_RC522_MOSI, PIN_RC522_SS);
  mfrc522.PCD_Init();
  byte ver = mfrc522.PCD_ReadRegister(mfrc522.VersionReg);
  rc522Ready = (ver != 0x00 && ver != 0xFF);
  Serial.printf("[%s] RC522 VersionReg=0x%02X\n", rc522Ready ? "OK" : "FAIL", ver);

  // Sinkronisasi awal waktu dari server (tunggu sebentar untuk retained message)
  for (int i = 0; i < 15; i++) {
    mqttClient.loop();
    delay(50);
  }

  beepStartup();
  showStandbyOLED();
  Serial.println("Siap! Ketik di Serial: s1 / s2 / s3 / s4 / tap / batch 30 / status");
}

void loop() {
  handleSerialCommands();

  if (mqttClient.connected()) {
    mqttClient.loop();
  }

  // Auto-kembali ke layar Standby ("Selamat Datang") setelah 3 detik
  if (showingResult && (millis() - resultShownAtMs >= RESULT_DISPLAY_MS)) {
    showStandbyOLED();
  }

  // Baca kartu fisik RC522
  if (rc522Ready && mfrc522.PICC_IsNewCardPresent() && mfrc522.PICC_ReadCardSerial()) {
    String uidHex = "";
    for (byte i = 0; i < mfrc522.uid.size; i++) {
      if (mfrc522.uid.uidByte[i] < 0x10) uidHex += "0";
      uidHex += String(mfrc522.uid.uidByte[i], HEX);
    }
    uidHex.toUpperCase();
    mfrc522.PICC_HaltA();
    mfrc522.PCD_StopCrypto1();

    sendRfidAccess(uidHex, false);
  }

  delay(20);
}
