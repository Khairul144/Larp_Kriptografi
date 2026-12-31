// ============================================================================
// ESP32-S3 Hardware Check & Audit Kelemahan Kartu RFID (RC522 + OLED + Buzzer + RGB)
// Proyek UAS Kriptografi (Model B)
//
// Pinout Terverifikasi:
// - OLED SSD1306 (I2C) : SDA=GPIO4, SCL=GPIO5, VCC=3V3, GND=GND
// - Passive Buzzer     : (+)=GPIO6, (-)=GND
// - RFID-RC522 (SPI)   : RST=GPIO9, SS/SDA=GPIO10, MOSI=GPIO11, SCK=GPIO12, MISO=GPIO13, VCC=3V3
// - RGB Bawaan         : GPIO48 (WS2812)
// ============================================================================

#include <Wire.h>
#include <SPI.h>
#include <MFRC522.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

constexpr uint8_t OLED_SDA = 4;
constexpr uint8_t OLED_SCL = 5;
constexpr uint8_t BUZZER_PIN = 6;
constexpr uint8_t RC522_RST = 9;
constexpr uint8_t RC522_SS = 10;
constexpr uint8_t RC522_MOSI = 11;
constexpr uint8_t RC522_SCK = 12;
constexpr uint8_t RC522_MISO = 13;
constexpr uint8_t RGB_PIN = 48;

constexpr uint8_t SCREEN_WIDTH = 128;
constexpr uint8_t SCREEN_HEIGHT = 64;
constexpr unsigned long RESULT_DISPLAY_MS = 3000;

Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);
MFRC522 mfrc522(RC522_SS, RC522_RST);

bool oledReady = false;
bool rc522Ready = false;
uint8_t oledAddr = 0x3C;

void setRGB(uint8_t r, uint8_t g, uint8_t b) {
  rgbLedWrite(RGB_PIN, r, g, b);
}

void beepStartup() {
  tone(BUZZER_PIN, 1400, 90);
  delay(110);
  tone(BUZZER_PIN, 2000, 120);
  delay(140);
  noTone(BUZZER_PIN);
}

void beepVerified() {
  tone(BUZZER_PIN, 1800, 100);
  delay(115);
  tone(BUZZER_PIN, 2400, 140);
  delay(160);
  noTone(BUZZER_PIN);
}

void beepWarning() {
  tone(BUZZER_PIN, 900, 180);
  delay(220);
  tone(BUZZER_PIN, 700, 220);
  delay(240);
  noTone(BUZZER_PIN);
}

uint8_t scanOledAddress() {
  for (uint8_t addr : {0x3C, 0x3D}) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) return addr;
  }
  return 0;
}

void showStandbyScreen() {
  setRGB(18, 18, 25);  // Putih kebiruan redup (Standby)
  if (!oledReady) return;
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);

  // Zona Kuning (16px atas)
  display.setTextSize(1);
  display.setCursor(8, 3);
  display.println("AUDIT RFID [RC522]");
  display.drawLine(0, 14, 127, 14, SSD1306_WHITE);

  // Zona Biru (48px bawah)
  display.setTextSize(1);
  display.setCursor(20, 24);
  display.println("Selamat Datang");
  display.setCursor(14, 42);
  display.println("Tempelkan Kartu...");
  display.display();
}

void showResultScreen(const char* header, const char* line1, const char* line2, const char* line3) {
  if (!oledReady) return;
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);

  display.setTextSize(1);
  display.setCursor(0, 3);
  display.println(header);
  display.drawLine(0, 14, 127, 14, SSD1306_WHITE);

  display.setCursor(0, 20);
  display.println(line1);
  display.setCursor(0, 34);
  display.println(line2);
  display.setCursor(0, 48);
  display.println(line3);
  display.display();
}

void setup() {
  Serial.begin(115200);
  delay(800);
  pinMode(BUZZER_PIN, OUTPUT);

  Serial.println();
  Serial.println("====================================================");
  Serial.println("  ESP32-S3 AUDIT KELEMAHAN RC522 + BUZZER + OLED");
  Serial.println("====================================================");

  setRGB(0, 25, 25);

  Wire.begin(OLED_SDA, OLED_SCL);
  uint8_t foundAddr = scanOledAddress();
  if (foundAddr != 0) {
    oledAddr = foundAddr;
    if (display.begin(SSD1306_SWITCHCAPVCC, oledAddr)) {
      oledReady = true;
      Serial.printf("[OK] OLED SSD1306 terdeteksi (0x%02X)\n", oledAddr);
    }
  } else {
    Serial.println("[FAIL] OLED tidak ditemukan di GPIO 4/5");
  }

  SPI.begin(RC522_SCK, RC522_MISO, RC522_MOSI, RC522_SS);
  mfrc522.PCD_Init();
  delay(100);
  byte ver = mfrc522.PCD_ReadRegister(mfrc522.VersionReg);
  rc522Ready = (ver != 0x00 && ver != 0xFF);
  Serial.printf("[%s] RC522 VersionReg = 0x%02X\n", rc522Ready ? "OK" : "FAIL", ver);

  if (oledReady && rc522Ready) {
    beepStartup();
    showStandbyScreen();
    Serial.println("Siap! Tempelkan kartu RFID untuk audit UID & Default Key...");
  } else {
    setRGB(50, 0, 0);
    beepWarning();
    showResultScreen("HW CHECK: ERROR", oledReady ? "OLED : OK" : "OLED : FAIL",
                     rc522Ready ? "RC522: OK" : "RC522: FAIL", "Cek kabel jumper!");
  }
}

void loop() {
  if (!rc522Ready) {
    delay(500);
    return;
  }

  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) {
    delay(50);
    return;
  }

  setRGB(0, 35, 35);  // Cyan saat membaca

  String uidHex = "";
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    if (mfrc522.uid.uidByte[i] < 0x10) uidHex += "0";
    uidHex += String(mfrc522.uid.uidByte[i], HEX);
  }
  uidHex.toUpperCase();

  MFRC522::PICC_Type piccType = mfrc522.PICC_GetType(mfrc522.uid.sak);
  String typeName = String(mfrc522.PICC_GetTypeName(piccType));

  Serial.println();
  Serial.println(">>> KARTU RFID TERDETEKSI <<<");
  Serial.printf("UID (Plaintext) : %s (%d byte)\n", uidHex.c_str(), mfrc522.uid.size);
  Serial.printf("Tipe Kartu      : %s (SAK=0x%02X)\n", typeName.c_str(), mfrc522.uid.sak);

  MFRC522::MIFARE_Key defaultKey;
  for (byte i = 0; i < 6; i++) defaultKey.keyByte[i] = 0xFF;

  int vulnSectors = 0;
  int testedSectors = 4;
  bool isMifareClassic =
      (piccType == MFRC522::PICC_TYPE_MIFARE_MINI ||
       piccType == MFRC522::PICC_TYPE_MIFARE_1K ||
       piccType == MFRC522::PICC_TYPE_MIFARE_4K);

  if (isMifareClassic) {
    Serial.println("Menguji Default Key A (FF FF FF FF FF FF) Sektor 0-3:");
    for (int sector = 0; sector < testedSectors; sector++) {
      byte trailerBlock = sector * 4 + 3;
      MFRC522::StatusCode status = mfrc522.PCD_Authenticate(
          MFRC522::PICC_CMD_MF_AUTH_KEY_A, trailerBlock, &defaultKey, &(mfrc522.uid));
      if (status == MFRC522::STATUS_OK) {
        vulnSectors++;
        Serial.printf("  - Sektor %d (Block %2d): TERBUKA (RENTAN)\n", sector, trailerBlock);
      } else {
        Serial.printf("  - Sektor %d (Block %2d): Terkunci (%s)\n",
                      sector, trailerBlock, String(mfrc522.GetStatusCodeName(status)).c_str());
      }
    }
  }

  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();

  char lineUid[32];
  char lineKey[32];
  snprintf(lineUid, sizeof(lineUid), "UID: %s", uidHex.c_str());
  if (isMifareClassic) {
    snprintf(lineKey, sizeof(lineKey), "Key FF..FF: %d/%d OPEN", vulnSectors, testedSectors);
  } else {
    snprintf(lineKey, sizeof(lineKey), "Tipe: Non-Classic");
  }

  if (vulnSectors > 0) {
    setRGB(50, 35, 0);  // Kuning: rentan default key
    showResultScreen("TERBACA (RENTAN!)", lineUid, lineKey, "Default Key Terbuka");
    beepWarning();
  } else {
    setRGB(0, 50, 0);  // Hijau: terbaca
    showResultScreen("KARTU TERBACA", lineUid, lineKey, "Audit Selesai");
    beepVerified();
  }

  delay(RESULT_DISPLAY_MS);
  showStandbyScreen();  // Otomatis kembali ke "Selamat Datang"
}
