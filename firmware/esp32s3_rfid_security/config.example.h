#pragma once

// ============================================================================
// Template Konfigurasi Firmware ESP32-S3 RFID Security (S1 - S4)
// Salin file ini menjadi `config.h` lalu sesuaikan kredensial lokal Anda.
// ============================================================================

// 1. Kredensial Wi-Fi (2.4 GHz, WPA2-PSK — mis. Mobile Hotspot Windows)
#define WIFI_SSID       "YOUR_WIFI_SSID"
#define WIFI_PASSWORD   "YOUR_WIFI_PASSWORD"

// 2. Alamat IP Laptop (Mosquitto Broker Lokal)
#define MQTT_BROKER_IP  "192.168.137.1"
#define MQTT_PORT_PLAIN 1883
#define MQTT_PORT_TLS   8883

// 3. Identitas Perangkat & Skenario Awal ("S1", "S2", "S3", atau "S4")
//    Dapat diganti langsung lewat Serial Monitor: ketik s1 / s2 / s3 / s4
#define DEVICE_ID           "esp32s3-01"
#define DEFAULT_SCENARIO    "S4"

// 4. Kunci Simetris 256-bit (64 karakter hex) — HARUS SAMA dengan dashboard/.env
#define HMAC_SECRET_KEY_HEX "CHANGE_ME_TO_64_HEX_CHARS_256BIT_SECRET_KEY"

// 5. Pinout ESP32-S3-DevKitC-1
#define PIN_OLED_SDA    4
#define PIN_OLED_SCL    5
#define PIN_BUZZER      6
#define PIN_RC522_RST   9
#define PIN_RC522_SS    10
#define PIN_RC522_MOSI  11
#define PIN_RC522_SCK   12
#define PIN_RC522_MISO  13
#define PIN_RGB_LED     48

// 6. Durasi tampilan hasil di OLED & RGB sebelum kembali ke Standby (ms)
#define RESULT_DISPLAY_MS 3000
