# ESP32-S3 RFID Security: Evaluasi TLS & HMAC-SHA256 pada MQTT

![ESP32-S3](https://img.shields.io/badge/Hardware-ESP32--S3--DevKitC--1-blue?style=flat-square)
![MQTT](https://img.shields.io/badge/Protocol-MQTT%20%2F%20MQTTS-orange?style=flat-square)
![Security](https://img.shields.io/badge/Security-TLS%201.2%2F1.3%20%2B%20HMAC--SHA256-purple?style=flat-square)
![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20MySQL-green?style=flat-square)
![Wireshark](https://img.shields.io/badge/Analysis-Wireshark-1679A7?style=flat-square)

Prototipe eksperimental, backend monitoring, simulasi serangan terkontrol, dan dataset pengukuran untuk penelitian keamanan transmisi data RFID berbasis **ESP32-S3-DevKitC-1** dengan judul:

> **Analisis Keamanan Transmisi Data RFID pada Sistem Akses IoT Berbasis ESP32-S3: Evaluasi Kombinasi TLS dan HMAC-SHA256 pada Komunikasi MQTT**

---

## Arsitektur Sistem

```mermaid
flowchart LR
  CARD["Tag RFID 13.56 MHz\n(MIFARE Classic / ISO 14443-4)"] --> RC522["RFID-RC522\n(SPI GPIO 9-13)"]
  RC522 --> ESP["ESP32-S3-DevKitC-1\nOLED I2C (GPIO 4-5) | Buzzer (GPIO 6)\nOnboard RGB (GPIO 48)"]
  ESP -- "S1/S2: MQTT 1883 (Plaintext)\nS3/S4: MQTTS 8883 (TLS 1.2/1.3)" --> BROKER["Mosquitto Broker v2.1.4\n(Local Dual-Listener)"]
  BROKER <--> API["FastAPI Verifier\n(HMAC-SHA256 + Anti-Replay)"]
  API <--> DB["MySQL 8.0 (Laragon)\nrfid_security_db"]
  API <--> DASH["Web Dashboard\n(Real-time + Export CSV)"]
  ATTACK["tests/attack_tests.py\n(Spoofing / Tampering / Replay)"] -.-> BROKER
  WS["Wireshark\n(Port 1883 & 8883)"] -.-> BROKER
```

---

## Skema Rangkaian Perangkat Keras

![Skema Rangkaian ESP32-S3 + RC522 + OLED + Buzzer](docs/wiring_diagram.png)

| Komponen | Pin Modul | Pin ESP32-S3 | Keterangan |
| :--- | :--- | :--- | :--- |
| **OLED SSD1306 0.96"** (I2C) | `VCC`, `GND`, `SDA`, `SCL` | `3V3`, `GND`, `GPIO 4`, `GPIO 5` | Alamat I2C `0x3C`, *Selamat Datang* → Hasil 3 dtk |
| **Passive Buzzer** | `(+)`, `(-)` | `GPIO 6`, `GND` | Nada tinggi (`ALLOW`), nada rendah 2× (`DENY`) |
| **RFID-RC522** (SPI) | `VCC`, `RST`, `GND`, `MISO`, `MOSI`, `SCK`, `SS/SDA` | `3V3`, `GPIO 9`, `GND`, `GPIO 13`, `GPIO 11`, `GPIO 12`, `GPIO 10` | **Wajib 3.3V**; Pin 4 (`IRQ`) tidak dipakai |
| **LED RGB WS2812 Bawaan** | Internal | `GPIO 48` | Standby S1=Putih, S2=Kuning, S3=Biru, S4=Ungu; `ALLOW`=Hijau, `DENY`=Merah |

---

## Matriks 4 Skenario & Hasil Benchmark Nyata (`n = 30` per Skenario)

Pengukuran dilakukan langsung pada **ESP32-S3 fisik (`esp32s3-01`)** melalui Mosquitto v2.1.4 → FastAPI → MySQL Laragon (`120` transaksi sah dengan UID `F5E4D605`).

| Skenario | Port | TLS | HMAC-SHA256 | Anti-Replay (`ts` + `nonce`) | Avg Payload (B) | Avg HMAC (µs) | Avg Heap RAM (B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S1** (Baseline) | `1883` | ❌ | ❌ | ❌ | `103.70` | `0.00` | `113,129.87` |
| **S2** (HMAC Only) | `1883` | ❌ | ✅ | ✅ | `223.00` | `201.07` | `113,396.00` |
| **S3** (TLS Only) | `8883` | ✅ | ❌ | ❌ | `104.00` | `0.00` | `152,476.00` |
| **S4** (TLS + HMAC) | `8883` | ✅ | ✅ | ✅ | `223.70` | `199.97` | `152,484.00` |

| Ukuran Payload MQTT | Waktu Komputasi HMAC-SHA256 | Penggunaan Heap RAM ESP32-S3 |
| :---: | :---: | :---: |
| ![Payload](docs/charts/payload_comparison.png) | ![HMAC Time](docs/charts/hmac_time_comparison.png) | ![Memory](docs/charts/memory_comparison.png) |

---

## Hasil Uji Serangan Terkontrol (`tests/attack_tests.py`)

| Skenario | Port | Spoofing | Tampering | Replay |
| :--- | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S2** (HMAC-SHA256) | `1883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |
| **S3** (TLS Only) | `8883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S4** (TLS + HMAC) | `8883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |

---

## Audit Kelemahan 3 Media RFID (13,56 MHz)

| Media RFID | UID (Plaintext) | Tipe / SAK | Uji *Default Key* `FF..FF` (Sektor 0–3) |
| :--- | :---: | :---: | :---: |
| Kartu RFID MIFARE Classic 1K (*Card*) | `F5E4D605` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA (RENTAN)** |
| Keyfob RFID MIFARE Classic 1K (*Keyfob*) | `A949A004` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA (RENTAN)** |
| Kartu *Smart Card* / E-Money (*ISO 14443-4*) | `D341D43B` (4 B) | `ISO 14443-4 (SAK=0x28)` | Tidak berlaku (bukan Crypto-1) |

---

## Pemetaan Layanan Keamanan

| Layanan Keamanan | S1 | S2 | S3 | S4 |
| :--- | :---: | :---: | :---: | :---: |
| **Confidentiality** | ❌ | ❌ | ✅ | ✅ |
| **Integrity** | ❌ | ✅ | ✅ *(kanal)* | ✅ *(end-to-end)* |
| **Authentication** | ❌ | ✅ *(kunci)* | ✅ *(sertifikat)* | ✅ *(ganda)* |
| **Non-repudiation** | ❌ | ❌ | ❌ | ❌ *(shared symmetric key HMAC)* |

---

## Tampilan Web Dashboard

![Web Dashboard Log Akses](docs/screenshots/dashboard_log_akses.png)

---

## Struktur Repositori

```text
UAS_Kriptografi/
├── broker/
│   ├── generate_certs.py      # Generator CA & Server TLS (RSA-2048) + ca_cert.h
│   ├── mosquitto.conf         # Konfigurasi dual listener (1883 & 8883 TLS)
│   └── start_broker.ps1       # Launcher Mosquitto broker lokal
├── dashboard/
│   ├── .env.example           # Template koneksi MySQL & MQTT
│   ├── init_db.sql            # Skema MySQL (3 tabel + 1 view)
│   ├── setup_db.py            # Inisialisasi database otomatis
│   ├── app.py                 # Backend FastAPI + Paho MQTT + HMAC verifier
│   └── static/index.html      # Web Dashboard real-time + Export CSV
├── firmware/
│   ├── esp32s3_rfid_audit/    # Audit UID plaintext & default key MIFARE Classic
│   └── esp32s3_rfid_security/ # Firmware utama S1–S4 (config.example.h disediakan)
├── tests/
│   ├── attack_tests.py        # Simulasi Spoofing, Tampering, Replay (S1–S4)
│   ├── manual_hmac_verify.py  # Verifikasi perhitungan manual HMAC-SHA256 (RFC 2104)
│   └── plot_results.py        # Generator grafik matplotlib (300 DPI)
└── docs/
    ├── charts/                # 3 grafik perbandingan hasil benchmark
    ├── screenshots/           # Screenshot Dashboard, phpMyAdmin, & audit RC522
    ├── Uji Wireshark/         # Capture paket S1–S4 (1883 plaintext & 8883 TLS)
    ├── wiring_diagram.png     # Skema rangkaian perangkat keras
    ├── WIRESHARK_GUIDE.md     # Panduan capture Wireshark
    ├── OUTLINE_MODEL_B.md     # Kerangka laporan & checklist rubrik
    └── BAB_IV_HASIL_DAN_PEMBAHASAN.md
```

---

## Cara Menjalankan Ulang (Quick Start)

1. **Install dependensi Python**
   ```bash
   pip install -r requirements.txt
   ```
2. **Generate sertifikat TLS lokal**
   ```bash
   python broker/generate_certs.py --ip 192.168.137.1
   ```
   Salin `broker/certs/ca_cert.h` ke `firmware/esp32s3_rfid_security/ca_cert.h`.
3. **Konfigurasi database & jalankan backend**
   - Salin `dashboard/.env.example` → `dashboard/.env` (sesuaikan `DB_PORT`, `DB_USER`, `DB_PASSWORD`, dan `HMAC_SECRET_KEY`).
   - Pastikan MySQL (Laragon/XAMPP) aktif, lalu jalankan:
     ```bash
     python dashboard/setup_db.py
     ```
   - Jalankan Mosquitto (`broker/start_broker.ps1`) dan FastAPI:
     ```bash
     cd dashboard && uvicorn app:app --host 0.0.0.0 --port 8000
     ```
   - Buka **http://127.0.0.1:8000**.
4. **Flash firmware ESP32-S3**
   - Salin `firmware/esp32s3_rfid_security/config.example.h` → `config.h`, isi SSID, password Wi-Fi, IP laptop, dan `HMAC_SECRET_KEY_HEX` yang sama dengan `dashboard/.env`.
   - Upload via Arduino IDE atau `arduino-cli` (`esp32:esp32:esp32s3`).
   - Kontrol lewat Serial Monitor (`115200` baud): `s1`, `s2`, `s3`, `s4`, `tap`, `batch 30`, `status`.
5. **Jalankan verifikasi & grafik**
   ```bash
   python tests/manual_hmac_verify.py
   python tests/attack_tests.py
   python tests/plot_results.py
   ```
