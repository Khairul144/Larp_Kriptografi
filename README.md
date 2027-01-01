# Analisis Keamanan Transmisi Data RFID: Evaluasi Kombinasi TLS dan HMAC-SHA256 pada Komunikasi MQTT Berbasis ESP32-S3

![ESP32-S3](https://img.shields.io/badge/Hardware-ESP32--S3--DevKitC--1-blue?style=flat-square)
![MQTT](https://img.shields.io/badge/Protocol-MQTT%20%2F%20MQTTS-orange?style=flat-square)
![Security](https://img.shields.io/badge/Security-Server--Only%20TLS%20%2B%20HMAC--SHA256-purple?style=flat-square)
![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20MySQL-green?style=flat-square)
![Wireshark](https://img.shields.io/badge/Analysis-Wireshark-1679A7?style=flat-square)

Prototipe eksperimental, *backend* monitoring, simulasi serangan terkontrol, dan dataset pengukuran untuk artikel ilmiah UAS Kriptografi Model B:

> **Analisis Keamanan Transmisi Data RFID: Evaluasi Kombinasi TLS dan HMAC-SHA256 pada Komunikasi MQTT Berbasis ESP32-S3**

---

## Arsitektur Sistem

```mermaid
flowchart LR
  CARD["3 Media RFID 13.56 MHz\n(MIFARE Classic 1K & SAK 0x28)"] --> RC522["RFID-RC522\n(SPI GPIO 9-13)"]
  RC522 --> ESP["ESP32-S3-DevKitC-1\nOLED I2C (GPIO 4-5) | Buzzer (GPIO 6)\nOnboard RGB (GPIO 48)"]
  ESP -- "S1/S2: MQTT 1883 (Plaintext)\nS3/S4: MQTTS 8883 (Server-Only TLS)" --> BROKER["Mosquitto Broker v2.1.4\n(192.168.137.1, allow_anonymous true)"]
  BROKER <-- "MQTT Subscriber\n192.168.137.1:1883 (lokal)" --> API["FastAPI Verifier\n(HMAC-SHA256 + Anti-Replay)"]
  API <--> DB["MySQL 8.0 (Laragon :3308)\nrfid_security_db"]
  API <--> DASH["Web Dashboard\n(http://127.0.0.1:8000)"]
  ATTACK["tests/attack_tests.py\n(Klien Anonim: Spoofing/Tampering/Replay)"] -.-> BROKER
  WS["Wireshark\n(Adapter Hotspot 192.168.137.1)"] -.-> BROKER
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

## Matriks 4 Skenario & Hasil Benchmark (`30` Pengiriman Otomatis `batch 30` per Skenario)

Pengukuran dilakukan langsung pada **ESP32-S3 fisik (`esp32s3-01`)** melalui perintah otomatis **`batch 30`** dengan UID tetap `F5E4D605` (`n = 30` per skenario, total `120` pengiriman sah; pembacaan fisik RC522 tidak ikut diukur pada benchmark ini dan diuji terpisah saat verifikasi fungsional serta capture Wireshark).

- **`Avg Payload (B)`**: ukuran muatan JSON lapisan aplikasi (`len(msg.payload)`), termasuk field telemetri `hmac_us` & `mem_used_bytes` (bukan total byte *on-the-wire* TCP/TLS).
- **`Avg HMAC (µs)`**: waktu komputasi HMAC-SHA256 lokal pada ESP32-S3 (bukan latensi *handshake* TLS maupun *end-to-end RTT*).
- **`Avg Baseline Heap RAM (B)`**: memori *heap* dasar terpakai (`ESP.getHeapSize() - ESP.getFreeHeap()`) sebelum serialisasi JSON & komputasi HMAC; menunjukkan kenaikan **`~+39,3 KB`** akibat sesi mbedTLS pada `S3`/`S4` (bukan beban puncak alokasi sementara HMAC).

| Skenario | Port | TLS (*Server-Only*) | HMAC-SHA256 | Anti-Replay (`ts` + `nonce`) | Avg Payload JSON (B) | Avg HMAC Lokal (µs) | Avg Baseline Heap (B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S1** (Baseline) | `1883` | ❌ | ❌ | ❌ | `103.70` | `0.00` | `113,129.87` |
| **S2** (HMAC Only) | `1883` | ❌ | ✅ | ✅ | `223.00` | `201.07` | `113,396.00` |
| **S3** (TLS Only) | `8883` | ✅ | ❌ | ❌ | `104.00` | `0.00` | `152,476.00` |
| **S4** (TLS + HMAC) | `8883` | ✅ | ✅ | ✅ | `223.70` | `199.97` | `152,484.00` |

> **Catatan perbedaan jumlah baris di phpMyAdmin / Dashboard (`n = 34`) vs Tabel & Grafik (`n = 30`):** View `v_scenario_summary` menampilkan seluruh baris termasuk 4 transaksi uji serangan per skenario (`esp32s3-attacker`, yang mengirim `mem_used_bytes` dummy `0`/`42000`), sedangkan grafik `tests/plot_results.py` dan tabel di atas memfilter murni `WHERE device_id = 'esp32s3-01'` (`n = 30`).

| Ukuran Payload JSON | Waktu Komputasi HMAC-SHA256 | Baseline Heap RAM ESP32-S3 |
| :---: | :---: | :---: |
| ![Payload](docs/charts/payload_comparison.png) | ![HMAC Time](docs/charts/hmac_time_comparison.png) | ![Memory](docs/charts/memory_comparison.png) |

---

## Model Ancaman & Hasil Uji Serangan Terkontrol (`tests/attack_tests.py`)

Model ancaman yang dievaluasi:
1. **Penyadap pasif (*passive eavesdropper*)**: memantau lalu lintas jaringan lokal lewat Wireshark untuk menguji kerahasiaan (*confidentiality*).
2. **Klien MQTT anonim / tak sah (`tests/attack_tests.py`)**: terhubung ke broker anonim (`allow_anonymous true`, `require_certificate false`) pada port `1883` (`S1`/`S2`) maupun `8883` (`S3`/`S4`, memakai `ca.crt`) untuk mengirim **1× kasus** *Spoofing*, *Tampering*, dan *Replay* per skenario (`12` kasus total). Serangan MITM aktif *on-path* berada di luar ruang lingkup eksperimen.

| Skenario | Port | Spoofing (1×) | Tampering (1×) | Replay (1×) |
| :--- | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S2** (HMAC-SHA256) | `1883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |
| **S3** (Server-Only TLS) | `8883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S4** (TLS + HMAC) | `8883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |

---

## Audit Kelemahan 3 Media RFID (13,56 MHz)

| Media RFID | UID (Plaintext) | Tipe / SAK | Uji *Default Key* `FF..FF` (Sektor 0–3) |
| :--- | :---: | :---: | :---: |
| Kartu RFID MIFARE Classic 1K (*Card*) | `F5E4D605` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA (RENTAN)** |
| Keyfob RFID MIFARE Classic 1K (*Keyfob*) | `A949A004` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA (RENTAN)** |
| Kartu *Smart Card* / E-Money | `D341D43B` (4 B) | `Unknown / SAK=0x28` | **Tidak diuji** *(skrip audit hanya menguji tipe MIFARE Classic murni)* |

---

## Pemetaan Layanan Keamanan

| Layanan Keamanan | S1 | S2 | S3 | S4 |
| :--- | :---: | :---: | :---: | :---: |
| **Confidentiality** | ❌ | ❌ | ✅ | ✅ |
| **Integrity** | ❌ | ✅ *(aplikasi)* | ✅ *(kanal transport)* | ✅ *(kanal + aplikasi)* |
| **Authentication** | ❌ | ✅ *(kunci HMAC)* | ⚠️ *(hanya server / server-only TLS)* | ✅ *(server TLS + kunci HMAC)* |
| **Non-repudiation** | ❌ | ❌ | ❌ | ❌ *(shared symmetric key HMAC)* |

---

## Verifikasi TLS Handshake Sesi ESP32-S3 (Wireshark `Server Hello`)

Capture Wireshark (`tls.handshake && tcp.port == 8883`) langsung pada sesi **ESP32-S3 ↔ Mosquitto (`192.168.137.1:8883`)** membuktikan negosiasi:
- **Protocol Version**: **`TLS 1.2 (0x0303)`**
- **Cipher Suite**: **`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)`** (*ECDHE* forward secrecy, *RSA-2048* cert, *AES-256-GCM* AEAD, *SHA-384*)
- **Compression Method**: `null (0)`

![Wireshark TLS Server Hello ESP32-S3](docs/Uji%20Wireshark/S4/s4_wireshark_tls_server_hello.png)

---

## Tampilan Web Dashboard

![Web Dashboard Log Akses](docs/screenshots/dashboard_log_akses.png)

---

## Struktur Repositori

```text
UAS_Kriptografi/
├── broker/
│   ├── generate_certs.py      # Generator CA & Server TLS (RSA-2048) + ca_cert.h
│   ├── mosquitto.conf         # Dual listener (1883 plaintext & 8883 TLS, allow_anonymous true)
│   └── start_broker.ps1       # Launcher Mosquitto broker lokal
├── dashboard/
│   ├── .env.example           # Template koneksi MySQL, MQTT, & placeholder HMAC_SECRET_KEY
│   ├── init_db.sql            # Skema MySQL (3 tabel + 1 view)
│   ├── setup_db.py            # Inisialisasi database otomatis
│   ├── app.py                 # FastAPI MQTT subscriber + HMAC-SHA256 & anti-replay verifier
│   └── static/index.html      # Web Dashboard real-time + Export CSV
├── firmware/
│   ├── esp32s3_rfid_audit/    # Audit UID plaintext & default key MIFARE Classic
│   └── esp32s3_rfid_security/ # Firmware utama S1–S4 (config.example.h disediakan)
├── tests/
│   ├── attack_tests.py        # Simulasi klien anonim: Spoofing, Tampering, Replay (S1–S4)
│   ├── manual_hmac_verify.py  # Verifikasi perhitungan manual HMAC-SHA256 (RFC 2104)
│   └── plot_results.py        # Generator grafik matplotlib (300 DPI, filter esp32s3-01)
└── docs/
    ├── charts/                # 3 grafik perbandingan hasil benchmark (n=30/skenario)
    ├── screenshots/           # Screenshot Dashboard, phpMyAdmin, & audit RC522
    ├── Uji Wireshark/         # S1–S4: s*_wireshark_tcp_stream.png & s*_serial_monitor.png
    ├── hardware_*.jpg         # Foto fisik rangkaian (standby, verified, denied)
    ├── server_crt_openssl.png # Bukti verifikasi sertifikat X.509 RSA-2048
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
3. **Konfigurasi `.env` & jalankan backend**
   - Salin `dashboard/.env.example` → `dashboard/.env`, lalu isi `HMAC_SECRET_KEY` dengan kunci laboratorium 64 karakter hex (256-bit) dan sesuaikan koneksi MySQL (`DB_PORT`, `DB_USER`, `DB_PASSWORD`).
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
