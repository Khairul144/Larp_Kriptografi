# BAB IV — HASIL DAN PEMBAHASAN *(Kerangka & Data Eksperimen Siap Pakai)*

> **Catatan Etika Akademik (Model B Ketentuan 7):**
> Dokumen ini memuat **data pengukuran nyata, tabel, daftar gambar, bukti penelusuran, dan poin fakta teknis** dari sistem `d:\UAS_Kriptografi`. Sebelum dikumpulkan, kembangkan poin-poin analisis menjadi **kalimat pembahasan dengan bahasamu sendiri**.

---

## 4.1 Implementasi Perangkat Keras dan Arsitektur Sistem

- **Gambar 4.1 — Skema Rangkaian Perangkat Keras**: [wiring_diagram.png](file:///d:/UAS_Kriptografi/docs/wiring_diagram.png)
- **Gambar 4.2 — Foto Rangkaian Fisik**:
  - Mode Standby (*Selamat Datang*): [Standbay mode.jpg](file:///d:/UAS_Kriptografi/docs/Standbay%20mode.jpg)
  - Akses Diterima (`TERVERIFIKASI`): [Verifikasi.jpg](file:///d:/UAS_Kriptografi/docs/Verifikasi.jpg)
  - Akses Ditolak (`AKSES DITOLAK`): [Tetot.jpg](file:///d:/UAS_Kriptografi/docs/Tetot.jpg)

| Komponen | Antarmuka | Pin ESP32-S3-DevKitC-1 | Keterangan |
| :--- | :--- | :--- | :--- |
| **OLED SSD1306 0.96"** (Blue-Yellow) | I2C (`0x3C`) | `SDA=GPIO4`, `SCL=GPIO5`, `VCC=3V3` | Standby *Selamat Datang* → Hasil 3 dtk |
| **RFID-RC522** (`VersionReg=0xB2`) | SPI (FSPI) | `RST=GPIO9`, `SS=GPIO10`, `MOSI=GPIO11`, `SCK=GPIO12`, `MISO=GPIO13`, `VCC=3V3` | Pin 4 (`IRQ`) tidak dipakai |
| **Passive Buzzer** | PWM (`tone()`) | `(+)=GPIO6`, `(-)=GND` | Nada tinggi (`ALLOW`), nada rendah 2× (`DENY`) |
| **LED RGB WS2812 Bawaan** | Internal | `GPIO 48` | S1=Putih, S2=Kuning, S3=Biru, S4=Ungu, ALLOW=Hijau, DENY=Merah |

Jaringan eksperimen:
- **Access Point**: Windows Mobile Hotspot `IRUL 7282` (`2.4 GHz`, `WPA2-PSK`, adapter `Local Area Connection* 2`)
- **Mosquitto Broker v2.1.4**: `192.168.137.1` — Port `1883` (Plaintext S1/S2) & Port `8883` (TLS 1.2/1.3 S3/S4)
- **ESP32-S3 (`esp32s3-01`)**: `192.168.137.164` (`MAC: 8C-BF-EA-1D-D2-90`)
- **Backend & Database**: FastAPI (`http://127.0.0.1:8000`) + MySQL Laragon (`127.0.0.1:3308`, database `rfid_security_db`)

---

### Hasil Audit Kelemahan 3 Kartu Uji (RC522)

- **Screenshot Serial Monitor**: [audit_rc522_serial.png](file:///d:/UAS_Kriptografi/docs/screenshots/audit_rc522_serial.png)
- **Foto 3 Media RFID Uji**: [audit_rc522_kartu_uji.jpg](file:///d:/UAS_Kriptografi/docs/screenshots/audit_rc522_kartu_uji.jpg)

| No | Media RFID (13,56 MHz) | UID (Plaintext) | Tipe / SAK | Hasil Uji *Default Key* (`FF..FF`, Sektor 0–3) | Temuan Keamanan |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | Kartu RFID MIFARE Classic 1K (*Card*) | `F5E4D605` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA** | Rentan pembacaan & duplikasi sektor (Crypto-1) |
| 2 | Keyfob RFID MIFARE Classic 1K (*Keyfob*) | `A949A004` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA** | Rentan pembacaan & duplikasi sektor (Crypto-1) |
| 3 | Kartu *Smart Card* / E-Money (*ISO 14443-4*) | `D341D43B` (4 B) | `Unknown / ISO 14443-4 (SAK=0x28)` | Tidak berlaku (bukan Classic) | UID tetap terbaca *plaintext*, tetapi tidak bisa dibuka dengan *default key* Crypto-1 |

---

## 4.2 Bukti Penelusuran Sertifikat TLS & Konfigurasi Keamanan (Model B Poin 3a)

- **Gambar 4.3 — Sertifikat X.509 (`server.crt`)**: [Server.crt .png](file:///d:/UAS_Kriptografi/docs/Server.crt%20.png) *(file teks: [server.crt](file:///d:/UAS_Kriptografi/docs/server.crt))*
  - **Subject**: `CN=192.168.137.1, O=UAS Kriptografi IoT Lab, L=Cilacap, ST=Jawa Tengah, C=ID`
  - **Issuer**: `CN=ESP32-S3 RFID Local CA`
  - **Public Key**: `RSA-2048` | **Signature Algorithm**: `SHA256withRSA`
  - **Subject Alternative Names (SAN)**: `192.168.137.1`, `192.168.18.9`, `127.0.0.1`, `localhost`
  - **SHA-256 Fingerprint (`server.crt`)**: `44:98:AA:EA:91:98:52:B5:D0:84:BC:BE:55:AD:55:26:29:D3:4A:22:B2:7C:96:31:8C:35:4A:B8:5C:63:6B:8B`
- **Gambar 4.4 — Konfigurasi Broker (`mosquitto.conf`)**: [mosquitto.conf](file:///d:/UAS_Kriptografi/broker/mosquitto.conf) (`listener 1883` plaintext, `listener 8883` TLS `tlsv1.2`, `require_certificate false`).
- **Gambar 4.5 — Verifikasi Cipher Suite OpenSSL (TLSv1.3)**: `Protocol: TLSv1.3`, `Ciphersuite: TLS_AES_256_GCM_SHA384`, `Verification: OK`.

---

## 4.3 Tampilan Sistem Monitoring & Database MySQL Laragon

- **Gambar 4.6 — Web Dashboard Tab `Log Akses (S1–S4)`**: [dashboard_log_akses.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_log_akses.png)
- **Gambar 4.7 — Web Dashboard Tab `Log Uji Serangan` (12 Kasus)**: [dashboard_log_serangan.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_log_serangan.png)
- **Gambar 4.8 — Web Dashboard Tab `Kartu Terdaftar` (3 Kartu)**: [dashboard_kartu_terdaftar.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_kartu_terdaftar.png)
- **Gambar 4.9 — phpMyAdmin Laragon (`rfid_security_db`)**:
  - View `v_scenario_summary`: [phpmyadmin_v_scenario_summary.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_v_scenario_summary.png)
  - Tabel `access_logs`: [phpmyadmin_access_logs.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_access_logs.png)
  - Tabel `attack_logs`: [phpmyadmin_attack_logs.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_attack_logs.png)

*(Kartu terdaftar di sistem: `A1B2C3D4` = Kartu Uji 1, `DEADBEEF` = Kartu Simulasi, `F5E4D605` = Kartu Fisik Utama; kartu uji tidak terdaftar: `A949A004`.)*

---

## 4.4 Hasil Pengujian Kuantitatif (30× per Skenario, `n = 120` Transaksi Sah `esp32s3-01`)

| Skenario | Port | Avg Payload (Byte) | Avg Waktu HMAC (µs) | Avg Heap RAM (Byte) | Hasil Akses |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `103.70 B` | `0.00 µs` | `113,129.87 B` | 30/30 `ALLOW` |
| **S2** (HMAC-SHA256) | `1883` | `223.00 B` | `201.07 µs` | `113,396.00 B` | 30/30 `ALLOW` |
| **S3** (TLS 1.2/1.3) | `8883` | `104.00 B` | `0.00 µs` | `152,476.00 B` | 30/30 `ALLOW` |
| **S4** (TLS + HMAC) | `8883` | `223.70 B` | `199.97 µs` | `152,484.00 B` | 30/30 `ALLOW` |

- **Gambar 4.10 — Grafik Perbandingan Ukuran Payload MQTT**: [payload_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/payload_comparison.png)
- **Gambar 4.11 — Grafik Perbandingan Waktu Komputasi HMAC-SHA256**: [hmac_time_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/hmac_time_comparison.png)
- **Gambar 4.12 — Grafik Perbandingan Penggunaan Memori Heap RAM**: [memory_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/memory_comparison.png)

**Poin Pembahasan Utama (tulis ulang dengan kalimat sendiri):**
- Penambahan **HMAC-SHA256 + `ts` + `nonce`** meningkatkan ukuran payload dari `~104 B` menjadi `~223 B` (+`~119 B`, atau ~+115%).
- Waktu komputasi **HMAC-SHA256** pada ESP32-S3 sangat cepat (`~200 µs` / `0,2 ms`), tidak terasa mengganggu pengalaman *tap* pengguna.
- Tambahan memori RAM akibat **HMAC** sangat kecil (`~266 B` dari S1 ke S2, `~8 B` dari S3 ke S4).
- Tambahan memori RAM terbesar berasal dari **TLS (mbedTLS)** sebesar **`~39,3 KB`** (`113,1 KB` → `152,5 KB`), karena buffer sesi TLS dan verifikasi sertifikat RSA-2048.

---

## 4.5 Hasil Pengujian Wireshark per Skenario

*(Ikuti langkah pada [WIRESHARK_GUIDE.md](file:///d:/UAS_Kriptografi/docs/WIRESHARK_GUIDE.md) menggunakan interface `Local Area Connection* 2`)*

- **Gambar 4.13 — Capture S1 (`1883` Plaintext)**:
  - [Screenshot 2026-12-31 134256.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S1/Screenshot%202026-12-31%20134256.png)
  - [Screenshot 2026-12-31 134321.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S1/Screenshot%202026-12-31%20134321.png)
- **Gambar 4.14 — Capture S2 (`1883` HMAC-SHA256)**:
  - [Screenshot 2026-12-31 134423.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S2/Screenshot%202026-12-31%20134423.png)
  - [Screenshot 2026-12-31 134510.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S2/Screenshot%202026-12-31%20134510.png)
- **Gambar 4.15 — Capture S3 (`8883` TLS Only)**:
  - [Screenshot 2026-12-31 134600.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S3/Screenshot%202026-12-31%20134600.png)
  - [Screenshot 2026-12-31 134613.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S3/Screenshot%202026-12-31%20134613.png)
- **Gambar 4.16 — Capture S4 (`8883` TLS + HMAC-SHA256)**:
  - [Screenshot 2026-12-31 134706.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/Screenshot%202026-12-31%20134706.png)
  - [Screenshot 2026-12-31 134728.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/Screenshot%202026-12-31%20134728.png)

---

## 4.6 Hasil Pengujian Serangan Terkontrol (`tests/attack_tests.py`)

| Skenario | Port | Spoofing | Tampering | Replay |
| :--- | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S2** (HMAC-SHA256) | `1883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |
| **S3** (TLS Only) | `8883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S4** (TLS + HMAC) | `8883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |

- **Poin Pembahasan**: Pada `S1` & `S3`, seluruh serangan aplikasi (6/6) berhasil menembus validasi server karena tidak ada pemeriksaan integritas pesan (`HMAC`) maupun anti-replay (`ts`/`nonce`). Pada `S2` & `S4`, seluruh serangan (6/6) berhasil ditolak oleh verifikasi `HMAC-SHA256` (`hmac.compare_digest`) dan pengecekan `nonce` unik.

---

## 4.7 Contoh Perhitungan Manual HMAC-SHA256 (Model B Poin 3c)

Data uji kecil (`tests/manual_hmac_verify.py`):
- Kunci $K = \text{"KUNCI\_UJI\_RFID"}$ (`14 byte`), Pesan $M = \text{"A1B2C3D4"}$ (`8 byte`), Blok $B = 64\text{ byte}$.
1. **Padding kunci ($K'$)** → tambahkan `50` byte `0x00` hingga `64 byte`.
2. **`K' XOR ipad (0x36)`** → `7D6378757F69637C...3636`.
3. **Inner Hash** $\text{SHA256}((K' \oplus \text{ipad}) \| M)$ → `EA2E69A112DA76C7387EC7CF5D0CF5BF3DB0694F4CD94B3D877C13234C189164`.
4. **`K' XOR opad (0x5C)`** → `1709121F15030916...5C5C`.
5. **Outer Hash (HMAC-SHA256)** $\text{SHA256}((K' \oplus \text{opad}) \| \text{InnerHash})$ → **`9AC56209BA7B6AA9F2E06F3728579722D03A5D8CA85E90AC4158AA1D20DA5CA5`** (*VERIFIED: 100% MATCH* dengan `hmac.new` Python).

---

## 4.8 Pemetaan 4 Layanan Keamanan, Kelemahan Tersisa & Rekomendasi (Model B Poin 4b–4d)

| Layanan Keamanan | S1 | S2 | S3 | S4 | Ringkasan |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Kerahasiaan (*Confidentiality*)** | Tidak | Tidak | **Ya** | **Ya** | TLS mengenkripsi trafik port `8883`. |
| **Integritas (*Integrity*)** | Tidak | **Ya** | **Ya** (kanal) | **Ya** (end-to-end) | Verifikasi `HMAC-SHA256` di lapisan aplikasi. |
| **Otentikasi (*Authentication*)** | Tidak | **Ya** (kunci) | **Ya** (sertifikat) | **Ya** (ganda) | Sertifikat broker + kunci rahasia HMAC. |
| **Nir-penyangkalan (*Non-repudiation*)** | Tidak | Tidak | Tidak | **TIDAK TERPENUHI** | Server dan ESP32-S3 berbagi kunci simetris HMAC yang sama, sehingga secara kriptografis tidak membuktikan ke pihak ketiga siapa pembuat pesan sebenarnya. |

- **Kelemahan Tersisa**: (1) belum *non-repudiation*, (2) kunci rahasia masih di flash tanpa *Flash Encryption*, (3) belum **mTLS** (`require_certificate false`), (4) UID statis MIFARE Classic masih rentan kloning fisik.
- **Rekomendasi Perbaikan**: aktifkan **ESP32 Flash Encryption & Secure Boot v2**, terapkan **mTLS**, gunakan tanda tangan asimetris **ECDSA P-256 / Ed25519** untuk *non-repudiation*, dan migrasi kartu ke **MIFARE DESFire EV2/EV3** atau **NTAG 424 DNA**.
