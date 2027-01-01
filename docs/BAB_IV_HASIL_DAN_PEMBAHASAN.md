# BAB IV — HASIL DAN PEMBAHASAN *(Kerangka & Data Eksperimen Tersinkronisasi)*

**Judul Artikel:**
> **ANALISIS KEAMANAN TRANSMISI DATA RFID: EVALUASI KOMBINASI TLS DAN HMAC-SHA256 PADA KOMUNIKASI MQTT BERBASIS ESP32-S3**

> **Catatan Etika Akademik (Model B Ketentuan 7):**
> Dokumen ini memuat **data pengukuran nyata, tabel, daftar gambar, bukti penelusuran, dan poin fakta teknis** dari sistem `d:\UAS_Kriptografi` yang telah disinkronkan dengan hasil audit teknis. Kembangkan poin-poin analisis menjadi **kalimat pembahasan dengan bahasamu sendiri**.

---

## 4.1 Implementasi Perangkat Keras, Arsitektur & Audit Media RFID

- **Gambar 4.1 — Skema Rangkaian Perangkat Keras**: [wiring_diagram.png](file:///d:/UAS_Kriptografi/docs/wiring_diagram.png)
- **Gambar 4.2 — Foto Rangkaian Fisik**:
  - Mode Standby (*Selamat Datang*): [hardware_standby.jpg](file:///d:/UAS_Kriptografi/docs/hardware_standby.jpg)
  - Akses Diterima (`TERVERIFIKASI`): [hardware_verified.jpg](file:///d:/UAS_Kriptografi/docs/hardware_verified.jpg)
  - Akses Ditolak (`AKSES DITOLAK`): [hardware_denied.jpg](file:///d:/UAS_Kriptografi/docs/hardware_denied.jpg)

| Komponen | Antarmuka | Pin ESP32-S3-DevKitC-1 | Keterangan |
| :--- | :--- | :--- | :--- |
| **OLED SSD1306 0.96"** (Blue-Yellow) | I2C (`0x3C`) | `SDA=GPIO4`, `SCL=GPIO5`, `VCC=3V3` | Standby *Selamat Datang* → Hasil 3 dtk |
| **RFID-RC522** (`VersionReg=0xB2`) | SPI (FSPI) | `RST=GPIO9`, `SS=GPIO10`, `MOSI=GPIO11`, `SCK=GPIO12`, `MISO=GPIO13`, `VCC=3V3` | Pin 4 (`IRQ`) tidak dipakai |
| **Passive Buzzer** | PWM (`tone()`) | `(+)=GPIO6`, `(-)=GND` | Nada tinggi (`ALLOW`), nada rendah 2× (`DENY`) |
| **LED RGB WS2812 Bawaan** | Internal | `GPIO 48` | S1=Putih, S2=Kuning, S3=Biru, S4=Ungu, ALLOW=Hijau, DENY=Merah |

Jaringan & arsitektur eksperimen:
- **Access Point**: Windows Mobile Hotspot `IRUL 7282` (`2.4 GHz`, `WPA2-PSK`, adapter `Local Area Connection* 2`)
- **Mosquitto Broker v2.1.4**: `192.168.137.1` — Port `1883` (Plaintext S1/S2) & Port `8883` (TLS *server-only* S3/S4), konfigurasi anonim (`allow_anonymous true`, tanpa ACL, `require_certificate false`).
- **ESP32-S3 (`esp32s3-01`)**: `192.168.137.164` (`MAC: 8C-BF-EA-1D-D2-90`)
- **Backend & Database**: FastAPI (`http://127.0.0.1:8000`) bertindak sebagai **MQTT subscriber** ke `192.168.137.1:1883` (lokal tanpa TLS) dan menyimpan log ke MySQL Laragon (`127.0.0.1:3308`, database `rfid_security_db`).

### Hasil Audit Kelemahan 3 Media RFID (RC522)

- **Screenshot Serial Monitor Audit**: [audit_rc522_serial.png](file:///d:/UAS_Kriptografi/docs/screenshots/audit_rc522_serial.png)

| No | Media RFID (13,56 MHz) | UID (Plaintext) | Tipe / SAK | Hasil Uji *Default Key* (`FF..FF`, Sektor 0–3) | Temuan Keamanan |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | Kartu RFID MIFARE Classic 1K (*Card*) | `F5E4D605` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA** | UID plaintext & sektor rentan *default key* Crypto-1 |
| 2 | Keyfob RFID MIFARE Classic 1K (*Keyfob*) | `A949A004` (4 B) | `MIFARE 1KB (SAK=0x08)` | **4/4 TERBUKA** | UID plaintext & sektor rentan *default key* Crypto-1 |
| 3 | Kartu *Smart Card* / E-Money | `D341D43B` (4 B) | `Unknown / SAK=0x28` | **Tidak diuji** *(di luar cabang `isMifareClassic`)* | UID tetap terbaca *plaintext*; autentikasi sektor tidak diuji (keterbatasan skrip audit) |

---

## 4.2 Bukti Penelusuran Sertifikat TLS & Konfigurasi Keamanan (Model B Poin 3a)

- **Gambar 4.3 — Sertifikat X.509 (`server.crt`)**: [server_crt_openssl.png](file:///d:/UAS_Kriptografi/docs/server_crt_openssl.png)
  - **Subject**: `CN=192.168.137.1, O=UAS Kriptografi IoT Lab, L=Cilacap, ST=Jawa Tengah, C=ID`
  - **Issuer**: `CN=ESP32-S3 RFID Local CA`
  - **Public Key**: `RSA-2048` | **Signature Algorithm**: `SHA256withRSA`
  - **Subject Alternative Names (SAN)**: `192.168.137.1`, `192.168.18.9`, `127.0.0.1`, `localhost`
  - **SHA-256 Fingerprint (`server.crt`)**: `44:98:AA:EA:91:98:52:B5:D0:84:BC:BE:55:AD:55:26:29:D3:4A:22:B2:7C:96:31:8C:35:4A:B8:5C:63:6B:8B`
- **Konfigurasi Broker (`mosquitto.conf`)**: [mosquitto.conf](file:///d:/UAS_Kriptografi/broker/mosquitto.conf) (`listener 1883` plaintext, `listener 8883` TLS dengan batas minimum `tls_version tlsv1.2`, `allow_anonymous true`, `require_certificate false`).
- **Verifikasi Sesi TLS Aktual ESP32-S3 (Wireshark `Server Hello` pada port `8883`)**:
  - **Gambar 4.3b — Wireshark `Server Hello` Sesi ESP32-S3**: [s4_wireshark_tls_server_hello.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/s4_wireshark_tls_server_hello.png) *(versi asli tanpa kotak tanda: [s4_wireshark_tls_server_hello_raw.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/s4_wireshark_tls_server_hello_raw.png))*
  - **Versi TLS Ternegosiasi (ESP32-S3 ↔ Broker)**: **`TLS 1.2 (0x0303)`**
  - **Cipher Suite Ternegosiasi**: **`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)`** (*ECDHE* key exchange, *RSA-2048* server auth, *AES-256-GCM* AEAD encryption, *SHA-384* PRF)
  - **Compression Method**: `null (0)`
- **Verifikasi Kapabilitas TLS Broker (OpenSSL dari laptop)**: mendukung hingga `TLSv1.3` (`TLS_AES_256_GCM_SHA384`), sedangkan klien mikrokontroler ESP32-S3 (`WiFiClientSecure` / mbedTLS) menegosiasikan **`TLS 1.2`** dengan *cipher suite* **`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`**.

---

## 4.3 Tampilan Sistem Monitoring & Database MySQL Laragon

- **Gambar 4.4 — Web Dashboard Tab `Log Akses (S1–S4)`**: [dashboard_log_akses.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_log_akses.png)
- **Gambar 4.5 — Web Dashboard Tab `Log Uji Serangan` (12 Kasus)**: [dashboard_log_serangan.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_log_serangan.png)
- **Gambar 4.6 — Web Dashboard Tab `Kartu Terdaftar` (3 Kartu)**: [dashboard_kartu_terdaftar.png](file:///d:/UAS_Kriptografi/docs/screenshots/dashboard_kartu_terdaftar.png)
- **Gambar 4.7 — phpMyAdmin Laragon (`rfid_security_db`)**:
  - View `v_scenario_summary`: [phpmyadmin_v_scenario_summary.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_v_scenario_summary.png)
  - Tabel `access_logs`: [phpmyadmin_access_logs.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_access_logs.png)
  - Tabel `attack_logs`: [phpmyadmin_attack_logs.png](file:///d:/UAS_Kriptografi/docs/screenshots/phpmyadmin_attack_logs.png)

> **Penjelasan perbedaan angka antara View phpMyAdmin / Dashboard (`n = 34`) dan Tabel 4.4 (`n = 30`):**
> View `v_scenario_summary` (yang juga dipakai kartu ringkasan Dashboard) menghitung **seluruh baris** pada `access_logs`, termasuk **4 baris uji serangan** per skenario dari `esp32s3-attacker` (`attack_tests.py` mengirim nilai *dummy* `mem_used_bytes = 0` pada *spoofing* dan `42000` pada *tampering/replay*, sehingga rata-rata RAM pada view tampak lebih rendah, mis. S1 `103,5 KB`). Sebaliknya, **Tabel 4.4** dan **3 grafik `matplotlib`** memfilter murni `WHERE device_id = 'esp32s3-01'` (`n = 30` per skenario) agar mencerminkan pengukuran perangkat keras ESP32-S3 tanpa bias skrip serangan.

---

## 4.4 Hasil Pengujian Kuantitatif (`30` Pengiriman Otomatis `batch 30` per Skenario, `n = 120`)

Pengujian kuantitatif dijalankan melalui perintah **`batch 30`** pada ESP32-S3 (`esp32s3-01`) dengan UID tetap `F5E4D605` (pembacaan fisik RC522 tidak ikut diukur dalam 120 pengiriman otomatis ini).

| Skenario | Port | Avg Payload JSON (B) | Avg Waktu HMAC Lokal (µs) | Avg Baseline Heap RAM (B) | Hasil Akses |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `103.70 B` | `0.00 µs` | `113,129.87 B` | 30/30 `ALLOW` |
| **S2** (HMAC-SHA256) | `1883` | `223.00 B` | `201.07 µs` | `113,396.00 B` | 30/30 `ALLOW` |
| **S3** (Server-Only TLS) | `8883` | `104.00 B` | `0.00 µs` | `152,476.00 B` | 30/30 `ALLOW` |
| **S4** (TLS + HMAC) | `8883` | `223.70 B` | `199.97 µs` | `152,484.00 B` | 30/30 `ALLOW` |

- **Gambar 4.8 — Grafik Perbandingan Ukuran Payload JSON**: [payload_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/payload_comparison.png)
- **Gambar 4.9 — Grafik Perbandingan Waktu Komputasi HMAC-SHA256 Lokal**: [hmac_time_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/hmac_time_comparison.png)
- **Gambar 4.10 — Grafik Perbandingan Baseline Heap RAM ESP32-S3**: [memory_comparison.png](file:///d:/UAS_Kriptografi/docs/charts/memory_comparison.png)

**Poin Pembahasan Utama (tulis ulang dengan kalimat sendiri):**
- **Payload JSON aplikasi**: penambahan field `ts`, `nonce`, dan `hmac` (64 karakter hex) menaikkan ukuran payload JSON lapisan aplikasi dari `~104 B` menjadi `~223 B` (`+~119 B`; sudah termasuk field telemetri `hmac_us` dan `mem_used_bytes`, bukan total byte *on-the-wire*).
- **Waktu komputasi HMAC lokal**: eksekusi `mbedtls_md_hmac` pada ESP32-S3 rata-rata **`~200 µs` (`0,2 ms`)**. *(Catatan: latensi handshake TLS dan waktu tempuh end-to-end tidak diukur pada eksperimen ini.)*
- **Memori Heap dasar (*baseline heap*)**: `mem_used_bytes` diukur sebelum serialisasi JSON dan komputasi HMAC, sehingga merepresentasikan *baseline heap* sesi aktif. Kenaikan **`~+39,3 KB`** dari `S1/S2` (`~113,1 KB`) ke `S3/S4` (`~152,5 KB`) secara valid menunjukkan beban memori sesi TLS (mbedTLS & verifikasi sertifikat RSA-2048), sedangkan selisih kecil `S1→S2` (`+266 B`) bukan ukuran puncak (*peak*) alokasi sementara HMAC.

---

## 4.5 Hasil Pengujian Wireshark (*Follow TCP Stream*) & Serial Monitor per Skenario

- **S1 (`1883` Plaintext)**:
  - Wireshark (*Follow TCP Stream*, UID & topik terbaca *plaintext*): [s1_wireshark_tcp_stream.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S1/s1_wireshark_tcp_stream.png)
  - Serial Monitor ESP32-S3: [s1_serial_monitor.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S1/s1_serial_monitor.png)
- **S2 (`1883` HMAC-SHA256)**:
  - Wireshark (*Follow TCP Stream*, UID, `ts`, `nonce`, dan `hmac` terbaca *plaintext*): [s2_wireshark_tcp_stream.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S2/s2_wireshark_tcp_stream.png)
  - Serial Monitor ESP32-S3: [s2_serial_monitor.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S2/s2_serial_monitor.png)
- **S3 (`8883` Server-Only TLS)**:
  - Wireshark (*Follow TCP Stream*, aliran *ciphertext* biner tidak terbaca): [s3_wireshark_tcp_stream.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S3/s3_wireshark_tcp_stream.png)
  - Serial Monitor ESP32-S3: [s3_serial_monitor.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S3/s3_serial_monitor.png)
- **S4 (`8883` TLS + HMAC-SHA256)**:
  - Wireshark (*Server Hello* — `TLS 1.2 (0x0303)`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`): [s4_wireshark_tls_server_hello.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/s4_wireshark_tls_server_hello.png)
  - Wireshark (*Follow TCP Stream*, aliran *ciphertext* biner tidak terbaca): [s4_wireshark_tcp_stream.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/s4_wireshark_tcp_stream.png)
  - Serial Monitor ESP32-S3: [s4_serial_monitor.png](file:///d:/UAS_Kriptografi/docs/Uji%20Wireshark/S4/s4_serial_monitor.png)

---

## 4.6 Model Ancaman & Hasil Pengujian Serangan Terkontrol (`tests/attack_tests.py`)

Simulasi dijalankan oleh **klien MQTT anonim/tak sah** (`esp32s3-attacker`, bukan penyerang *on-path* / MITM aktif) dengan **1× pengujian per jenis serangan** di tiap skenario (`12` kasus total). Pada `S3` dan `S4`, klien uji membuka sesi TLS ke port `8883` (dimungkinkan karena `allow_anonymous true` & `require_certificate false`) dan membangun pesan uji berdasarkan pengetahuan format JSON.

| Skenario | Port | Spoofing (1×) | Tampering (1×) | Replay (1×) |
| :--- | :---: | :---: | :---: | :---: |
| **S1** (Plaintext) | `1883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S2** (HMAC-SHA256) | `1883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |
| **S3** (Server-Only TLS) | `8883` | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) | `BYPASSED` (`ALLOW`) |
| **S4** (TLS + HMAC) | `8883` | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) | **`BLOCKED`** (`DENY`) |

- **Poin Pembahasan**: Pada `S1` & `S3`, seluruh serangan klien anonim (6/6) lolos karena broker tidak mengautentikasi klien dan tidak ada verifikasi integritas/kesegaran di lapisan aplikasi. Pada `S2` & `S4`, seluruh serangan (6/6) ditolak oleh verifikasi `HMAC-SHA256` (`hmac.compare_digest`) dan deteksi duplikasi `nonce`.

---

## 4.7 Contoh Perhitungan Manual HMAC-SHA256 (Model B Poin 3c)

Untuk memudahkan penelusuran manual, contoh menggunakan potongan data kecil (UID 8 byte + kunci 14 byte), sedangkan implementasi sistem menggunakan string kanonik 6 field (`device_id|scenario|uid|seq|ts|nonce`) dan kunci laboratorium 32 byte (256-bit).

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
| **Kerahasiaan (*Confidentiality*)** | Tidak | Tidak | **Ya** | **Ya** | TLS mengenkripsi trafik port `8883` dari penyadap pasif. |
| **Integritas (*Integrity*)** | Tidak | **Ya** (aplikasi) | **Ya** (kanal) | **Ya** (kanal + aplikasi) | Verifikasi `HMAC-SHA256` melindungi integritas muatan di lapisan aplikasi. |
| **Otentikasi (*Authentication*)** | Tidak | **Ya** (kunci HMAC) | **Hanya Server** (*server-only TLS*) | **Ya** (server TLS + kunci HMAC) | Karena broker anonim (`allow_anonymous true`, `require_certificate false`), S3 tidak mengautentikasi klien. |
| **Nir-penyangkalan (*Non-repudiation*)** | Tidak | Tidak | Tidak | **TIDAK TERPENUHI** | Server dan ESP32-S3 berbagi kunci simetris HMAC yang sama (*shared secret*), sehingga secara kriptografis belum dapat membuktikan kepada pihak ketiga siapa pembuat pesan. |

- **Kelemahan Tersisa**:
  1. Belum memenuhi ***Non-repudiation*** (kunci simetris bersama).
  2. **Broker anonim tanpa ACL** (`allow_anonymous true`, `require_certificate false`).
  3. **Topik sinkronisasi waktu (`rfid/system/time`) dan respons (`rfid/response/esp32s3-01`) belum diautentikasi HMAC**, sehingga klien tak sah berpotensi menggeser jam atau memalsukan respon `ALLOW` di level perangkat.
  4. **Kunci laboratorium tersimpan di flash** ESP32-S3 tanpa *Flash Encryption* / *Secure Boot*.
  5. **Keterbatasan kartu fisik**: MIFARE Classic rentan *default key* & kloning UID; autentikasi sektor pada kartu `SAK=0x28` belum diuji.
- **Rekomendasi Perbaikan**: aktifkan **mTLS** (`require_certificate true`) + ACL topik di Mosquitto, autentikasi balik topik waktu & respons, aktifkan **ESP32 Flash Encryption & Secure Boot v2**, terapkan tanda tangan asimetris **ECDSA P-256 / Ed25519** untuk *non-repudiation*, serta migrasi media kartu ke **MIFARE DESFire EV2/EV3** atau **NTAG 424 DNA**.
