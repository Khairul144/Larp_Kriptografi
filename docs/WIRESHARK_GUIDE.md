# Panduan Pengujian & Capture Wireshark (UAS Model B)

Panduan ini disusun khusus untuk mengambil **bukti penelusuran paket (poin 3a)** dan **analisis keamanan jaringan** pada sistem akses RFID berbasis ESP32-S3 (`192.168.137.164`) menuju Mosquitto Broker (`192.168.137.1`).

---

## 1. Persiapan Capture di Wireshark

1. Buka aplikasi **Wireshark** (Run as Administrator disarankan jika adapter belum muncul).
2. Pilih interface jaringan **Mobile Hotspot Windows** tempat ESP32-S3 terhubung:
   - **`Local Area Connection* 2`** *(Microsoft Wi-Fi Direct Virtual Adapter #2 — IP `192.168.137.1`)*.
3. Masukkan **Display Filter** di bar atas Wireshark:
   - Filter umum (semua skenario): `tcp.port == 1883 || tcp.port == 8883`
   - Filter khusus **S1 & S2** (Plaintext MQTT): `mqtt && tcp.port == 1883`
   - Filter khusus **S3 & S4** (Encrypted MQTTS / TLS): `tls && tcp.port == 8883`

---

## 2. Daftar Screenshot Wajib per Skenario (S1–S4)

Pastikan Mosquitto Broker (`start_broker.ps1`) dan Dashboard (`uvicorn app:app`) aktif, lalu buka **Serial Monitor (`COM3`, 115200 baud)** untuk berpindah skenario secara langsung (`s1`, `s2`, `s3`, `s4`) dan tap kartu fisik `F5E4D605`.

### Skenario S1 — Plaintext MQTT (Port `1883`)
1. Ketik `s1` di Serial Monitor, lalu mulai *Capture* Wireshark (filter `mqtt && tcp.port == 1883`).
2. Tempelkan kartu RFID `F5E4D605` 1x.
3. Cari paket **`Publish Message`** ke topik `rfid/access/S1`.
4. **Screenshot yang diambil**:
   - Panel detail **MQTT Protocol → Message**: perlihatkan bahwa `uid: "F5E4D605"` dan seluruh JSON terbaca **100% plaintext** tanpa proteksi kerahasiaan maupun integritas.

### Skenario S2 — MQTT + HMAC-SHA256 + Anti-Replay (Port `1883`)
1. Ketik `s2` di Serial Monitor, mulai *Capture* Wireshark (filter `mqtt && tcp.port == 1883`).
2. Tempelkan kartu RFID `F5E4D605` 1x.
3. Klik paket **`Publish Message`** ke topik `rfid/access/S2`.
4. **Screenshot yang diambil**:
   - Perlihatkan **UID tetap terbaca plaintext** (karena tanpa TLS), tetapi sekarang disertai field `ts`, `nonce`, dan signature `hmac` 64 karakter hex (256-bit) untuk menjamin **integritas** dan **anti-replay**.

### Skenario S3 — MQTTS / TLS 1.2+ Only (Port `8883`)
1. Ketik `s3` di Serial Monitor **setelah** Wireshark aktif memfilter `tls && tcp.port == 8883` *(penting: nyalakan capture sebelum mengetik `s3` supaya **TLS Handshake** terekam!)*.
2. Tempelkan kartu RFID `F5E4D605` 1x.
3. **Screenshot yang diambil (2 gambar)**:
   - **Gambar A (Cipher Suite — Model B poin 3a)**: Klik paket **`Server Hello`** → buka `Transport Layer Security → TLSv1.2 Record Layer → Handshake Protocol: Server Hello → Cipher Suite` (mis. `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` atau sesuai negosiasi mbedTLS ESP32-S3).
   - **Gambar B (Encrypted Payload)**: Klik paket **`Application Data`** saat kartu di-tap → tunjukkan isi data berupa *Encrypted Application Data* (UID tidak dapat dibaca penyerang/sniffer).

### Skenario S4 — MQTTS / TLS + HMAC-SHA256 (Port `8883`)
1. Ketik `s4` di Serial Monitor saat Wireshark aktif memfilter `tls && tcp.port == 8883`.
2. Tempelkan kartu RFID `F5E4D605` 1x.
3. **Screenshot yang diambil**:
   - Paket **`Application Data`** pada port `8883`: menunjukkan bahwa **payload MQTT beserta field `hmac`, `ts`, dan `nonce` terenkripsi penuh** di kanal transport (*Confidentiality* oleh TLS + *Integrity/Authentication/Anti-Replay* oleh HMAC-SHA256).

---

## 3. Cara Mengukur Total Paket & Byte Trafik di Wireshark

Untuk tabel perbandingan trafik jaringan per transaksi (1x tap kartu hingga balasan server `ALLOW`):
1. Klik kanan salah satu paket pada transaksi yang diuji → pilih **Follow → TCP Stream** (atau **Statistics → Conversations → TCP**).
2. Catat dari jendela *Conversations*:
   - **Packets** (jumlah frame TCP/MQTT/TLS bolak-balik pada 1 transaksi tap, atau dari *Connect + Publish + Puback + Response*).
   - **Bytes** (total ukuran paket di wire dalam byte).
3. Bandingkan hasil `S1` vs `S2` vs `S3` vs `S4`:
   - `S1`: paling ringan, nol overhead kriptografi.
   - `S2`: tambahan ukuran payload dari `ts`, `nonce`, dan `hmac` (~105 byte JSON ekstra).
   - `S3`: overhead handshake TLS saat koneksi awal (~10–15 paket untuk ClientHello/ServerHello/Certificate/KeyExchange) + record header TLS per paket Application Data.
   - `S4`: gabungan overhead TLS + payload HMAC-SHA256.

---

## 4. Bukti Tambahan yang Disarankan untuk Bab Implementasi & Pengujian

1. **Output Sertifikat TLS** (jalankan di terminal untuk screenshot):
   ```powershell
   & "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" x509 -in "d:\UAS_Kriptografi\broker\certs\server.crt" -noout -text
   ```
2. **Konfigurasi Broker**: screenshot `d:\UAS_Kriptografi\broker\mosquitto.conf` & log terminal Mosquitto saat ESP32-S3 konek ke port `8883`.
3. **Foto Rangkaian Fisik**: foto ESP32-S3 + RC522 + OLED SSD1306 (menampilkan `TERVERIFIKASI` & `AKSES DITOLAK`) + RGB `GPIO 48` + Buzzer.
4. **Database & Dashboard**: screenshot `phpMyAdmin` (`localhost/phpmyadmin`, database `rfid_security_db`: `access_logs`, `attack_logs`, `v_scenario_summary`) dan Web Dashboard (`http://127.0.0.1:8000`).
