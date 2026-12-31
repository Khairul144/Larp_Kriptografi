# Kerangka Laporan Artikel Ilmiah — UAS Model B (Studi Kasus Implementasi Kriptografi)

**Judul Artikel:**
> *Analisis Keamanan Transmisi Data RFID pada Sistem Akses IoT Berbasis ESP32-S3: Evaluasi Kombinasi TLS dan HMAC-SHA256 pada Komunikasi MQTT*

Dokumen ini memetakan seluruh hasil eksperimen nyata di `d:\UAS_Kriptografi` agar **100% memenuhi rubrik UAS Model B** (Bukti 30%, Analisis 30%, Rujukan 20%, Penulisan 20%).

> [!IMPORTANT]
> **Etika Akademik (Ketentuan 7 Model B):**
> Seluruh narasi analisis, pembahasan, dan kesimpulan di artikel akhir **wajib ditulis sendiri dengan kalimatmu sendiri**. Gunakan hasil pengukuran, grafik, dan tabel di proyek ini sebagai data dukung risetmu.

---

## Sistematika Penulisan Artikel (Model B)

1. **Judul, Identitas Penulis, Abstrak (ID & EN), Kata Kunci**
2. **Pendahuluan**
   - Latar belakang kerentanan protokol IoT MQTT *plaintext* dan kartu RFID MIFARE (pembacaan UID plaintext & *default key*).
   - Tujuan penelitian: mengevaluasi efektivitas dan *overhead* kombinasi **TLS 1.2/1.3** dan **HMAC-SHA256 + anti-replay** pada ESP32-S3.
3. **Studi Literatur / Dasar Teori**
   - RFID RC522 & kelemahan MIFARE Classic (Crypto-1 / *default key* `FF..FF`), protokol MQTT/MQTTS, TLS (*Handshake*, ECDHE, RSA-2048, AES-GCM), dan konstruksi **HMAC-SHA256**.
4. **Metode & Perancangan Sistem**
   - Diagram alur penelitian (Studi Literatur → Perancangan → Implementasi Dasar → Audit Kartu → 4 Skenario → Uji Wireshark & Serangan → Analisis → Simpulan).
   - Diagram blok sistem (`docs/wiring_diagram.png`, arsitektur ESP32-S3 → Mosquitto → FastAPI → MySQL Laragon).
   - Matriks 4 Skenario (`S1` Plaintext 1883, `S2` HMAC 1883, `S3` TLS 8883, `S4` TLS+HMAC 8883).
   - Spesifikasi algoritma & panjang kunci **(Model B Poin 3b)**.
   - Satu contoh perhitungan manual HMAC-SHA256 **(Model B Poin 3c)**.
5. **Hasil Implementasi & Pengujian**
   - Bukti penelusuran sendiri **(Model B Poin 3a)**: rangkaian fisik, Serial Monitor audit RC522 (`FF..FF` terbuka), sertifikat X.509 (`ca.crt`/`server.crt`), `mosquitto.conf`, capture Wireshark S1–S4 (*Plaintext* vs *Server Hello Cipher Suite* vs *Encrypted Application Data*), Web Dashboard, dan phpMyAdmin (`rfid_security_db`).
   - Hasil pengujian kuantitatif `30x` per skenario (`docs/charts/*.png`: Payload byte, Waktu HMAC µs, Heap RAM byte).
   - Hasil 12 uji serangan terkontrol (`attack_tests.py`: Spoofing, Tampering, Replay).
6. **Analisis & Pembahasan (Tulis Sendiri!)**
   - Analisis perbandingan *overhead* payload, komputasi HMAC (µs), dan RAM antar skenario S1–S4.
   - **Pemetaan 4 Layanan Keamanan + Layanan yang Tidak Terpenuhi (Model B Poin 4b)**.
   - **Kelemahan Tersisa & Skenario Serangan (Model B Poin 4c)**.
   - **Rekomendasi Perbaikan (Model B Poin 4d)**.
7. **Simpulan**
8. **Daftar Pustaka (Gaya IEEE via Mendeley — Min. 7 Jurnal 2021–2026)**
9. **Lampiran Wajib**
   - Hasil lengkap cek kemiripan / plagiarisme (`<= 25%`).
   - Halaman terakhir: **Daftar Perangkat AI & Keperluannya**.

---

## Poin 3b: Tabel Identifikasi Algoritma & Panjang Kunci

| Lapisan / Komponen | Algoritma | Panjang Kunci / Parameter | Fungsi Keamanan |
| :--- | :--- | :--- | :--- |
| **Transport (TLS 1.2/1.3)** | Sertifikat CA & Server **RSA + SHA-256** | **2048-bit** (RSA) | Otentikasi identitas Mosquitto Broker pada ESP32-S3 |
| **Pertukaran Kunci & Sesi TLS** | **ECDHE** + **AES-128/256-GCM** | **128-bit / 256-bit** | Kerahasiaan (*Confidentiality*) & integritas kanal transport |
| **Aplikasi (Message Auth)** | **HMAC-SHA256** | Kunci simetris **256-bit** (32 byte), digest **256-bit** (64 hex) | Integritas payload, otentikasi sumber, & anti-tampering |
| **Anti-Replay** | Timestamp (`ts`) + Random `nonce` | Window ±30 detik + 64-bit random hex (16 char) | Mencegah serangan *Replay* paket lama |
| **Kartu Uji RFID** | MIFARE Classic (Crypto-1) | **48-bit** (`FF FF FF FF FF FF` default) | Objek audit kelemahan kartu fisik |

---

## Poin 3c: Contoh Perhitungan Manual HMAC-SHA256 (Terverifikasi `tests/manual_hmac_verify.py`)

Rumus baku RFC 2104:
$$\text{HMAC}(K, M) = H\Big((K' \oplus \text{opad}) \;\|\; H\big((K' \oplus \text{ipad}) \;\|\; M\big)\Big)$$

Data uji kecil:
- **Kunci pendek ($K$)**: `"KUNCI_UJI_RFID"` (`14 byte` = `4B554E43495F554A495F52464944`)
- **Pesan ($M$, UID pendek)**: `"A1B2C3D4"` (`8 byte` = `4131423243334434`)
- **Ukuran blok SHA-256 ($B$)**: `64 byte` (`512 bit`)

Langkah demi langkah:
1. **Padding kunci ($K'$)**: Tambahkan `50` byte `0x00` di belakang $K$ agar genap `64 byte`.
2. **XOR dengan `ipad` (`0x36` diulang 64x)**:
   - Contoh 4 byte awal: `0x4B^0x36=0x7D`, `0x55^0x36=0x63`, `0x4E^0x36=0x78`, `0x43^0x36=0x75`, dan byte ke-15..64 menjadi `0x36`.
3. **Inner Hash**: Hitung $\text{SHA256}((K' \oplus \text{ipad}) \| M)$ (total `72 byte`):
   - Hasil = `EA2E69A112DA76C7387EC7CF5D0CF5BF3DB0694F4CD94B3D877C13234C189164` (`32 byte`).
4. **XOR dengan `opad` (`0x5C` diulang 64x)**:
   - Contoh 4 byte awal: `0x4B^0x5C=0x17`, `0x55^0x5C=0x09`, `0x4E^0x5C=0x12`, `0x43^0x5C=0x1F`, dan byte ke-15..64 menjadi `0x5C`.
5. **Outer Hash (Final HMAC-SHA256)**: Hitung $\text{SHA256}((K' \oplus \text{opad}) \| \text{InnerHash})$ (total `96 byte`):
   - Hasil = **`9AC56209BA7B6AA9F2E06F3728579722D03A5D8CA85E90AC4158AA1D20DA5CA5`** (100% cocok dengan `hmac.new` Python).

---

## Poin 4b: Pemetaan 4 Layanan Keamanan (+ Layanan yang Tidak Terpenuhi)

| Layanan Keamanan | S1 (Plaintext) | S2 (HMAC Only) | S3 (TLS Only) | S4 (TLS + HMAC) | Penjelasan Teknis |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Kerahasiaan (*Confidentiality*)** | Tidak | Tidak | **Ya** | **Ya** | TLS mengenkripsi seluruh frame MQTT pada port `8883`; pada S1/S2 UID terbaca jelas di Wireshark. |
| **Integritas (*Integrity*)** | Tidak | **Ya** | **Ya** (kanal) | **Ya** (end-to-end) | S2 & S4 memverifikasi `HMAC-SHA256` di lapisan aplikasi sehingga modifikasi payload pasca-TLS juga terdeteksi. |
| **Otentikasi (*Authentication*)** | Tidak | **Ya** (shared secret) | **Ya** (server cert) | **Ya** (server cert + HMAC) | S4 memverifikasi identitas broker via `ca.crt` sekaligus otentikasi pengirim via kunci rahasia HMAC. |
| **Nir-penyangkalan (*Non-repudiation*)** | **Tidak** | **Tidak** | **Tidak** | **TIDAK TERPENUHI** | **Wajib ditegaskan di laporan**: Baik TLS maupun HMAC-SHA256 memakai kunci simetris bersama (*shared secret*) antara ESP32-S3 dan server. Karena server juga memiliki kunci `HMAC_SECRET_KEY`, server secara teoritis dapat memalsukan HMAC yang sama, sehingga secara kriptografis belum dapat membuktikan kepada pihak ketiga bahwa pesan pasti hanya dibuat oleh ESP32-S3. |

---

## Poin 4c & 4d: Kelemahan Tersisa & Rekomendasi Perbaikan

### Kelemahan Tersisa pada Sistem S4
1. **Tidak adanya *Non-repudiation*** akibat penggunaan kunci simetris HMAC bersama (*shared key*).
2. **Risiko ekstraksi kunci di Flash ESP32-S3**: Kunci `HMAC_SECRET_KEY_HEX` dan `WIFI_PASSWORD` tersimpan dalam *flash memory* standar tanpa enkripsi hardware.
3. **Otentikasi klien di level broker (Belum mTLS)**: Listener `8883` memakai `require_certificate false`, sehingga siapa pun di LAN dapat membuka sesi TLS dan mengirim trafik sampah ke broker sebelum ditolak backend Python.
4. **Keterbatasan kartu RFID fisik (UID Static / MIFARE Classic)**: Jika penyerang mengkloning UID fisik kartu ke kartu *magic UID changeable*, pembacaan di level RC522 tetap menghasilkan UID yang sama karena kartu MIFARE Classic tidak melakukan *challenge-response* kriptografis modern.

### Rekomendasi Perbaikan
1. Aktifkan **ESP32-S3 Flash Encryption & Secure Boot v2** untuk melindungi kunci privat dan `HMAC_SECRET_KEY` dari pembacaan fisik flash.
2. Terapkan **Mutual TLS (mTLS)** (`require_certificate true` di Mosquitto) dengan sertifikat klien unik per node IoT.
3. Tambahkan **Tanda Tangan Digital Asimetris (ECDSA P-256 / Ed25519)** bila sistem membutuhkan layanan *Non-repudiation* yang kuat.
4. Migrasi kartu RFID dari MIFARE Classic ke **MIFARE DESFire EV2/EV3** atau **NTAG 424 DNA** (autentikasi AES-128 & *rolling SUN message*) untuk mencegah kloning UID.

---

## Poin 5f: Pencarian Rujukan Jurnal IEEE (Min. 7 Jurnal 2021–2026)

Topik kunci untuk dicari di Google Scholar / IEEE Xplore / ScienceDirect / SINTA lalu dimasukkan ke **Mendeley (Citation Style: IEEE)**:
1. Keamanan protokol **MQTT dengan TLS/SSL pada perangkat IoT / ESP32** (evaluasi latensi, *memory*, atau *overhead*).
2. Implementasi **HMAC-SHA256** untuk integritas & anti-tampering pesan IoT ringan.
3. Pencegahan serangan **Replay / Spoofing / MITM** pada MQTT menggunakan *timestamp* dan *nonce*.
4. Kerentanan **RFID MIFARE Classic / RC522** (cloning UID, Crypto-1, atau *default key*).
5. Analisis performa keamanan jaringan IoT menggunakan **Wireshark**.

---

## Ketentuan Halaman Terakhir: Pengungkapan Penggunaan Alat AI (Template Siap Pakai)

> **Pernyataan Penggunaan Alat Bantu Kecerdasan Buatan (AI)**
>
> Dalam penyusunan prototipe teknis dan naskah artikel ini, penulis menggunakan alat bantu AI (**Antigravity / Gemini**) secara terbatas sesuai ketentuan akademik hanya untuk:
> 1. **Perbaikan tata bahasa dan ejaan (EYD/KBBI)** pada draf naskah yang ditulis sendiri oleh penulis.
> 2. **Penelusuran kata kunci rujukan literatur ilmiah** yang selanjutnya diverifikasi dan dikelola sendiri oleh penulis melalui Mendeley.
> 3. **Alat bantu pemrograman dan otomasi uji teknis** (skrip sertifikat TLS, firmware ESP32-S3, backend FastAPI + MySQL Laragon, skrip uji serangan, serta generator grafik visualisasi hasil ukur).
>
> Seluruh pengambilan data pengukuran, penangkapan paket Wireshark, analisis keamanan, pemetaan layanan kriptografi, serta kesimpulan ilmiah dilakukan dan ditulis secara mandiri oleh penulis.
