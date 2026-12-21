# SiberTrace

[![Go Version](https://shields.io)](https://go.dev)
[![Zero Dependencies](https://shields.io)](#instalasi--build)
[![License](https://shields.io)](LICENSE)
[![Status](https://shields.io)](#batasan--catatan-teknis)

**SiberTrace** adalah perangkat baris perintah (CLI) dan antarmuka terminal interaktif (TUI) berkinerja tinggi untuk **triase infrastruktur URL** dan **analisis statis APK** dalam investigasi forensik digital. Dirancang sebagai *first-responder triage tool* tanpa dependensi eksternal, SiberTrace menjaga integritas barang bukti sejak detik pertama melalui mekanisme *chain of custody* kriptografis.

> ⚠️ **Catatan Status (Prototipe):** Kalibrasi skor risiko dan pemetaan MITRE ATT&CK masih dalam tahap pengembangan serta belum divalidasi terhadap *dataset* sampel terverifikasi. Gunakan hasil pemindaian sebagai alat bantu triase analis, bukan sebagai satu-satunya dasar vonis forensik.

---

## Daftar Isi
- [Fitur Utama](#fitur-utama)
- [Arsitektur Proyek](#arsitektur-proyek)
- [Instalasi & Build](#instalasi--build)
- [Panduan Penggunaan](#panduan-penggunaan)
- [Pengujian (Testing)](#pengujian-testing)
- [Batasan & Catatan Teknis](#batasan--catatan-teknis)
- [Keamanan & Etika Penggunaan](#keamanan--etika-penggunaan)
- [Lisensi](#lisensi)

---

## Fitur Utama

### 1. Triase Infrastruktur URL
* **Resolusi DNS Paralel:** Mengambil catatan `A`, `AAAA`, `CNAME`, `NS`, `MX`, dan `TXT` secara bersamaan.
* **Pelacakan Rantai Redirect:** Mengikuti pengalihan HTTP manual hingga maksimal 5 *hop* dengan mencatat kode status, *header* `Server`, dan `X-Powered-By` di setiap lompatan.
* **Inspeksi Sertifikat TLS:** Mengekstrak informasi *subject*, *issuer*, masa berlaku, dan status kepercayaan sertifikat.
* **Geolokasi & ASN:** Pemetaan lokasi server dan *Autonomous System Number* melalui layanan [ip-api.com](http://ip-api.com) (tanpa memerlukan *API key*).

### 2. Analisis Statis APK & Arsip Terenkripsi
* **Hashing Barang Bukti Awal:** Menghitung *hash* MD5 dan SHA-256 berkas secara otomatis sebelum proses pemindaian dimulai.
* **Pemindaian Streaming Efisien:** Memindai isi kontainer ZIP menggunakan *sliding window* dengan penggunaan memori konstan per entri.
* **Parser AXML Biner Asli:** Membaca deklarasi izin berbahaya langsung dari struktur biner `AndroidManifest.xml` tanpa mengandalkan pustaka pihak ketiga.
* **Deteksi Indikator Lokal & C2:** Mengekstrak token dan *endpoint* Bot Telegram, URL eksternal, alamat IPv4 publik tertanam, serta pola nomor telepon Indonesia.
* **Pemetaan MITRE ATT&CK:** Mengaitkan setiap izin dan indikator berbahaya ke matriks taktik/teknik **MITRE ATT&CK (Enterprise & Mobile)**.
* **Skor Risiko Terbobot (0–100):** Menggunakan pembatasan skor per sumbu (*axis-capped scoring*) agar kemunculan ratusan URL normal tidak langsung memicu skor bahaya maksimal.
* **Dekripsi ZIP di Memori:** Mendukung arsip terenkripsi **ZipCrypto** dan **WinZip AES-256** (batas *payload* 100 MB di RAM tanpa menyentuh *disk*). Mencoba kata sandi dari argumen `--password` secara berurutan, diikuti kata sandi standar sampel malware (`infected`, `malware`, `virus`), serta menyensor kata sandi dari seluruh log dan laporan.

### 3. Chain of Custody Kriptografis
* **Log Audit Berantai Hash:** Setiap eksekusi perintah dicatat ke `~/.sibertrace/audit.jsonl` dengan tautan kriptografis (`prev_hash` dan `entry_hash`) sehingga manipulasi baris log dapat langsung terdeteksi.
* **Berkas Sidecar Bukti:** Setiap laporan yang diekspor dilengkapi berkas `<laporan>.custody.json` yang memuat SHA-256 laporan, *Run ID*, dan referensi entri log audit.

### 4. Dashboard TUI Interaktif
* Antarmuka layar penuh berbasis terminal yang dilengkapi tab **Indikator**, **Izin/DNS**, **Audit Chain**, dan **Timeline**.
* Mendukung fitur pencarian langsung, pengurutan, filter tingkat keparahan (*severity*), pengelompokan per *host*, *pivoting*, serta ekspor instan ke format **Markdown** atau **CSV**.

---

## Arsitektur Proyek

SiberTrace dibangun menggunakan struktur standar Go tanpa dependensi eksternal (*zero external dependencies*):

```text
sibertrace/
├── cmd/sibertrace/        # Entry point CLI & routing sub-perintah (url, apk, tui, verify)
├── internal/
│   ├── scanner/           # Mesin resolusi DNS, pelacak HTTP redirect, TLS, & geolokasi
│   ├── apk/               # Streaming ZIP, dekripsi ZipCrypto/AES-256, parser AXML, & regex
│   ├── report/            # Kalkulasi skor, pemetaan MITRE ATT&CK, & ekspor MD/JSON/CSV
│   ├── custody/           # Manajemen log audit berantai hash & generator sidecar JSON
│   └── tui/               # Komponen antarmuka dashboard terminal layar penuh
└── pkg/models/            # Definisi struktur data hasil analisis
```

---

## Instalasi & Build

Pastikan **Go 1.23** atau versi yang lebih baru telah terpasang di sistem Anda.

```bash
# Clone repositori
git clone https://github.com
cd sibertrace

# Kompilasi menjadi single binary yang ringan
go build -trimpath -ldflags="-s -w" -o sibertrace ./cmd/sibertrace
```

---

## Panduan Penggunaan

### Perintah Dasar
```bash
# 1. Triase URL dan ekspor laporan ke Markdown serta JSON
./sibertrace url https://contoh.id --markdown hasil.md -o hasil.json

# 2. Analisis statis berkas APK
./sibertrace apk ./sampel.apk --markdown laporan.md

# 3. Analisis sampel di dalam arsip ZIP terenkripsi
./sibertrace apk ./arsip.zip --password infected

# 4. Buka hasil analisis di Dashboard TUI interaktif
./sibertrace tui ./sampel.apk

# 5. Verifikasi integritas laporan terhadap file sidecar custody
./sibertrace verify hasil.md

# 6. Verifikasi keutuhan seluruh rantai log audit
./sibertrace verify --chain
```

### Variabel Lingkungan (*Environment Variables*)
* `SIBERTRACE_AUDIT_LOG`: Menentukan jalur kustom penyimpanan log audit (default: `~/.sibertrace/audit.jsonl`).
* `NO_COLOR`: Menjalankan keluaran terminal tanpa kode warna ANSI.

---

## Pengujian (Testing)

Jalankan seluruh rangkaian *unit test* bawaan dengan perintah:

```bash
go test -v ./...
```

Cakupan pengujian saat ini meliputi: logika penilaian skor APK, enkripsi/dekripsi *round-trip* ZipCrypto, *parser* biner AXML, deteksi perubahan pada rantai log audit, aturan ekstraksi URL, serta validasi PBKDF2 terhadap vektor standar RFC 6070.

---

## Batasan & Catatan Teknis

* **Format Arsip:** Hanya mendukung kontainer ZIP (ZipCrypto dan WinZip AES). Format arsip `.7z` maupun `.rar` tidak didukung.
* **Analisis Statis Murni:** *String* atau muatan berbahaya yang dienkripsi, dipecah, atau dibentuk secara dinamis saat aplikasi berjalan (*runtime*) tidak akan terdeteksi.
* **Pemindaian DEX:** *Parser* struktur biner DEX belum tersedia; berkas `classes.dex` saat ini dipindai menggunakan pencocokan pola (*regex*) pada aliran *byte* mentah sehingga berpotensi memunculkan *false positive*.
* **Kompatibilitas AES:** Dekripsi WinZip AES *end-to-end* masih memerlukan pengujian tambahan menggunakan arsip uji yang dibuat langsung oleh utilitas `7z` standar.
* **Ketergantungan Layanan Eksternal:** Fitur geolokasi bergantung pada [ip-api.com](http://ip-api.com), di mana versi gratisnya menggunakan protokol HTTP dan ditujukan khusus untuk penggunaan non-komersial.

---

## Keamanan & Etika Penggunaan

1. **Otorisasi Hukum:** Gunakan perangkat ini hanya pada infrastruktur, tautan, atau barang bukti digital yang Anda miliki izin resmi atau kewenangan hukum untuk menganalisisnya.
2. **Isolasi Lingkungan:** Selalu jalankan analisis sampel mencurigakan di dalam lingkungan terisolasi (*Virtual Machine* atau *sandbox* tanpa akses ke jaringan produksi). Meskipun SiberTrace hanya membaca berkas secara statis, risiko eksekusi tidak sengaja oleh sistem operasi tetap ada.
3. **Kebersihan Repositori:** Jangan pernah mengunggah sampel *malware*, laporan insiden, atau log audit ke repositori publik (sudah dicegah secara bawaan melalui `.gitignore`).
4. **Privasi Log Audit:** Berkas `audit.jsonl` mencatat nama *host*, nama pengguna sistem (*user*), dan direktori kerja. Pastikan informasi sensitif tersebut telah disensor sebelum membagikan log ke pihak eksternal.

---

## Lisensi

Proyek ini didistribusikan di bawah lisensi **Apache License 2.0**. Lihat berkas [`LICENSE`](LICENSE) untuk informasi selengkapnya.
