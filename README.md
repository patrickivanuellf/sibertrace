<div align="center">

# SiberTrace

**Triase infrastruktur URL dan analisis statis APK untuk investigasi forensik digital,<br>langsung dari terminal.**

[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![Dependencies](https://img.shields.io/badge/Dependensi-0-2EA44F?style=for-the-badge)](#instalasi--build)
[![License](https://img.shields.io/badge/Lisensi-Apache_2.0-0969DA?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototipe-D29922?style=for-the-badge)](#batasan--catatan-teknis)

[Fitur](#fitur-utama) •
[Instalasi](#instalasi--build) •
[Penggunaan](#panduan-penggunaan) •
[Batasan](#batasan--catatan-teknis) •
[Etika](#keamanan--etika-penggunaan)

</div>

---

SiberTrace adalah CLI dan TUI interaktif berkinerja tinggi yang dirancang sebagai *first-responder triage tool* tanpa dependensi eksternal. Integritas barang bukti dijaga sejak detik pertama melalui *chain of custody* kriptografis.

> [!WARNING]
> **Status prototipe.** Kalibrasi skor risiko dan pemetaan MITRE ATT&CK masih dikembangkan dan belum divalidasi terhadap *dataset* sampel terverifikasi. Gunakan hasil pemindaian sebagai alat bantu triase analis, **bukan satu-satunya dasar vonis forensik**.

## Sekilas Alur Kerja

```mermaid
flowchart LR
    A[URL] --> C[Triase infrastruktur]
    B[APK / ZIP] --> H[Hash MD5 + SHA-256] --> D[Analisis statis]
    C --> E[Laporan MD / JSON / CSV]
    D --> E
    E --> F[Sidecar custody]
    F --> G[(Log audit berantai hash)]
```

---

## Fitur Utama

### Triase Infrastruktur URL

| Kemampuan | Detail |
|---|---|
| **Resolusi DNS paralel** | Mengambil catatan `A`, `AAAA`, `CNAME`, `NS`, `MX`, dan `TXT` secara bersamaan |
| **Rantai redirect** | Mengikuti pengalihan HTTP manual hingga 5 *hop*, mencatat kode status serta *header* `Server` dan `X-Powered-By` di tiap lompatan |
| **Sertifikat TLS** | Mengekstrak *subject*, *issuer*, masa berlaku, dan status kepercayaan |
| **Geolokasi & ASN** | Memetakan lokasi server dan ASN lewat [ip-api.com](http://ip-api.com), tanpa *API key* |

### Analisis Statis APK & Arsip Terenkripsi

- **Hashing bukti awal:** MD5 dan SHA-256 dihitung otomatis sebelum pemindaian dimulai.
- **Pemindaian streaming:** isi ZIP dipindai dengan *sliding window*, memori konstan per entri.
- **Parser AXML biner asli:** izin berbahaya dibaca langsung dari struktur biner `AndroidManifest.xml`, tanpa pustaka pihak ketiga.
- **Deteksi indikator lokal & C2:** token dan *endpoint* Bot Telegram, URL eksternal, IPv4 publik tertanam, serta pola nomor telepon Indonesia.
- **Pemetaan MITRE ATT&CK:** setiap izin dan indikator berbahaya dikaitkan ke taktik/teknik Enterprise & Mobile.
- **Skor risiko terbobot (0–100):** *axis-capped scoring*, sehingga ratusan URL normal tidak langsung memicu skor maksimal.
- **Dekripsi ZIP di memori:** mendukung **ZipCrypto** dan **WinZip AES-256**, batas *payload* 100 MB di RAM tanpa menyentuh *disk*. Kata sandi dari `--password` dicoba lebih dulu, lalu kata sandi standar sampel malware (`infected`, `malware`, `virus`). Kata sandi disensor dari seluruh log dan laporan.

### Chain of Custody Kriptografis

- **Log audit berantai hash:** setiap eksekusi dicatat ke `~/.sibertrace/audit.jsonl` dengan tautan `prev_hash` dan `entry_hash`, sehingga manipulasi baris log dapat langsung terdeteksi.
- **Berkas sidecar bukti:** setiap laporan ekspor dilengkapi `<laporan>.custody.json` berisi SHA-256 laporan, *Run ID*, dan referensi entri log audit.

### Dashboard TUI Interaktif

- Antarmuka layar penuh dengan tab **Indikator**, **Izin/DNS**, **Audit Chain**, dan **Timeline**.
- Pencarian langsung, pengurutan, filter *severity*, pengelompokan per *host*, *pivoting*, dan ekspor instan ke **Markdown** atau **CSV**.

---

## Instalasi & Build

**Prasyarat:** Go **1.23** atau lebih baru.

```bash
# Clone repositori (ganti <username> dengan pemilik repo)
git clone https://github.com/<username>/sibertrace.git
cd sibertrace

# Kompilasi menjadi single binary yang ringan
go build -trimpath -ldflags="-s -w" -o sibertrace ./cmd/sibertrace
```

---

## Panduan Penggunaan

### Perintah Dasar

```bash
# 1. Triase URL, ekspor ke Markdown dan JSON
./sibertrace url https://contoh.id --markdown hasil.md -o hasil.json

# 2. Analisis statis APK
./sibertrace apk ./sampel.apk --markdown laporan.md

# 3. Analisis sampel dalam ZIP terenkripsi
./sibertrace apk ./arsip.zip --password infected

# 4. Buka Dashboard TUI interaktif
./sibertrace tui ./sampel.apk

# 5. Verifikasi integritas laporan terhadap sidecar custody
./sibertrace verify hasil.md

# 6. Verifikasi keutuhan seluruh rantai log audit
./sibertrace verify --chain
```

### Variabel Lingkungan

| Variabel | Fungsi | Default |
|---|---|---|
| `SIBERTRACE_AUDIT_LOG` | Jalur kustom penyimpanan log audit | `~/.sibertrace/audit.jsonl` |
| `NO_COLOR` | Keluaran terminal tanpa kode warna ANSI | tidak diset |

---

## Arsitektur Proyek

Struktur standar Go, *zero external dependencies*:

```text
sibertrace/
├── cmd/sibertrace/     # Entry point CLI & routing sub-perintah (url, apk, tui, verify)
├── internal/
│   ├── scanner/        # Resolusi DNS, pelacak redirect HTTP, TLS, & geolokasi
│   ├── apk/            # Streaming ZIP, dekripsi ZipCrypto/AES-256, parser AXML, & regex
│   ├── report/         # Kalkulasi skor, pemetaan MITRE ATT&CK, & ekspor MD/JSON/CSV
│   ├── custody/        # Log audit berantai hash & generator sidecar JSON
│   └── tui/            # Komponen dashboard terminal layar penuh
└── pkg/models/         # Definisi struktur data hasil analisis
```

---

## Pengujian (Testing)

```bash
go test -v ./...
```

Cakupan saat ini: logika skor APK, enkripsi/dekripsi *round-trip* ZipCrypto, *parser* AXML biner, deteksi perubahan pada rantai log audit, aturan ekstraksi URL, serta validasi PBKDF2 terhadap vektor standar RFC 6070.

---

## Batasan & Catatan Teknis

| Area | Batasan |
|---|---|
| **Format arsip** | Hanya ZIP (ZipCrypto dan WinZip AES). `.7z` dan `.rar` tidak didukung |
| **Analisis statis murni** | *String* atau muatan yang dienkripsi, dipecah, atau dibentuk saat *runtime* tidak terdeteksi |
| **Pemindaian DEX** | Belum ada *parser* DEX; `classes.dex` dipindai dengan *regex* pada *byte* mentah, berpotensi *false positive* |
| **Kompatibilitas AES** | Dekripsi WinZip AES *end-to-end* masih perlu diuji dengan arsip buatan utilitas `7z` standar |
| **Layanan eksternal** | Geolokasi bergantung pada [ip-api.com](http://ip-api.com); versi gratisnya memakai HTTP dan khusus penggunaan non-komersial |

---

## Keamanan & Etika Penggunaan

> [!IMPORTANT]
> Gunakan hanya pada infrastruktur, tautan, atau barang bukti digital yang Anda miliki izin resmi atau kewenangan hukum untuk menganalisisnya.

- **Isolasi lingkungan:** selalu analisis sampel mencurigakan di *Virtual Machine* atau *sandbox* tanpa akses ke jaringan produksi. SiberTrace hanya membaca berkas secara statis, tetapi risiko eksekusi tidak sengaja oleh sistem operasi tetap ada.
- **Triase URL bersifat aktif:** resolusi DNS, pelacakan redirect, dan inspeksi TLS menghubungi infrastruktur target, sehingga alamat IP Anda dapat tercatat di sana. Gunakan jaringan investigasi yang sesuai.
- **Kebersihan repositori:** jangan mengunggah sampel *malware*, laporan insiden, atau log audit ke repositori publik (sudah dicegah secara bawaan lewat `.gitignore`).
- **Privasi log audit:** `audit.jsonl` mencatat nama *host*, nama pengguna sistem, dan direktori kerja. Sensor informasi sensitif sebelum membagikan log ke pihak eksternal.

---

## Lisensi

Didistribusikan di bawah **Apache License 2.0**. Lihat berkas [`LICENSE`](LICENSE).
