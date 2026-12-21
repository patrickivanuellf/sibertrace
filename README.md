# SiberTrace

CLI triase infrastruktur URL dan analisis statis APK untuk investigasi forensik, dengan chain of custody yang bisa diverifikasi.

> **Status: prototipe.** Belum divalidasi terhadap dataset sampel terverifikasi. Gunakan sebagai alat bantu analis, bukan satu-satunya dasar keputusan.

## Fitur

**Triase URL**
- Resolusi DNS (A, AAAA, CNAME, NS, MX, TXT) secara paralel.
- Rantai redirect HTTP manual, maksimal 5 hop, dengan status, `Server`, dan `X-Powered-By` per hop.
- Sertifikat TLS: subject, issuer, masa berlaku, dan status kepercayaan.
- Geolokasi dan ASN melalui ip-api.com (tanpa API key).

**Analisis statis APK**
- Hash MD5 dan SHA-256 barang bukti sebelum pemindaian.
- Pemindaian ZIP secara streaming dengan sliding window, memori konstan per entri.
- Izin berbahaya dibaca dari `AndroidManifest.xml` melalui parser AXML (format biner Android).
- Indikator lain: token dan endpoint Telegram Bot, URL eksternal, IPv4 publik tertanam, dan nomor telepon Indonesia.
- Pemetaan MITRE ATT&CK (Enterprise dan Mobile) untuk setiap indikator dan izin.
- Skor risiko 0–100 dengan batas per sumbu, sehingga banyaknya URL tidak otomatis menjadi skor maksimal.

**Arsip ZIP terenkripsi**
- ZipCrypto dan WinZip AES-256 didukung.
- Percobaan password berurutan: `--password`, lalu `infected`, `malware`, `virus`.
- Payload dimuat ke memori (batas 100 MB) dan tidak ditulis ke disk.
- Password disensor di log audit dan tidak pernah masuk ke laporan.

**Chain of custody**
- Setiap eksekusi dicatat ke `~/.sibertrace/audit.jsonl` dengan hash berantai (`prev_hash` dan `entry_hash`).
- Setiap laporan mendapat sidecar `<laporan>.custody.json` berisi SHA-256, run ID, dan referensi entri audit.
- Perintah `verify` memeriksa isi laporan dan keutuhan rantai log.

**Dashboard TUI**
- Layar penuh dengan tab indikator, izin/DNS, audit chain, dan timeline.
- Pencarian, sortir, filter severity, pengelompokan per host, pivot, serta ekspor Markdown atau CSV.

## Batasan

- Arsip **7z tidak didukung**. Hanya ZIP (ZipCrypto dan WinZip AES).
- String yang **dienkripsi, dipecah, atau dibangun saat runtime tidak terdeteksi**. Analisis statis ini tidak menjalankan kode.
- **Parser DEX belum ada.** `classes.dex` masih dipindai dengan regex pada byte mentah, sehingga bisa menghasilkan false positive.
- Pemetaan MITRE dan bobot skor **belum dikalibrasi** terhadap dataset. Verifikasi manual sebelum dipakai di laporan resmi.
- Geolokasi bergantung pada ip-api.com, yang gratis hanya untuk penggunaan non-komersial dan memakai HTTP.
- Klaim kompatibilitas dekripsi ZIP masih perlu diuji dengan arsip buatan `zip` dan `7z` sungguhan.

## Build

```
go build -trimpath -ldflags="-s -w" -o sibertrace ./cmd/sibertrace
```

Persyaratan: Go 1.23 atau lebih baru. Tidak ada dependensi eksternal.

## Pemakaian

- Triase URL: `sibertrace url https://contoh.id --markdown hasil.md -o hasil.json`
- Analisis APK: `sibertrace apk ./sampel.apk --markdown laporan.md`
- Arsip ZIP terenkripsi: `sibertrace apk ./arsip.zip --password infected`
- Dashboard interaktif: `sibertrace tui ./sampel.apk`
- Verifikasi laporan: `sibertrace verify hasil.md`
- Verifikasi rantai log audit: `sibertrace verify --chain`

Variabel lingkungan `SIBERTRACE_AUDIT_LOG` menentukan lokasi log audit. `NO_COLOR` menonaktifkan warna.

## Uji

```
go test ./...
```

Test yang tersedia: skor APK, ZipCrypto (round-trip), parser AXML, deteksi perubahan pada log audit, aturan URL, dan PBKDF2 terhadap vektor RFC 6070. Dekripsi WinZip AES end-to-end masih perlu arsip uji dari `7z` sungguhan.

## Keamanan dan etika penggunaan

- Gunakan hanya pada target dan barang bukti yang Anda miliki izin atau kewenangan hukum untuk menganalisis.
- Jalankan analisis sampel berbahaya di lingkungan terisolasi (VM tanpa akses jaringan produksi). Analisis statis tidak menjalankan file, tetapi tetap berisiko jika file dibuka dengan aplikasi lain.
- Jangan menaruh sampel, laporan, atau log audit di repositori. `.gitignore` sudah mengecualikannya.
- Log audit mencatat host, user, dan path kerja. Sensor sebelum dibagikan.

## Struktur

```
cmd/sibertrace/        CLI: url, apk, tui, verify
internal/scanner/      DNS, HTTP, TLS, geolokasi, normalisasi URL
internal/apk/          pemindaian ZIP streaming, aturan regex, parser AXML, arsip terenkripsi
internal/report/       skor, verdict, pemetaan MITRE, ekspor Markdown/JSON/CSV
internal/custody/      log audit berantai hash dan sidecar
internal/tui/          dashboard layar penuh
pkg/models/            struktur data hasil
```

## Lisensi
