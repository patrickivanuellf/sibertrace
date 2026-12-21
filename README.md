# SiberTrace

CLI triase URL dan analisis statis APK untuk investigasi forensik.

## Fitur
- Triage URL: DNS, rantai redirect, sertifikat TLS, geolokasi/ASN.
- Analisis statis APK: indikator jaringan, izin berbahaya, pemetaan MITRE ATT&CK.
- Arsip ZIP terenkripsi (ZipCrypto dan WinZip AES-256), diproses di memori.
- Chain of custody: log audit berantai hash dan sidecar SHA-256 per laporan.

## Batasan
- Arsip 7z tidak didukung.
- String yang dienkripsi atau dibangun saat runtime tidak terdeteksi.
- Skor bersifat indikatif, bukan vonis. Keputusan tetap di tangan analis.
- Parser AXML dan DEX belum ada; izin dibaca dari byte mentah.

## Build
```bash
go build -trimpath -ldflags="-s -w" -o sibertrace ./cmd/sibertrace
```

## Pemakaian
```bash
./sibertrace url https://contoh.id -o hasil.json --markdown hasil.md
./sibertrace apk ./sampel.apk --markdown laporan.md
./sibertrace apk ./arsip.zip --password infected
./sibertrace tui ./sampel.apk
./sibertrace verify hasil.md
```

## Lisensi
Tentukan sendiri (MIT jika ingin terbuka).
