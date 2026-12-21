package apk

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/md5" //nolint:gosec // MD5 dipakai sebagai identifier integritas standar forensik
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"

	"sibertrace/pkg/models"
)

const (
	// MaxPayloadBytes adalah batas ukuran APK di dalam arsip (100 MB), sebagai pelindung zip bomb.
	MaxPayloadBytes = 100 << 20
	// maxContainerBytes adalah batas ukuran arsip itu sendiri. Arsip tidak dimuat penuh ke memori.
	maxContainerBytes = 2 << 30
	// DefaultPassword adalah password default arsip riset.
	DefaultPassword = "infected"
)

// builtinPasswords adalah daftar password riset standar yang dicoba setelah --password.
var builtinPasswords = []string{"infected", "malware", "virus"}

var (
	ErrNoPayload        = errors.New("tidak ada entri .apk di dalam arsip")
	ErrPasswordNotFound = errors.New("tidak ada password yang cocok")
	ErrTooLarge         = errors.New("ukuran melebihi batas aman")
	errWrongPassword    = errors.New("password salah")
	errBadData          = errors.New("data tidak valid")
)

// PasswordList menggabungkan password dari flag dengan daftar riset standar tanpa duplikat.
func PasswordList(extra string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range append([]string{extra}, builtinPasswords...) {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// AnalyzeTarget memindai APK langsung dari disk, atau arsip ZIP terenkripsi secara in-memory.
// Untuk ZIP, hanya entri .apk pertama yang dimuat ke memori. Tidak ada byte yang ditulis ke disk.
func AnalyzeTarget(ctx context.Context, path string, passwords []string) (*models.APKReport, error) {
	if !strings.EqualFold(filepath.Ext(path), ".zip") {
		return Analyze(ctx, path)
	}
	return analyzeArchive(ctx, path, passwords)
}

func analyzeArchive(ctx context.Context, path string, passwords []string) (*models.APKReport, error) {
	f, err := os.Open(path) // hanya baca
	if err != nil {
		return nil, fmt.Errorf("buka arsip: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("baca info arsip: %w", err)
	}
	if fi.Size() > maxContainerBytes {
		return nil, fmt.Errorf("%w: arsip lebih dari %d byte", ErrTooLarge, maxContainerBytes)
	}

	ch, err := hashStream(ctx, f)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("kembali ke awal arsip: %w", err)
	}

	zr, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("buka %s sebagai ZIP: %w", path, err)
	}

	entry := firstAPK(zr)
	if entry == nil {
		return nil, ErrNoPayload
	}
	if entry.UncompressedSize64 > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: %s mendeklarasikan %d byte", ErrTooLarge, entry.Name, entry.UncompressedSize64)
	}

	payload, cipher, err := loadEntry(entry, passwords)
	if err != nil {
		return nil, fmt.Errorf("entri %s: %w", entry.Name, err)
	}

	rep := newReport(path, hashBytes(payload))
	rep.Container = path
	rep.ContainerSize = ch.Size
	rep.ContainerMD5 = ch.MD5
	rep.ContainerSHA256 = ch.SHA256
	rep.EntryName = entry.Name
	rep.EntryCipher = cipher

	pz, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, fmt.Errorf("payload %s bukan APK/ZIP yang valid: %w", entry.Name, err)
	}
	if err := scanZip(ctx, pz, rep); err != nil {
		return nil, err
	}
	return rep, nil
}

// firstAPK mengembalikan entri .apk pertama yang bukan direktori.
func firstAPK(zr *zip.Reader) *zip.File {
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f.Name), ".apk") {
			return f
		}
	}
	return nil
}

// loadEntry membaca isi entri ke memori dan mendekripsinya jika terenkripsi.
// Password dicoba berurutan. Password tidak pernah disimpan ke laporan.
func loadEntry(entry *zip.File, passwords []string) ([]byte, string, error) {
	if entry.Flags&0x1 == 0 {
		rc, err := entry.Open()
		if err != nil {
			return nil, "", fmt.Errorf("buka entri: %w", err)
		}
		defer rc.Close()
		data, err := readCapped(rc)
		return data, "none", err
	}

	if entry.CompressedSize64 > MaxPayloadBytes+4096 {
		return nil, "", fmt.Errorf("%w: data terkompresi %s terlalu besar", ErrTooLarge, entry.Name)
	}
	rr, err := entry.OpenRaw()
	if err != nil {
		return nil, "", fmt.Errorf("baca data mentah: %w", err)
	}
	raw, err := readCapped(rr)
	if err != nil {
		return nil, "", err
	}

	var last error = ErrPasswordNotFound
	for _, pw := range passwords {
		data, label, err := decryptEntry(entry, raw, pw)
		if err == nil {
			return data, label, nil
		}
		last = err
	}
	return nil, "", fmt.Errorf("%w (terakhir: %v)", ErrPasswordNotFound, last)
}

// decryptEntry mendekripsi satu entri dengan satu password lalu mendekompresinya.
func decryptEntry(entry *zip.File, raw []byte, password string) ([]byte, string, error) {
	var (
		comp     []byte
		method   uint16
		label    string
		checkCRC bool
		err      error
	)
	if entry.Method == aesMethodID {
		comp, method, err = decryptAES(entry.Extra, raw, password)
		label, checkCRC = "WinZip AES-256", false // CRC pada header AES tidak diisi; autentikasi HMAC dipakai
	} else {
		check := byte(entry.CRC32 >> 24)
		if entry.Flags&0x8 != 0 {
			check = byte(entry.ModifiedTime >> 8)
		}
		comp, err = decryptZipCrypto(raw, password, check)
		method, label, checkCRC = entry.Method, "ZipCrypto", true
	}
	if err != nil {
		return nil, "", err
	}
	data, err := decompress(method, comp, entry.CRC32, checkCRC)
	if err != nil {
		return nil, "", err
	}
	return data, label, nil
}

// decompress mengembalikan data asli dari metode store atau deflate, dengan batas ukuran.
func decompress(method uint16, comp []byte, crc uint32, checkCRC bool) ([]byte, error) {
	var out []byte
	var err error
	switch method {
	case zip.Store:
		if len(comp) > MaxPayloadBytes {
			return nil, ErrTooLarge
		}
		out = comp
	case zip.Deflate:
		r := flate.NewReader(bytes.NewReader(comp))
		defer r.Close()
		out, err = readCapped(r)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("metode kompresi %d belum didukung", method)
	}
	if checkCRC && crc32.ChecksumIEEE(out) != crc {
		return nil, errBadData
	}
	return out, nil
}

// readCapped membaca seluruh isi r tetapi menolak jika melebihi MaxPayloadBytes.
func readCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxPayloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("baca data: %w", err)
	}
	if len(b) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: melebihi %d byte (kemungkinan zip bomb)", ErrTooLarge, MaxPayloadBytes)
	}
	return b, nil
}

// hashStream menghitung MD5 dan SHA-256 dengan streaming, tanpa menyimpan data.
func hashStream(ctx context.Context, r io.Reader) (Hashes, error) {
	m := md5.New()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(m, h), ctxReader{ctx: ctx, r: r})
	if err != nil {
		return Hashes{}, fmt.Errorf("hitung hash arsip: %w", err)
	}
	return Hashes{
		Size:   n,
		MD5:    hex.EncodeToString(m.Sum(nil)),
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

// hashBytes menghitung MD5 dan SHA-256 dari buffer di memori.
func hashBytes(b []byte) Hashes {
	m := md5.Sum(b) //nolint:gosec
	s := sha256.Sum256(b)
	return Hashes{
		Size:   int64(len(b)),
		MD5:    hex.EncodeToString(m[:]),
		SHA256: hex.EncodeToString(s[:]),
	}
}

// EvidenceLabel menulis rantai barang bukti untuk catatan custody, misalnya
// "arsip.zip [sha256:...] > sample.apk [sha256:...]".
func EvidenceLabel(rep *models.APKReport) string {
	if rep.Container == "" {
		return rep.File
	}
	return fmt.Sprintf("%s [sha256:%s] > %s [sha256:%s]",
		rep.Container, rep.ContainerSHA256, rep.EntryName, rep.SHA256)
}
