package apk

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"sibertrace/pkg/models"
)

const (
	chunkSize        = 64 << 10 // ukuran potongan baca per iterasi
	overlapSize      = 4 << 10  // overlap agar pola yang terpotong batas potongan tetap tertangkap
	maxEntryBytes    = 1 << 30  // batas pemindaian per entri (1 GiB) sebagai pelindung terhadap zip bomb
	maxManifestBytes = 8 << 20  // batas ukuran AndroidManifest.xml yang dimuat ke memori untuk diurai
	maxDEXBytes      = 64 << 20 // batas ukuran classes*.dex yang dimuat ke memori untuk diurai
	manifestName     = "AndroidManifest.xml"
)

// Analyze membuka berkas APK dari disk secara read-only lalu memindainya.
func Analyze(ctx context.Context, path string) (*models.APKReport, error) {
	return AnalyzeWithProgress(ctx, path, nil)
}

// AnalyzeWithProgress sama seperti Analyze, dan mengirim event "entry" setiap satu entri selesai.
// ch boleh nil.
func AnalyzeWithProgress(ctx context.Context, path string, ch chan<- models.ProgressEvent) (*models.APKReport, error) {
	emitProgress(ch, models.ProgressEvent{Stage: "hash", Done: 0, Total: 1, Message: "menghitung hash"})
	hs, err := computeHashes(ctx, path)
	if err != nil {
		return nil, err
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("buka %s sebagai arsip ZIP/APK: %w", path, err)
	}
	defer zr.Close()

	rep := newReport(path, hs)
	if err := scanZipProgress(ctx, &zr.Reader, rep, ch); err != nil {
		return nil, err
	}
	return rep, nil
}

// newReport membuat laporan dasar dengan hash barang bukti.
func newReport(file string, hs Hashes) *models.APKReport {
	return &models.APKReport{
		File:        file,
		Size:        hs.Size,
		MD5:         hs.MD5,
		SHA256:      hs.SHA256,
		GeneratedAt: time.Now().UTC(),
	}
}

// scanZip memindai seluruh entri zr tanpa laporan progres.
func scanZip(ctx context.Context, zr *zip.Reader, rep *models.APKReport) error {
	return scanZipProgress(ctx, zr, rep, nil)
}

// scanZipProgress memindai seluruh entri zr secara paralel dan mengisi temuan pada rep.
// Setiap entri yang selesai dilaporkan sebagai event "entry" ke ch (boleh nil).
func scanZipProgress(ctx context.Context, zr *zip.Reader, rep *models.APKReport, ch chan<- models.ProgressEvent) error {
	agg := newAggregator()
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	total := 0
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() {
			total++
		}
	}
	emitProgress(ch, models.ProgressEvent{Stage: "entry", Done: 0, Total: total, Message: "memindai entri"})

	jobs := make(chan *zip.File)
	workers := min(max(runtime.NumCPU(), 1), 8)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				n, warn, err := scanEntry(ctx, f, agg)
				mu.Lock()
				switch {
				case err != nil:
					rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", f.Name, err))
				default:
					rep.EntriesScanned++
					rep.BytesScanned += n
					if f.UncompressedSize64 > maxEntryBytes {
						rep.Errors = append(rep.Errors,
							fmt.Sprintf("%s: melebihi %d byte, hanya bagian awal yang dipindai", f.Name, maxEntryBytes))
					}
				}
				if warn != "" {
					rep.Errors = append(rep.Errors, warn)
				}
				done := rep.EntriesScanned + len(rep.Errors)
				mu.Unlock()
				emitProgress(ch, models.ProgressEvent{Stage: "entry", Done: done, Total: total, Message: f.Name})
			}
		}()
	}

feed:
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		select {
		case jobs <- f:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("analisis APK dibatalkan: %w", err)
	}
	sort.Strings(rep.Errors)
	rep.Findings = agg.findings()
	return nil
}

// scanEntry membuka satu entri ZIP. AndroidManifest.xml diurai lewat parser AXML,
// classes*.dex diurai lewat parser DEX, dan entri lain dipindai sebagai aliran.
// Mengembalikan jumlah byte, peringatan (jika ada), dan error.
func scanEntry(ctx context.Context, f *zip.File, agg *aggregator) (int64, string, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, "", fmt.Errorf("buka entri: %w", err)
	}
	defer rc.Close()

	if f.Name == manifestName {
		return scanManifest(ctx, f.Name, rc, agg)
	}
	if isDEXEntry(f.Name) {
		return scanDEX(ctx, f.Name, rc, agg)
	}
	n, err := scanStream(ctx, f.Name, io.LimitReader(rc, maxEntryBytes), agg)
	return n, "", err
}

// scanManifest memuat manifest ke memori, mengambil izin lewat parser AXML,
// lalu tetap menjalankan pemindaian byte untuk indikator lain (URL, IP, nomor telepon).
// Jika parser gagal, izin tetap diambil dari pemindaian byte dan peringatan dicatat.
func scanManifest(ctx context.Context, name string, r io.Reader, agg *aggregator) (int64, string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxManifestBytes+1))
	if err != nil {
		return 0, "", fmt.Errorf("baca manifest: %w", err)
	}
	if len(data) > maxManifestBytes {
		return 0, "", fmt.Errorf("manifest melebihi %d byte", maxManifestBytes)
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}

	var warn string
	perms, perr := ParseManifestPermissions(data)
	if perr != nil {
		warn = fmt.Sprintf("%s: parser AXML gagal, izin diambil dari pemindaian byte: %v", name, perr)
	}
	for _, p := range perms {
		if reDangerousPerm.FindString(p) == p {
			agg.add("dangerous_permission", models.SeverityHigh, p, name)
		}
	}

	scanWindow(name, data, agg)
	return int64(len(data)), warn, nil
}

// isDEXEntry mengenali classes.dex, classes2.dex, dan seterusnya di root APK.
func isDEXEntry(name string) bool {
	return strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") && !strings.Contains(name, "/")
}

// scanDEX mengurai classes*.dex secara struktural, lalu mencocokkan referensi method
// dengan daftar API berbahaya. Pemindaian byte tetap dijalankan sebagai pelengkap.
// Jika parser gagal, peringatan dicatat dan pemindaian byte tetap berjalan.
func scanDEX(ctx context.Context, name string, r io.Reader, agg *aggregator) (int64, string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDEXBytes+1))
	if err != nil {
		return 0, "", fmt.Errorf("baca dex: %w", err)
	}
	if len(data) > maxDEXBytes {
		return 0, "", fmt.Errorf("dex melebihi %d byte", maxDEXBytes)
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}

	var warn string
	info, perr := ParseDEX(data)
	if perr != nil {
		warn = fmt.Sprintf("%s: parser DEX gagal, memakai pemindaian byte saja: %v", name, perr)
	} else {
		for _, a := range matchDangerousAPIs(info.MethodRefs) {
			agg.add(a.category, a.severity, a.ref, name)
		}
	}

	scanWindow(name, data, agg)
	return int64(len(data)), warn, nil
}

// scanStream memindai pembacaan secara bertahap dengan sliding window.
// Memori yang dipakai konstan (sekitar chunkSize+overlapSize) tanpa bergantung pada ukuran entri.
func scanStream(ctx context.Context, name string, r io.Reader, agg *aggregator) (int64, error) {
	buf := make([]byte, chunkSize)
	window := make([]byte, 0, chunkSize+overlapSize)
	var total int64

	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			window = append(window, buf[:n]...)
			scanWindow(name, window, agg)
			if len(window) > overlapSize {
				window = append(window[:0], window[len(window)-overlapSize:]...)
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, fmt.Errorf("baca %s: %w", name, rerr)
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

// scanWindow menjalankan seluruh rule pada tampilan raw dan tampilan UTF-16LE yang dinarrow.
// Aturan izin berbahaya hanya berlaku untuk AndroidManifest.xml.
func scanWindow(entry string, w []byte, agg *aggregator) {
	views := [2][]byte{w, narrowUTF16LE(w)}
	for _, v := range views {
		for i := range rules {
			r := &rules[i]
			if r.category == "dangerous_permission" && entry != manifestName {
				continue
			}
			for _, m := range r.re.FindAll(v, -1) {
				if val, ok := r.accept(string(m)); ok {
					agg.add(r.category, r.severity, val, entry)
				}
			}
		}
	}
}

// narrowUTF16LE mengambil karakter ASCII dari pola UTF-16LE (ASCII diikuti 0x00).
// Format ini dipakai AndroidManifest.xml biner (AXML) untuk menyimpan string.
func narrowUTF16LE(b []byte) []byte {
	out := make([]byte, 0, len(b)/2+1)
	for i := 0; i < len(b); {
		if i+1 < len(b) && b[i+1] == 0 && b[i] >= 0x20 && b[i] < 0x7f {
			out = append(out, b[i])
			i += 2
			continue
		}
		out = append(out, '\n')
		i++
	}
	return out
}
