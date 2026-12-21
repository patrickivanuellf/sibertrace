package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"sibertrace/pkg/models"
)

// WriteJSON menyimpan v sebagai JSON berindentasi secara atomik.
func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}
	return writeFileAtomic(path, append(data, '\n'))
}

// WriteAPKMarkdown menyimpan laporan forensik APK dalam format Markdown siap cetak.
func WriteAPKMarkdown(path string, r *models.APKReport) error {
	var b strings.Builder

	findings := filterFindings(r.Findings)
	network, perms := splitFindings(findings)
	score := apkScore(findings)
	v := verdictAPK(findings, score)
	utc, wib := fmtTimes(r.GeneratedAt)

	writeMdHeader(&b, "Laporan Analisis Forensik APK", "DIGITAL FORENSICS & MALWARE ANALYSIS ENGINE")

	b.WriteString("## 1. Executive Verdict\n\n")
	mdTable(&b, []string{"Parameter", "Nilai"}, [][]string{
		{"Threat Risk Score", fmt.Sprintf("%d/100", score)},
		{"Verdict", v.label},
		{"Ringkasan temuan", tallyText(findings)},
	})
	writeNotes(&b, assessAPK(findings))

	b.WriteString("## 2. Chain of Custody & Integritas Barang Bukti\n\n")
	mdTable(&b, []string{"Parameter", "Nilai"}, [][]string{
		{"Nama barang bukti", filepath.Base(r.File)},
		{"Path sumber", r.File},
		{"Kontainer ZIP", valueOr(r.Container, "-")},
		{"SHA-256 kontainer", valueOr(r.ContainerSHA256, "-")},
		{"MD5 kontainer", valueOr(r.ContainerMD5, "-")},
		{"Entri payload", valueOr(r.EntryName, "-")},
		{"Cipher entri", valueOr(r.EntryCipher, "-")},
		{"Ukuran", fmt.Sprintf("%d byte (%s)", r.Size, humanSize(r.Size))},
		{"Waktu akuisisi (UTC)", utc},
		{"Waktu akuisisi (WIB)", wib},
		{"MD5", r.MD5},
		{"SHA-256", r.SHA256},
		{"Entri dipindai", fmt.Sprintf("%d entri (%d byte)", r.EntriesScanned, r.BytesScanned)},
	})

	b.WriteString("## 3. Command & Control dan Indikator Jaringan\n\n")
	var netRows [][]string
	for _, f := range network {
		netRows = append(netRows, []string{
			strings.ToUpper(string(f.Severity)), categoryLabel(f), f.Value,
			artifactLocation(f), mitreText(f),
		})
	}
	if len(netRows) == 0 {
		netRows = append(netRows, []string{"Tidak ada indikator jaringan atau eksfiltrasi."})
	}
	mdTable(&b, []string{"Severity", "Kategori", "Nilai", "Lokasi Artefak", "MITRE ATT&CK"}, netRows)

	b.WriteString("## 4. Izin Berbahaya & Pemetaan MITRE ATT&CK Mobile\n\n")
	var permRows [][]string
	for _, f := range perms {
		short := permShort(f.Value)
		permRows = append(permRows, []string{
			strings.ToUpper(string(f.Severity)), short, permissionMitreText(short),
			permissionName(short), artifactLocation(f),
		})
	}
	if len(permRows) == 0 {
		permRows = append(permRows, []string{"Tidak ada izin berbahaya yang terdaftar."})
	}
	mdTable(&b, []string{"Severity", "Izin", "MITRE ATT&CK Mobile", "Kapabilitas", "Lokasi Artefak"}, permRows)

	writeErrors(&b, r.Errors)
	writeFooter(&b)
	return writeFileAtomic(path, []byte(b.String()))
}

// WriteURLMarkdown menyimpan laporan triage infrastruktur URL dalam format Markdown siap cetak.
func WriteURLMarkdown(path string, r *models.URLReport) error {
	var b strings.Builder

	notes := assessURL(r)
	score := scoreOf(sevsOfNotes(notes))
	v := verdictURL(score)
	utc, wib := fmtTimes(r.GeneratedAt)

	writeMdHeader(&b, "Laporan Triage Infrastruktur URL", "THREAT INFRASTRUCTURE & OSINT INVESTIGATOR")

	b.WriteString("## 1. Executive Verdict\n\n")
	mdTable(&b, []string{"Parameter", "Nilai"}, [][]string{
		{"Threat Risk Score", fmt.Sprintf("%d/100", score)},
		{"Verdict", v.label},
	})
	writeNotes(&b, notes)

	b.WriteString("## 2. Header Pemeriksaan\n\n")
	mdTable(&b, []string{"Parameter", "Nilai"}, [][]string{
		{"Target", r.Normalized},
		{"Host", r.Host},
		{"IP literal", yesNo(r.IsIPLiteral)},
		{"URL akhir", valueOr(r.FinalURL, "-")},
		{"Waktu akuisisi (UTC)", utc},
		{"Waktu akuisisi (WIB)", wib},
	})

	b.WriteString("## 3. Infrastruktur DNS\n\n")
	mdTable(&b, []string{"Tipe", "Nilai"}, [][]string{
		{"A", strings.Join(r.DNS.A, ", ")},
		{"AAAA", strings.Join(r.DNS.AAAA, ", ")},
		{"CNAME", r.DNS.CNAME},
		{"NS", strings.Join(r.DNS.NS, ", ")},
		{"MX", strings.Join(r.DNS.MX, ", ")},
		{"TXT", strings.Join(r.DNS.TXT, " / ")},
	})

	b.WriteString("## 4. Rantai Redirect HTTP\n\n")
	var hopRows [][]string
	for _, h := range r.Redirects {
		hopRows = append(hopRows, []string{
			fmt.Sprint(h.Step), h.Status, h.URL, h.Location, h.Server, h.XPoweredBy,
		})
	}
	if len(hopRows) == 0 {
		hopRows = append(hopRows, []string{"Tidak ada respons HTTP."})
	}
	mdTable(&b, []string{"#", "Status", "URL", "Lokasi berikutnya", "Server", "X-Powered-By"}, hopRows)

	b.WriteString("## 5. Sertifikat TLS\n\n")
	if c := r.TLS; c == nil {
		b.WriteString("Tidak tersedia / bukan HTTPS.\n\n")
	} else {
		trust := "TIDAK TEPERCAYA"
		if c.Trusted {
			trust = "TEPERCAYA"
		}
		mdTable(&b, []string{"Parameter", "Nilai"}, [][]string{
			{"Subject", c.Subject},
			{"Issuer", c.Issuer},
			{"Serial", c.SerialNumber},
			{"SAN", strings.Join(c.DNSNames, ", ")},
			{"Berlaku dari", fmtDate(c.ValidFrom)},
			{"Berlaku hingga", fmtDate(c.ValidTo)},
			{"Sisa masa berlaku", expiryText(c.DaysRemaining)},
			{"Kepercayaan", trust},
			{"Alasan verifikasi", c.VerifyError},
			{"SHA-256", c.SHA256},
		})
	}

	b.WriteString("## 6. Geolokasi & ASN\n\n")
	var geoRows [][]string
	for _, g := range r.Geo {
		geoRows = append(geoRows, []string{
			g.IP, joinNonEmpty(", ", g.City, g.Region, g.Country),
			g.ISP, g.Org, g.ASN, g.Error,
		})
	}
	if len(geoRows) == 0 {
		geoRows = append(geoRows, []string{"Tidak ada IP untuk dilokasikan."})
	}
	mdTable(&b, []string{"IP", "Lokasi", "ISP", "Org", "ASN", "Catatan"}, geoRows)

	writeErrors(&b, r.Errors)
	writeFooter(&b)
	return writeFileAtomic(path, []byte(b.String()))
}

// writeMdHeader menulis judul laporan beserta identitas engine dan versi.
func writeMdHeader(b *strings.Builder, title, engine string) {
	fmt.Fprintf(b, "# %s\n\n", title)
	fmt.Fprintf(b, "**Engine:** SIBERTRACE // %s  \n", engine)
	fmt.Fprintf(b, "**Versi:** %s  \n", ToolVersion)
	fmt.Fprintf(b, "**Arsitektur:** %s/%s\n\n", runtime.GOOS, runtime.GOARCH)
}

// writeNotes menulis catatan risiko sebagai daftar berurut dengan tingkat keparahan.
func writeNotes(b *strings.Builder, ns []assessment) {
	b.WriteString("### Catatan Risiko\n\n")
	if len(ns) == 0 {
		b.WriteString("- Tidak ada catatan risiko.\n\n")
		return
	}
	for _, n := range ns {
		fmt.Fprintf(b, "- **[%s]** %s\n", strings.ToUpper(string(n.sev)), n.text)
	}
	b.WriteString("\n")
}

// writeErrors menulis daftar error probe jika ada.
func writeErrors(b *strings.Builder, errs []string) {
	if len(errs) == 0 {
		return
	}
	b.WriteString("## Catatan Error\n\n")
	for _, e := range errs {
		b.WriteString("- " + mdCell(e) + "\n")
	}
	b.WriteString("\n")
}

func writeFooter(b *strings.Builder) {
	fmt.Fprintf(b, "---\n\nDihasilkan oleh SiberTrace v%s. Keluaran otomatis; keputusan akhir berada pada analis yang bertugas.\n",
		ToolVersion)
}

// mdTable menulis tabel Markdown dengan sel yang sudah di-escape.
func mdTable(b *strings.Builder, headers []string, rows [][]string) {
	b.WriteString("| " + strings.Join(headers, " | ") + " |\n")
	seps := make([]string, len(headers))
	for i := range seps {
		seps[i] = "---"
	}
	b.WriteString("| " + strings.Join(seps, " | ") + " |\n")
	for _, row := range rows {
		cells := make([]string, len(headers))
		for i := range headers {
			if i < len(row) {
				cells[i] = mdCell(row[i])
			} else {
				cells[i] = "-"
			}
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	b.WriteString("\n")
}

func mdCell(s string) string {
	if s == "" {
		return "-"
	}
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// writeFileAtomic menulis ke file sementara lalu mengganti nama,
// sehingga laporan tidak pernah tersimpan dalam keadaan setengah jadi.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".sibertrace-*.tmp")
	if err != nil {
		return fmt.Errorf("buat file sementara di %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("tulis laporan: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sinkronisasi laporan: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("tutup laporan: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("simpan laporan ke %s: %w", path, err)
	}
	return nil
}
