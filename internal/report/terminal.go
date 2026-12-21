// Package report merender hasil investigasi ke terminal dengan format ringkas,
// serta JSON dan Markdown untuk laporan. Aturan analisis ada di analysis.go.
package report

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"sibertrace/pkg/models"
)

// Teks sentinel dari analysis.go yang diganti "-" pada keluaran terminal.
const (
	noMitre      = "Tidak ada pemetaan langsung"
	unclassified = "Kapabilitas tidak diklasifikasi"
)

// Kode SGR. Hanya tag severity yang diberi warna; data tetap polos.
const (
	cCritical = "1;31"
	cHigh     = "1;33"
	cMedium   = "36"
	cLow      = "2"
	cSafe     = "1;32"
	cInfo     = "2"
	cBold     = "1"
)

// tagCodes memetakan tag severity ke kode warna.
var tagCodes = map[string]string{
	"[CRIT]": cCritical,
	"[HIGH]": cHigh,
	"[MED]":  cMedium,
	"[LOW]":  cLow,
	"[INFO]": cInfo,
}

// kindShorts memberi nama pendek untuk setiap kategori indikator.
var kindShorts = map[string]string{
	"telegram_bot_token":    "telegram_token",
	"telegram_api_endpoint": "telegram_api",
	"c2_url":                "c2_url",
	"hardcoded_public_ipv4": "ipv4_public",
	"indonesian_phone":      "phone_id",
}

// cellCleaner menghapus karakter yang bisa merusak susunan kolom.
var cellCleaner = strings.NewReplacer("\t", " ", "\r", " ", "\n", " ")

// painter menambahkan warna hanya jika diaktifkan.
type painter struct{ on bool }

// newPainter mematikan warna jika color false atau NO_COLOR terisi.
func newPainter(color bool) painter {
	return painter{on: color && os.Getenv("NO_COLOR") == ""}
}

func (p painter) paint(code, s string) string {
	if !p.on || code == "" || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// colorize mewarnai tag severity di awal baris. Dipanggil setelah tabwriter,
// sehingga kode ANSI tidak ikut dihitung saat menentukan lebar kolom.
func (p painter) colorize(line string) string {
	if !p.on {
		return line
	}
	for tag, code := range tagCodes {
		if strings.HasPrefix(line, tag) {
			return p.paint(code, tag) + line[len(tag):]
		}
	}
	return line
}

// printer menulis keluaran ke writer.
type printer struct {
	w io.Writer
	p painter
}

// meta adalah satu baris metadata di header.
type meta struct {
	label string
	value string
}

// header menulis 3-4 baris metadata dan skor.
func (pr printer) header(items []meta, score int, v verdict) {
	fmt.Fprintf(pr.w, "sibertrace v%s (%s/%s)\n", ToolVersion, runtime.GOOS, runtime.GOARCH)
	for _, m := range items {
		fmt.Fprintf(pr.w, "%-7s: %s\n", m.label, m.value)
	}
	fmt.Fprintf(pr.w, "%-7s: %d/100 %s\n", "score", score, pr.p.paint(v.code, "["+v.label+"]"))
	fmt.Fprintln(pr.w)
}

// table menulis baris dengan kolom sejajar. Sel dibersihkan dulu dari karakter kontrol.
func (pr printer) table(rows [][]string) {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		clean := make([]string, len(r))
		for i, c := range r {
			clean[i] = strings.TrimSpace(cellCleaner.Replace(c))
		}
		fmt.Fprintln(tw, strings.Join(clean, "\t"))
	}
	_ = tw.Flush()
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		fmt.Fprintln(pr.w, pr.p.colorize(line))
	}
}

// block menulis judul bagian, baris datanya, lalu satu baris kosong.
func (pr printer) block(title string, rows [][]string) {
	fmt.Fprintln(pr.w, pr.p.paint(cBold, title))
	if len(rows) > 0 {
		pr.table(rows)
	}
	fmt.Fprintln(pr.w)
}

// PrintURL menampilkan hasil triage infrastruktur URL.
func PrintURL(w io.Writer, r *models.URLReport, color bool) {
	pr := printer{w: w, p: newPainter(color)}

	notes := assessURL(r)
	score := scoreOf(sevsOfNotes(notes))
	v := verdictURL(score)
	utc, _ := fmtTimes(r.GeneratedAt)

	pr.header([]meta{
		{"target", r.Normalized},
		{"host", r.Host},
		{"final", valueOr(r.FinalURL, "-")},
		{"time", utc},
	}, score, v)

	dns := [][]string{
		{"A", listOr(r.DNS.A)},
		{"AAAA", listOr(r.DNS.AAAA)},
		{"CNAME", valueOr(r.DNS.CNAME, "-")},
		{"NS", listOr(r.DNS.NS)},
		{"MX", listOr(r.DNS.MX)},
		{"TXT", listOr(r.DNS.TXT)},
	}
	for _, k := range slices.Sorted(maps.Keys(r.DNS.Errors)) {
		dns = append(dns, []string{"ERR " + k, r.DNS.Errors[k]})
	}
	pr.block("DNS", dns)

	var hops [][]string
	for _, h := range r.Redirects {
		hops = append(hops, []string{
			fmt.Sprintf("hop%d", h.Step), h.Status, h.URL,
			valueOr(h.Server, "-"), valueOr(h.XPoweredBy, "-"),
		})
		if h.Location != "" {
			hops = append(hops, []string{"", "->", h.Location, "", ""})
		}
	}
	pr.block(fmt.Sprintf("HTTP (%d hop)", len(r.Redirects)), hops)

	if c := r.TLS; c == nil {
		pr.block("TLS (none)", nil)
	} else {
		tls := [][]string{
			{"subject", c.Subject},
			{"issuer", c.Issuer},
			{"serial", c.SerialNumber},
			{"san", listOr(c.DNSNames)},
			{"valid", fmtDate(c.ValidFrom) + " -> " + fmtDate(c.ValidTo)},
			{"remaining", expiryText(c.DaysRemaining)},
			{"trust", trustText(c.Trusted)},
			{"verify", valueOr(c.VerifyError, "-")},
			{"sha256", c.SHA256},
		}
		pr.block("TLS", tls)
	}

	var geo [][]string
	for _, g := range r.Geo {
		if g.Error != "" {
			geo = append(geo, []string{g.IP, "error: " + g.Error})
			continue
		}
		geo = append(geo, []string{
			g.IP,
			joinNonEmpty(", ", g.City, g.Region, g.Country),
			valueOr(g.ISP, "-"),
			valueOr(g.Org, "-"),
			valueOr(g.ASN, "-"),
		})
	}
	pr.block(fmt.Sprintf("GEO (%d)", len(r.Geo)), geo)

	if len(notes) > 0 {
		pr.block(fmt.Sprintf("NOTES (%d)", len(notes)), noteRows(notes))
	}
	if len(r.Errors) > 0 {
		pr.block(fmt.Sprintf("ERRORS (%d)", len(r.Errors)), errorRows(r.Errors))
	}
}

// PrintAPK menampilkan hasil analisis forensik APK.
func PrintAPK(w io.Writer, r *models.APKReport, color bool) {
	pr := printer{w: w, p: newPainter(color)}

	findings := filterFindings(r.Findings)
	network, perms := splitFindings(findings)
	score := apkScore(findings)
	v := verdictAPK(findings, score)
	notes := assessAPK(findings)

	pr.header([]meta{
		{"target", fmt.Sprintf("%s (%s | %d entries)",
			filepath.Base(r.File), humanSize(r.Size), r.EntriesScanned)},
		{"sha256", r.SHA256},
		{"archive", valueOr(r.Container, "-")},
		{"arc-sha", valueOr(r.ContainerSHA256, "-")},
		{"entry", valueOr(r.EntryName, "-")},
	}, score, v)

	pr.block(fmt.Sprintf("INDICATORS (%d)", len(network)), indicatorRows(network))
	pr.block(fmt.Sprintf("PERMISSIONS (%d)", len(perms)), permissionRows(perms))

	if len(notes) > 0 {
		pr.block(fmt.Sprintf("NOTES (%d)", len(notes)), noteRows(notes))
	}
	if len(r.Errors) > 0 {
		pr.block(fmt.Sprintf("ERRORS (%d)", len(r.Errors)), errorRows(r.Errors))
	}
}

// indicatorRows menyusun satu baris per indikator jaringan atau eksfiltrasi.
func indicatorRows(network []models.Finding) [][]string {
	rows := make([][]string, 0, len(network))
	for _, f := range network {
		rows = append(rows, []string{
			sevTag(f.Severity),
			kindShort(f.Category),
			f.Value,
			artifactLocation(f),
			mitreCodes(mitreText(f)),
		})
	}
	return rows
}

// permissionRows menyusun satu baris per izin berbahaya.
func permissionRows(perms []models.Finding) [][]string {
	rows := make([][]string, 0, len(perms))
	for _, f := range perms {
		short := permShort(f.Value)
		rows = append(rows, []string{
			sevTag(f.Severity),
			short,
			mitreCodes(permissionMitreText(short)),
			dashOr(permissionName(short), unclassified),
		})
	}
	return rows
}

// noteRows menyusun catatan risiko dengan tag severity.
func noteRows(ns []assessment) [][]string {
	rows := make([][]string, 0, len(ns))
	for _, n := range ns {
		rows = append(rows, []string{sevTag(n.sev), n.text})
	}
	return rows
}

// errorRows menyusun daftar error probe.
func errorRows(errs []string) [][]string {
	rows := make([][]string, 0, len(errs))
	for _, e := range errs {
		rows = append(rows, []string{"-", e})
	}
	return rows
}

// mitreCodes mengambil hanya kode teknik dari teks MITRE, misalnya "T1041,T1071.001".
func mitreCodes(s string) string {
	if s == "" || s == noMitre {
		return "-"
	}
	var codes []string
	for _, part := range strings.Split(s, "; ") {
		if f := strings.Fields(part); len(f) > 0 {
			codes = append(codes, f[0])
		}
	}
	if len(codes) == 0 {
		return "-"
	}
	return strings.Join(codes, ",")
}

// kindShort mengembalikan nama pendek kategori, atau nama aslinya jika belum dipetakan.
func kindShort(cat string) string {
	if s, ok := kindShorts[cat]; ok {
		return s
	}
	return cat
}

// dashOr mengembalikan "-" jika s kosong atau sama dengan sentinel.
func dashOr(s, sentinel string) string {
	if s == "" || s == sentinel {
		return "-"
	}
	return s
}

// sevTag mengembalikan tag ringkas untuk satu tingkat severity.
func sevTag(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "[CRIT]"
	case models.SeverityHigh:
		return "[HIGH]"
	case models.SeverityMedium:
		return "[MED]"
	case models.SeverityLow:
		return "[LOW]"
	}
	return "[INFO]"
}

func trustText(trusted bool) string {
	if trusted {
		return "trusted"
	}
	return "untrusted"
}

func listOr(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}

func yesNo(b bool) string {
	if b {
		return "ya"
	}
	return "tidak"
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func fmtDate(t time.Time) string {
	return t.Format("2006-01-02 15:04 MST")
}

func joinNonEmpty(sep string, parts ...string) string {
	var keep []string
	for _, p := range parts {
		if p != "" {
			keep = append(keep, p)
		}
	}
	if len(keep) == 0 {
		return "-"
	}
	return strings.Join(keep, sep)
}

func expiryText(days int) string {
	switch {
	case days < 0:
		return fmt.Sprintf("%d hari (KADALUARSA)", days)
	case days < 30:
		return fmt.Sprintf("%d hari (akan berakhir)", days)
	}
	return fmt.Sprintf("%d hari", days)
}
