package report

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"sibertrace/pkg/models"
)

// ToolVersion adalah versi produksi SiberTrace yang tercantum di setiap laporan.
const ToolVersion = "1.2.0-prod"

// Bobot risiko per temuan. Total skor dibatasi maksimal maxScore.
const (
	weightCritical = 45
	weightHigh     = 15
	weightMedium   = 5
	maxScore       = 100
)

// jakarta adalah zona WIB (UTC+7) tanpa bergantung pada database zona waktu sistem.
var jakarta = time.FixedZone("WIB", 7*60*60)

// severityOrder menentukan urutan tampilan tingkat keparahan dari tertinggi.
var severityOrder = []models.Severity{
	models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow,
}

// assessment adalah satu catatan risiko beserta tingkat keparahannya.
type assessment struct {
	sev  models.Severity
	text string
}

// verdict adalah klasifikasi akhir beserta kode warna ANSI-nya.
type verdict struct {
	label string
	code  string
}

// categoryNames memetakan kategori teknis ke deskripsi forensik Bahasa Indonesia.
var categoryNames = map[string]string{
	"telegram_bot_token":    "Token Bot Telegram (Kanal Eksfiltrasi)",
	"telegram_api_endpoint": "Endpoint Telegram Bot API (Kanal Eksfiltrasi)",
	"c2_url":                "Server Command & Control (C2)",
	"hardcoded_public_ipv4": "Alamat IPv4 Publik Tertanam",
	"indonesian_phone":      "Nomor Telepon Operator Indonesia Tertanam",
	"dangerous_permission":  "Izin Berbahaya",
}

// permissionNames memberi deskripsi kapabilitas untuk setiap izin berbahaya.
var permissionNames = map[string]string{
	"RECEIVE_SMS":                "Penyadapan SMS/OTP",
	"READ_SMS":                   "Penyadapan SMS/OTP",
	"SEND_SMS":                   "Pengiriman SMS Tanpa Izin Pengguna",
	"RECEIVE_WAP_PUSH":           "Penyadapan Pesan WAP Push",
	"READ_CONTACTS":              "Pencurian Kontak",
	"READ_CALL_LOG":              "Pencurian Riwayat Panggilan",
	"REQUEST_INSTALL_PACKAGES":   "Pemasangan Paket Tanpa Interaksi Pengguna",
	"BIND_ACCESSIBILITY_SERVICE": "Kontrol Layar dan Input (Accessibility Abuse)",
	"BIND_DEVICE_ADMIN":          "Hak Administrator Perangkat",
	"SYSTEM_ALERT_WINDOW":        "Overlay Layar (Phishing)",
}

// categoryMitre memetakan kategori indikator jaringan ke teknik MITRE ATT&CK Enterprise.
var categoryMitre = map[string][]string{
	"api_sms_send":              {"T1582 SMS Control"},
	"api_package_install":       {"T1407 Download New Code at Runtime"},
	"api_accessibility_control": {"T1417 Input Capture"},
	"api_device_admin":          {"T1401 Device Lock"},
	"api_sms_read":              {"T1412 Capture SMS Messages"},
	"telegram_bot_token": {
		"T1041 Exfiltration Over C2 Channel",
		"T1071.001 Application Layer Protocol: Web Protocols",
	},
	"telegram_api_endpoint": {"T1071.001 Application Layer Protocol: Web Protocols"},
	"c2_url":                {"T1071.001 Application Layer Protocol: Web Protocols"},
	"hardcoded_public_ipv4": {"T1071 Application Layer Protocol"},
}

// permissionMitre memetakan izin berbahaya ke teknik MITRE ATT&CK Mobile.
// Izin yang tidak ada di sini tidak memiliki pemetaan langsung yang terverifikasi.
var permissionMitre = map[string]string{
	"RECEIVE_SMS":                "T1412 Capture SMS Messages",
	"READ_SMS":                   "T1412 Capture SMS Messages",
	"RECEIVE_WAP_PUSH":           "T1412 Capture SMS Messages",
	"SEND_SMS":                   "T1582 SMS Control",
	"READ_CONTACTS":              "T1432 Access Contact List",
	"READ_CALL_LOG":              "T1433 Access Call Log",
	"REQUEST_INSTALL_PACKAGES":   "T1407 Download New Code at Runtime",
	"BIND_ACCESSIBILITY_SERVICE": "T1417 Input Capture",
	"SYSTEM_ALERT_WINDOW":        "T1411 Input Prompt",
}

// categoryLabel mengembalikan deskripsi forensik untuk satu temuan.
func categoryLabel(f models.Finding) string {
	if name, ok := categoryNames[f.Category]; ok {
		return name
	}
	return f.Category
}

// permShort membuang awalan android.permission. dari nilai izin.
func permShort(v string) string {
	return strings.TrimPrefix(v, "android.permission.")
}

func permissionName(short string) string {
	if n, ok := permissionNames[short]; ok {
		return n
	}
	return "Kapabilitas tidak diklasifikasi"
}

func permissionMitreText(short string) string {
	if m, ok := permissionMitre[short]; ok {
		return m
	}
	return "Tidak ada pemetaan langsung"
}

func permissionDetail(short string) string {
	return permissionMitreText(short) + " | " + permissionName(short)
}

func mitreText(f models.Finding) string {
	if f.Category == "dangerous_permission" {
		return permissionMitreText(permShort(f.Value))
	}
	if m, ok := categoryMitre[f.Category]; ok {
		return strings.Join(m, "; ")
	}
	return "Tidak ada pemetaan langsung"
}

func artifactLocation(f models.Finding) string {
	if f.Count <= 1 {
		return f.Location
	}
	return fmt.Sprintf("%s (+%d file lainnya)", f.Location, f.Count-1)
}

func filterFindings(in []models.Finding) []models.Finding {
	hasToken := false
	for _, f := range in {
		if f.Category == "telegram_bot_token" {
			hasToken = true
			break
		}
	}
	if !hasToken {
		return in
	}
	out := make([]models.Finding, 0, len(in))
	for _, f := range in {
		if f.Category == "c2_url" && isTelegramHost(f.Value) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isTelegramHost(v string) bool {
	u, err := url.Parse(v)
	if err != nil {
		return strings.Contains(strings.ToLower(v), "telegram.org")
	}
	h := strings.ToLower(u.Hostname())
	return h == "telegram.org" || strings.HasSuffix(h, ".telegram.org")
}

// splitFindings memisahkan indikator jaringan dari izin manifest.
func splitFindings(fs []models.Finding) (network, perms []models.Finding) {
	for _, f := range fs {
		if f.Category == "dangerous_permission" {
			perms = append(perms, f)
		} else {
			network = append(network, f)
		}
	}
	return network, perms
}

func sevsOfFindings(fs []models.Finding) []models.Severity {
	out := make([]models.Severity, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Severity)
	}
	return out
}

func sevsOfNotes(ns []assessment) []models.Severity {
	out := make([]models.Severity, 0, len(ns))
	for _, n := range ns {
		out = append(out, n.sev)
	}
	return out
}

// scoreOf menghitung Threat Risk Score 0-100 dari bobot setiap temuan.
func scoreOf(sevs []models.Severity) int {
	total := 0
	for _, s := range sevs {
		switch s {
		case models.SeverityCritical:
			total += weightCritical
		case models.SeverityHigh:
			total += weightHigh
		case models.SeverityMedium:
			total += weightMedium
		}
	}
	return min(total, maxScore)
}

func countCat(fs []models.Finding, cat string) int {
	n := 0
	for _, f := range fs {
		if f.Category == cat {
			n++
		}
	}
	return n
}

func hasPerm(fs []models.Finding, names ...string) bool {
	for _, f := range fs {
		if f.Category == "dangerous_permission" && slices.Contains(names, permShort(f.Value)) {
			return true
		}
	}
	return false
}

// verdictAPK menentukan klasifikasi APK. Label MALICIOUS hanya dipakai bila ada
// pola yang saling menguatkan, bukan semata-mata karena skor tinggi.
func verdictAPK(fs []models.Finding, score int) verdict {
	tokens := countCat(fs, "telegram_bot_token")
	sms := hasPerm(fs, "RECEIVE_SMS", "READ_SMS", "SEND_SMS")
	network := tokens > 0 || countCat(fs, "telegram_api_endpoint") > 0 || countCat(fs, "c2_url") > 0

	switch {
	case tokens > 0:
		return verdict{"MALICIOUS / EKSFILTRASI VIA TELEGRAM", cCritical}
	case sms && network:
		return verdict{"MALICIOUS / PENCURI OTP (SMS + JARINGAN)", cCritical}
	case score >= 40:
		return verdict{"SUSPICIOUS / PERLU ANALISIS LANJUT", cHigh}
	case score > 0:
		return verdict{"LOW / INDIKATOR TERBATAS", cMedium}
	}
	return verdict{"CLEAN / VERIFIED", cSafe}
}

// verdictURL menentukan klasifikasi untuk hasil triage URL.
func verdictURL(score int) verdict {
	switch {
	case score >= 40:
		return verdict{"SUSPICIOUS / PERLU VERIFIKASI", cHigh}
	case score > 0:
		return verdict{"LOW / CATATAN MINOR", cMedium}
	}
	return verdict{"CLEAN / VERIFIED", cSafe}
}

// assessAPK menyusun catatan risiko dari kombinasi temuan APK.
func assessAPK(fs []models.Finding) []assessment {
	var notes []assessment

	tokens := countCat(fs, "telegram_bot_token")
	apiEndpoints := countCat(fs, "telegram_api_endpoint")
	c2 := countCat(fs, "c2_url")
	ips := countCat(fs, "hardcoded_public_ipv4")
	phones := countCat(fs, "indonesian_phone")
	smsPerm := hasPerm(fs, "RECEIVE_SMS", "READ_SMS", "SEND_SMS")
	controlPerm := hasPerm(fs, "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN")
	netIndicator := tokens > 0 || apiEndpoints > 0 || c2 > 0

	if tokens > 0 {
		notes = append(notes, assessment{models.SeverityCritical,
			"Token Bot Telegram tertanam. Pola kanal eksfiltrasi data ke Telegram Bot API."})
	}
	if apiEndpoints > 0 && tokens == 0 {
		notes = append(notes, assessment{models.SeverityHigh,
			"Endpoint Telegram Bot API tertanam tanpa token."})
	}
	if smsPerm && netIndicator {
		notes = append(notes, assessment{models.SeverityHigh,
			"Izin SMS/OTP aktif bersama indikator jaringan eksternal. Pola pencuri OTP."})
	} else if smsPerm {
		notes = append(notes, assessment{models.SeverityMedium,
			"Izin SMS/OTP terdeteksi tanpa indikator jaringan. Fungsi izin wajib ditelusuri pada kode."})
	}
	if controlPerm {
		notes = append(notes, assessment{models.SeverityHigh,
			"Izin pemasangan paket atau kontrol perangkat terdeteksi."})
	}
	if c2 > 0 && tokens == 0 {
		notes = append(notes, assessment{models.SeverityMedium,
			fmt.Sprintf("%d URL eksternal tertanam. Kepemilikan wajib diverifikasi: layanan sah atau server C2.", c2)})
	}
	if ips > 0 {
		notes = append(notes, assessment{models.SeverityLow,
			fmt.Sprintf("%d alamat IPv4 publik tertanam.", ips)})
	}
	if phones > 0 {
		notes = append(notes, assessment{models.SeverityLow,
			fmt.Sprintf("%d nomor telepon Indonesia tertanam.", phones)})
	}
	return notes
}

// assessURL menyusun catatan risiko teknis dari hasil triage URL.
func assessURL(r *models.URLReport) []assessment {
	var notes []assessment

	if c := r.TLS; c == nil {
		notes = append(notes, assessment{models.SeverityMedium, "Tidak ada sesi TLS pada URL akhir."})
	} else {
		if !c.Trusted {
			notes = append(notes, assessment{models.SeverityHigh,
				"Sertifikat tidak tepercaya: " + c.VerifyError})
		}
		switch {
		case c.DaysRemaining < 0:
			notes = append(notes, assessment{models.SeverityHigh, "Sertifikat sudah kedaluwarsa."})
		case c.DaysRemaining < 30:
			notes = append(notes, assessment{models.SeverityMedium,
				fmt.Sprintf("Sertifikat berakhir dalam %d hari.", c.DaysRemaining)})
		}
	}
	if n := len(r.Redirects); n > 2 {
		notes = append(notes, assessment{models.SeverityMedium,
			fmt.Sprintf("Rantai redirect %d hop. Verifikasi tujuan akhir.", n)})
	}
	if len(r.Errors) > 0 {
		notes = append(notes, assessment{models.SeverityLow, "Sebagian probe gagal. Hasil tidak lengkap."})
	}
	return notes
}

// tallyText menulis jumlah temuan per severity tanpa kode warna, untuk laporan Markdown.
func tallyText(fs []models.Finding) string {
	counts := make(map[models.Severity]int)
	for _, f := range fs {
		counts[f.Severity]++
	}
	parts := make([]string, 0, len(severityOrder))
	for _, s := range severityOrder {
		parts = append(parts, fmt.Sprintf("%s %d", strings.ToUpper(string(s)), counts[s]))
	}
	return strings.Join(parts, " | ")
}

// fmtTimes mengembalikan waktu dalam UTC dan WIB.
func fmtTimes(t time.Time) (string, string) {
	return t.UTC().Format("2006-01-02 15:04:05 UTC"), t.In(jakarta).Format("2006-01-02 15:04:05 WIB")
}

// humanSize mengubah ukuran byte menjadi satuan biner yang mudah dibaca.
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
