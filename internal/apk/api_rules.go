package apk

import (
	"strings"

	"sibertrace/pkg/models"
)

// dangerousAPI memetakan referensi method Dalvik ke kategori dan teknik MITRE ATT&CK Mobile.
type dangerousAPI struct {
	ref      string // format: "Lkelas/;.metode" (sama dengan keluaran ParseDEX)
	category string
	severity models.Severity
	mitre    string
}

// dangerousAPIs hanya memuat API yang punya makna keamanan jelas.
// Kehadiran di DEX menunjukkan kode yang memanggil API tersebut, bukan sekadar izin dideklarasikan.
var dangerousAPIs = []dangerousAPI{
	{"Landroid/telephony/SmsManager;.sendTextMessage", "api_sms_send", models.SeverityHigh, "T1582 SMS Control"},
	{"Landroid/telephony/SmsManager;.sendMultipartTextMessage", "api_sms_send", models.SeverityHigh, "T1582 SMS Control"},
	{"Landroid/telephony/SmsManager;.sendDataMessage", "api_sms_send", models.SeverityHigh, "T1582 SMS Control"},
	{"Landroid/content/pm/PackageInstaller;.createSession", "api_package_install", models.SeverityHigh, "T1407 Download New Code at Runtime"},
	{"Landroid/app/DownloadManager;.enqueue", "api_package_install", models.SeverityMedium, "T1105 Ingress Tool Transfer"},
	{"Landroid/accessibilityservice/AccessibilityService;.performGlobalAction", "api_accessibility_control", models.SeverityHigh, "T1417 Input Capture"},
	{"Landroid/accessibilityservice/AccessibilityService;.dispatchGesture", "api_accessibility_control", models.SeverityHigh, "T1417 Input Capture"},
	{"Landroid/app/admin/DevicePolicyManager;.lockNow", "api_device_admin", models.SeverityHigh, "T1401 Device Lock"},
	{"Landroid/app/admin/DevicePolicyManager;.resetPassword", "api_device_admin", models.SeverityHigh, "T1401 Device Lock"},
	{"Landroid/telephony/SmsMessage;.createFromPdu", "api_sms_read", models.SeverityMedium, "T1412 Capture SMS Messages"},
}

// apiIndex memetakan referensi ke aturan, untuk pencarian cepat.
var apiIndex = func() map[string]dangerousAPI {
	m := make(map[string]dangerousAPI, len(dangerousAPIs))
	for _, a := range dangerousAPIs {
		m[a.ref] = a
	}
	return m
}()

// matchDangerousAPIs mengembalikan aturan API yang ditemukan pada daftar referensi method.
func matchDangerousAPIs(refs []string) []dangerousAPI {
	seen := make(map[string]bool)
	var out []dangerousAPI
	for _, r := range refs {
		if a, ok := apiIndex[strings.TrimSpace(r)]; ok && !seen[a.ref] {
			seen[a.ref] = true
			out = append(out, a)
		}
	}
	return out
}
