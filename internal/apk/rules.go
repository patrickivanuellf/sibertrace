package apk

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"sibertrace/pkg/models"
)

// rule memasangkan pola regex dengan fungsi filter yang mengurangi false positive.
type rule struct {
	category string
	severity models.Severity
	re       *regexp.Regexp
	accept   func(string) (string, bool)
}

var (
	reTelegramToken = regexp.MustCompile(`[0-9]{8,10}:[a-zA-Z0-9_-]{35}`)
	reTelegramAPI   = regexp.MustCompile(`api\.telegram\.org/bot[A-Za-z0-9_:/.%\-?=&]{0,256}`)
	reURL           = regexp.MustCompile(`https?://[A-Za-z0-9\-._~:/?#\[\]@!$&*+,;=%]{4,512}`)
	reIPv4          = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	rePhoneID       = regexp.MustCompile(`(?:\+628|\b08)[1-9][0-9]{6,10}\b`)
	reDangerousPerm = regexp.MustCompile(`android\.permission\.(?:RECEIVE_SMS|READ_SMS|SEND_SMS|READ_CONTACTS|REQUEST_INSTALL_PACKAGES|RECEIVE_WAP_PUSH|READ_CALL_LOG|BIND_ACCESSIBILITY_SERVICE|BIND_DEVICE_ADMIN|SYSTEM_ALERT_WINDOW)`)
)

// benignDomains adalah domain yang lazim tertanam di APK sebagai identitas namespace,
// dokumentasi library, atau lisensi, dan bukan alamat server.
// Pencocokan dilakukan per sufiks domain, sehingga www.w3.org ikut tercakup.
var benignDomains = []string{
	// Namespace XML, SVG, dan RDF
	"w3.org",
	"xml.org",
	"xmlpull.org",
	"purl.org",
	"creativecommons.org",
	"adobe.com",
	"inkscape.org",
	"sodipodi.sourceforge.net",
	"schemas.android.com",
	"schemas.microsoft.com",
	"json-schema.org",
	"relaxng.org",
	// Dokumentasi dan library
	"apache.org",
	"logback.qos.ch",
	"slf4j.org",
	"kotlinlang.org",
	"oracle.com",
	"sun.com",
	"ietf.org",
	"gnu.org",
	"bouncycastle.org",
	"joda.org",
	"github.com",
	"jetbrains.com",
	"githubusercontent.com",
	// Layanan Google dan Android
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"googleusercontent.com",
	"googlesource.com",
	"android.com",
}

// placeholderSuffixes adalah domain uji atau dokumentasi yang dipakai contoh kode.
var placeholderSuffixes = []string{
	"example.com", "example.net", "example.org",
	".test", ".example", ".invalid", ".localhost",
}

// rules dikompilasi sekali dan aman dipakai bersamaan oleh banyak goroutine.
var rules = []rule{
	{"telegram_bot_token", models.SeverityCritical, reTelegramToken, acceptAny},
	{"telegram_api_endpoint", models.SeverityHigh, reTelegramAPI, acceptAny},
	{"c2_url", models.SeverityMedium, reURL, acceptExternalURL},
	{"onion_url", models.SeverityLow, reURL, acceptOnionURL},
	{"hardcoded_public_ipv4", models.SeverityLow, reIPv4, acceptPublicIPv4},
	{"indonesian_phone", models.SeverityMedium, rePhoneID, acceptAny},
	{"dangerous_permission", models.SeverityHigh, reDangerousPerm, acceptAny},
}

func acceptAny(s string) (string, bool) {
	return s, true
}

// hostOf mengambil hostname huruf kecil dari URL, atau string kosong jika tidak valid.
func hostOf(raw string) (string, string) {
	s := strings.TrimRight(raw, ".,;:!?)]}'\"")
	u, err := url.Parse(s)
	if err != nil {
		return s, ""
	}
	return s, strings.ToLower(u.Hostname())
}

func isBenignDomain(host string) bool {
	for _, d := range benignDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func isPlaceholder(host string) bool {
	for _, p := range placeholderSuffixes {
		if host == p || strings.HasSuffix(host, "."+strings.TrimPrefix(p, ".")) || host == strings.TrimPrefix(p, ".") {
			return true
		}
		if strings.HasPrefix(p, ".") && strings.HasSuffix(host, p) {
			return true
		}
	}
	return false
}

// isLoopback menandai localhost dan alamat yang hanya berlaku di perangkat sendiri.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		if ip, err := netip.ParseAddr(h); err == nil {
			return ip.IsLoopback() || ip.IsUnspecified()
		}
	}
	return false
}

// acceptExternalURL menolak URL yang bukan indikator C2: domain standar, namespace,
// loopback, placeholder, Telegram API (sudah ditangani rule tersendiri), dan .onion.
func acceptExternalURL(raw string) (string, bool) {
	s, host := hostOf(raw)
	if host == "" || host == "api.telegram.org" {
		return "", false
	}
	if strings.HasSuffix(host, ".onion") {
		return "", false
	}
	if isLoopback(host) || isPlaceholder(host) || isBenignDomain(host) {
		return "", false
	}
	return s, true
}

// acceptOnionURL meloloskan alamat Tor. Ini dilaporkan sebagai informasi, bukan C2.
func acceptOnionURL(raw string) (string, bool) {
	s, host := hostOf(raw)
	if strings.HasPrefix(host, "foobar.") || strings.HasPrefix(host, "example.") {
		return "", false
	}
	if strings.HasSuffix(host, ".onion") {
		return s, true
	}
	return "", false
}

// acceptPublicIPv4 hanya meloloskan IPv4 publik yang valid.
func acceptPublicIPv4(s string) (string, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return "", false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || s == "255.255.255.255" {
		return "", false
	}
	return s, true
}
