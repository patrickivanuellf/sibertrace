package report

import (
	"net/url"
	"strings"

	"sibertrace/pkg/models"
)

// Batas kontribusi tiap kelompok sinyal ke skor APK.
// Indikator yang berulang tidak menaikkan skor tanpa batas.
const (
	scoreTokenEach = 45
	scoreTokenMax  = 90
	scoreAPIOnly   = 15
	scoreURLEach   = 3
	scoreURLMax    = 10
	scoreIPv4Max   = 5
	scorePhoneEach = 2
	scorePhoneMax  = 5
	scoreSMSGroup  = 15
	scoreCtrlGroup = 15
	scoreOtherPerm = 2
	scoreOtherMax  = 10
)

// apkScore menghitung Threat Risk Score 0-100 dari sinyal yang berbeda.
func apkScore(fs []models.Finding) int {
	total := 0

	tokens := uniqueValues(fs, "telegram_bot_token", identity)
	total += min(tokens*scoreTokenEach, scoreTokenMax)
	if tokens == 0 && uniqueValues(fs, "telegram_api_endpoint", identity) > 0 {
		total += scoreAPIOnly
	}

	total += min(uniqueValues(fs, "c2_url", hostKey)*scoreURLEach, scoreURLMax)
	total += min(uniqueValues(fs, "hardcoded_public_ipv4", identity), scoreIPv4Max)
	total += min(uniqueValues(fs, "indonesian_phone", identity)*scorePhoneEach, scorePhoneMax)

	if hasPerm(fs, "RECEIVE_SMS", "READ_SMS", "SEND_SMS") {
		total += scoreSMSGroup
	}
	if hasPerm(fs, "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW") {
		total += scoreCtrlGroup
	}
	total += min(otherPermCount(fs)*scoreOtherPerm, scoreOtherMax)

	return min(total, maxScore)
}

// uniqueValues menghitung nilai unik untuk satu kategori setelah dinormalisasi key.
func uniqueValues(fs []models.Finding, cat string, key func(string) string) int {
	seen := make(map[string]struct{})
	for _, f := range fs {
		if f.Category == cat {
			seen[key(f.Value)] = struct{}{}
		}
	}
	return len(seen)
}

// otherPermCount menghitung izin berbahaya yang tidak termasuk kelompok SMS atau kontrol perangkat.
func otherPermCount(fs []models.Finding) int {
	grouped := map[string]bool{
		"RECEIVE_SMS": true, "READ_SMS": true, "SEND_SMS": true,
		"REQUEST_INSTALL_PACKAGES": true, "BIND_ACCESSIBILITY_SERVICE": true,
		"BIND_DEVICE_ADMIN": true, "SYSTEM_ALERT_WINDOW": true,
	}
	seen := make(map[string]struct{})
	for _, f := range fs {
		if f.Category != "dangerous_permission" {
			continue
		}
		short := permShort(f.Value)
		if !grouped[short] {
			seen[short] = struct{}{}
		}
	}
	return len(seen)
}

func identity(s string) string { return s }

// hostKey mengambil hostname huruf kecil dari URL, supaya satu host dihitung sekali.
func hostKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	return strings.ToLower(u.Hostname())
}
