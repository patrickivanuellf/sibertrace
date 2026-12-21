package report

import "sibertrace/pkg/models"

// ScorePart adalah satu sumbu skor APK beserta poin yang diperoleh dan batas maksimumnya.
type ScorePart struct {
	Label  string
	Points int
	Max    int
}

// APKScoreParts memecah skor APK menjadi sumbunya dengan aturan yang sama dengan apkScore.
// Sumbu yang tidak berlaku pada berkas ini tidak dimasukkan.
func APKScoreParts(r *models.APKReport) []ScorePart {
	fs := filterFindings(r.Findings)
	var parts []ScorePart

	tokens := uniqueValues(fs, "telegram_bot_token", identity)
	if tokens > 0 {
		parts = append(parts, ScorePart{"telegram token", min(tokens*scoreTokenEach, scoreTokenMax), scoreTokenMax})
	}
	if tokens == 0 && uniqueValues(fs, "telegram_api_endpoint", identity) > 0 {
		parts = append(parts, ScorePart{"telegram api", scoreAPIOnly, scoreAPIOnly})
	}

	if hosts := uniqueValues(fs, "c2_url", hostKey); hosts > 0 {
		parts = append(parts, ScorePart{"c2 hosts", min(hosts*scoreURLEach, scoreURLMax), scoreURLMax})
	}
	if n := uniqueValues(fs, "hardcoded_public_ipv4", identity); n > 0 {
		parts = append(parts, ScorePart{"ipv4", min(n, scoreIPv4Max), scoreIPv4Max})
	}
	if n := uniqueValues(fs, "indonesian_phone", identity); n > 0 {
		parts = append(parts, ScorePart{"phone", min(n*scorePhoneEach, scorePhoneMax), scorePhoneMax})
	}
	if hasPerm(fs, "RECEIVE_SMS", "READ_SMS", "SEND_SMS") {
		parts = append(parts, ScorePart{"sms/otp", scoreSMSGroup, scoreSMSGroup})
	}
	if hasPerm(fs, "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW") {
		parts = append(parts, ScorePart{"device control", scoreCtrlGroup, scoreCtrlGroup})
	}
	if n := otherPermCount(fs); n > 0 {
		parts = append(parts, ScorePart{"perms", min(n*scoreOtherPerm, scoreOtherMax), scoreOtherMax})
	}
	return parts
}
