package apk

import (
	"bytes"
	"context"
	"testing"

	"sibertrace/pkg/models"
)

func TestScanDEXDetectsSMSSend(t *testing.T) {
	dex := buildDEX("Landroid/telephony/SmsManager;", "sendTextMessage")
	agg := newAggregator()
	if _, _, err := scanDEX(context.Background(), "classes.dex", bytes.NewReader(dex), agg); err != nil {
		t.Fatalf("scanDEX gagal: %v", err)
	}
	found := false
	for _, f := range agg.findings() {
		if f.Category == "api_sms_send" && f.Value == "Landroid/telephony/SmsManager;.sendTextMessage" {
			found = true
			if f.Severity != models.SeverityHigh {
				t.Fatalf("severity = %s, want high", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("api_sms_send tidak terdeteksi: %+v", agg.findings())
	}
}
