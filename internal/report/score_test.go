package report

import (
	"testing"

	"sibertrace/pkg/models"
)

func TestAPKScoreCapsAndSignals(t *testing.T) {
	tests := []struct {
		name string
		fs   []models.Finding
		want int
	}{
		{"kosong", nil, 0},
		{
			"satu token telegram",
			[]models.Finding{{Category: "telegram_bot_token", Value: "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
			45,
		},
		{
			"URL banyak host dibatasi cap 10",
			[]models.Finding{
				{Category: "c2_url", Value: "https://a.example.id/x"},
				{Category: "c2_url", Value: "https://b.example.id/x"},
				{Category: "c2_url", Value: "https://c.example.id/x"},
				{Category: "c2_url", Value: "https://d.example.id/x"},
				{Category: "c2_url", Value: "https://e.example.id/x"},
			},
			10,
		},
		{
			"URL host sama dihitung sekali",
			[]models.Finding{
				{Category: "c2_url", Value: "https://a.example.id/1"},
				{Category: "c2_url", Value: "https://a.example.id/2"},
			},
			3,
		},
		{
			"izin SMS saja",
			[]models.Finding{{Category: "dangerous_permission", Value: "android.permission.READ_SMS"}},
			15,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := apkScore(tc.fs); got != tc.want {
				t.Fatalf("apkScore = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestAPKScoreNeverExceeds100(t *testing.T) {
	var fs []models.Finding
	for i := 0; i < 10; i++ {
		fs = append(fs, models.Finding{Category: "telegram_bot_token", Value: string(rune('A'+i)) + "_token"})
	}
	if got := apkScore(fs); got > 100 {
		t.Fatalf("skor %d melebihi 100", got)
	}
}
