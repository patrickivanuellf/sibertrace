package custody

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyLogDetectsTamper(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 3; i++ {
		ev := &Event{Phase: "start", RunID: "r", TimeUTC: "2026-01-01T00:00:00Z", Tool: "sibertrace"}
		if err := appendEvent(logPath, ev); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := VerifyLog(logPath); err != nil || n != 3 {
		t.Fatalf("log utuh: n=%d err=%v", n, err)
	}

	b, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(b), `"phase":"start"`, `"phase":"finish"`, 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLog(logPath); err == nil {
		t.Fatal("log yang diubah seharusnya terdeteksi")
	}
}
