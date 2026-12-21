package apk

import "testing"

func TestExternalURLRules(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{"host eksternal biasa diterima", "https://mirror.contoh-cdn.id/fdroid/repo", true},
		{"localhost ditolak", "http://localhost:8080/x", false},
		{"loopback ditolak", "http://127.0.0.1/x", false},
		{"placeholder example.com ditolak", "https://example.com/x", false},
		{"subdomain example.com ditolak", "https://api.example.com/x", false},
		{"namespace w3.org ditolak", "http://www.w3.org/2000/svg", false},
		{"domain standar google ditolak", "https://play.googleapis.com/x", false},
		{"alamat onion tidak masuk c2", "http://abcdef.onion/x", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := acceptExternalURL(tc.raw)
			if ok != tc.want {
				t.Fatalf("acceptExternalURL(%q) = %v, want %v", tc.raw, ok, tc.want)
			}
		})
	}
}

func TestOnionURLRule(t *testing.T) {
	if _, ok := acceptOnionURL("http://abcdef.onion/x"); !ok {
		t.Fatal("alamat .onion seharusnya dilaporkan sebagai onion_url")
	}
	if _, ok := acceptOnionURL("https://contoh.id/x"); ok {
		t.Fatal("URL biasa tidak boleh dilaporkan sebagai onion_url")
	}
}
