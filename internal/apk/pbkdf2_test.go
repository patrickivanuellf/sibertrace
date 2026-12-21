package apk

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Vektor uji dari RFC 6070, PBKDF2-HMAC-SHA1 dengan password "password" dan salt "salt".
func TestPBKDF2RFC6070(t *testing.T) {
	tests := []struct {
		iter int
		want string
	}{
		{1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"},
		{2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"},
	}
	for _, tc := range tests {
		got := pbkdf2SHA1([]byte("password"), []byte("salt"), tc.iter, 20)
		want, _ := hex.DecodeString(tc.want)
		if !bytes.Equal(got, want) {
			t.Fatalf("iter=%d: got %x, want %s", tc.iter, got, tc.want)
		}
	}
}
