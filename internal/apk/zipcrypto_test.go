package apk

import (
	"bytes"
	"testing"
)

// encryptZipCrypto adalah kebalikan dekripsi, hanya untuk pengujian round-trip.
func encryptZipCrypto(plain []byte, password string, header [12]byte) []byte {
	z := newZipCrypto(password)
	out := make([]byte, 0, 12+len(plain))
	for _, b := range header {
		c := b ^ z.keyByte()
		z.update(b)
		out = append(out, c)
	}
	for _, b := range plain {
		c := b ^ z.keyByte()
		z.update(b)
		out = append(out, c)
	}
	return out
}

func TestZipCryptoRoundTrip(t *testing.T) {
	plain := []byte("isi uji untuk zipcrypto")
	var hdr [12]byte
	hdr[11] = 0x5A // byte pemeriksaan
	raw := encryptZipCrypto(plain, "infected", hdr)

	got, err := decryptZipCrypto(raw, "infected", 0x5A)
	if err != nil {
		t.Fatalf("dekripsi gagal: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("hasil %q, want %q", got, plain)
	}
}

func TestZipCryptoWrongPassword(t *testing.T) {
	var hdr [12]byte
	hdr[11] = 0x5A
	raw := encryptZipCrypto([]byte("data"), "infected", hdr)
	if _, err := decryptZipCrypto(raw, "salah", 0x5A); err == nil {
		t.Fatal("password salah seharusnya ditolak")
	}
}
