package apk

import "hash/crc32"

// zipCrypto adalah cipher PKWARE "traditional encryption" (ZipCrypto).
type zipCrypto struct {
	k0, k1, k2 uint32
}

// newZipCrypto menyiapkan kunci dari password.
func newZipCrypto(password string) *zipCrypto {
	z := &zipCrypto{k0: 0x12345678, k1: 0x23456789, k2: 0x34567890}
	for i := 0; i < len(password); i++ {
		z.update(password[i])
	}
	return z
}

func (z *zipCrypto) update(c byte) {
	z.k0 = crc32.IEEETable[(z.k0^uint32(c))&0xff] ^ (z.k0 >> 8)
	z.k1 = (z.k1+(z.k0&0xff))*134775813 + 1
	z.k2 = crc32.IEEETable[(z.k2^(z.k1>>24))&0xff] ^ (z.k2 >> 8)
}

func (z *zipCrypto) keyByte() byte {
	temp := z.k2 | 2
	return byte((temp * (temp ^ 1)) >> 8)
}

// decrypt membalik satu byte terenkripsi dan memperbarui kunci dengan byte hasil.
func (z *zipCrypto) decrypt(c byte) byte {
	p := c ^ z.keyByte()
	z.update(p)
	return p
}

// decryptZipCrypto membuka data ZipCrypto. check adalah byte ke-12 header yang harus cocok.
// Kecocokan ini hanya saran awal; CRC di decompress tetap menjadi pemeriksaan akhir.
func decryptZipCrypto(raw []byte, password string, check byte) ([]byte, error) {
	if len(raw) < 12 {
		return nil, errBadData
	}
	z := newZipCrypto(password)
	var hdr [12]byte
	for i := 0; i < 12; i++ {
		hdr[i] = z.decrypt(raw[i])
	}
	if hdr[11] != check {
		return nil, errWrongPassword
	}
	out := make([]byte, len(raw)-12)
	for i, c := range raw[12:] {
		out[i] = z.decrypt(c)
	}
	return out, nil
}
