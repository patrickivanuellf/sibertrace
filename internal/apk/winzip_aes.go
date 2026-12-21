package apk

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
)

const (
	aesMethodID   = 99     // metode kompresi untuk WinZip AES
	aesExtraID    = 0x9901 // ID extra field AES
	aesPBKDF2Iter = 1000   // jumlah iterasi PBKDF2 yang ditetapkan spesifikasi WinZip
	aesAuthLen    = 10     // panjang kode autentikasi HMAC-SHA1 yang dipotong
)

type aesParams struct {
	keyLen  int
	saltLen int
	method  uint16 // metode kompresi sebenarnya
}

// parseAESExtra membaca extra field 0x9901 untuk mengetahui kekuatan kunci dan metode asli.
func parseAESExtra(extra []byte) (aesParams, error) {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra[0:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))
		if 4+size > len(extra) {
			break
		}
		data := extra[4 : 4+size]
		if id == aesExtraID {
			if len(data) < 7 {
				return aesParams{}, errors.New("extra field AES tidak valid")
			}
			var p aesParams
			switch data[4] {
			case 1:
				p.keyLen, p.saltLen = 16, 8
			case 2:
				p.keyLen, p.saltLen = 24, 12
			case 3:
				p.keyLen, p.saltLen = 32, 16
			default:
				return aesParams{}, errors.New("kekuatan kunci AES tidak dikenal")
			}
			p.method = binary.LittleEndian.Uint16(data[5:7])
			return p, nil
		}
		extra = extra[4+size:]
	}
	return aesParams{}, errors.New("extra field AES (0x9901) tidak ditemukan")
}

// decryptAES membuka data WinZip AES. Mengembalikan data terkompresi dan metode asli.
// Susunan data: salt | pwverify (2 byte) | ciphertext | auth (10 byte).
func decryptAES(extra, raw []byte, password string) ([]byte, uint16, error) {
	p, err := parseAESExtra(extra)
	if err != nil {
		return nil, 0, err
	}
	hdrLen := p.saltLen + 2
	if len(raw) < hdrLen+aesAuthLen {
		return nil, 0, errBadData
	}
	salt := raw[:p.saltLen]
	verify := raw[p.saltLen:hdrLen]
	cipherText := raw[hdrLen : len(raw)-aesAuthLen]
	auth := raw[len(raw)-aesAuthLen:]

	keys := pbkdf2SHA1([]byte(password), salt, aesPBKDF2Iter, 2*p.keyLen+2)
	encKey := keys[:p.keyLen]
	macKey := keys[p.keyLen : 2*p.keyLen]
	pwv := keys[2*p.keyLen:]
	if !hmac.Equal(pwv, verify) {
		return nil, 0, errWrongPassword
	}

	mac := hmac.New(sha1.New, macKey)
	mac.Write(cipherText)
	if !hmac.Equal(mac.Sum(nil)[:aesAuthLen], auth) {
		return nil, 0, errBadData
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, 0, err
	}
	// WinZip memakai CTR dengan counter little-endian 64-bit yang mulai dari 1.
	out := make([]byte, len(cipherText))
	var ctr, ks [aes.BlockSize]byte
	n := uint64(1)
	for off := 0; off < len(cipherText); off += aes.BlockSize {
		binary.LittleEndian.PutUint64(ctr[:8], n)
		block.Encrypt(ks[:], ctr[:])
		end := min(off+aes.BlockSize, len(cipherText))
		for i := off; i < end; i++ {
			out[i] = cipherText[i] ^ ks[i-off]
		}
		n++
	}
	return out, p.method, nil
}

// pbkdf2SHA1 menurunkan kunci dengan PBKDF2-HMAC-SHA1 (RFC 8018).
func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	out := make([]byte, 0, keyLen)
	for block := uint32(1); len(out) < keyLen; block++ {
		mac := hmac.New(sha1.New, password)
		mac.Write(salt)
		var be [4]byte
		binary.BigEndian.PutUint32(be[:], block)
		mac.Write(be[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}
