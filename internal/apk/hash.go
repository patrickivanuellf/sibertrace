package apk

import (
	"context"
	"crypto/md5" //nolint:gosec // MD5 dipakai sebagai identifier integritas standar forensik, bukan keamanan
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// ctxReader membatalkan pembacaan segera setelah context selesai.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// Hashes berisi ukuran dan digest integritas barang bukti.
type Hashes struct {
	Size   int64
	MD5    string
	SHA256 string
}

// computeHashes menghitung MD5 dan SHA-256 dalam satu kali pembacaan file.
func computeHashes(ctx context.Context, path string) (Hashes, error) {
	f, err := os.Open(path)
	if err != nil {
		return Hashes{}, fmt.Errorf("buka file: %w", err)
	}
	defer f.Close()

	m := md5.New()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(m, h), ctxReader{ctx: ctx, r: f})
	if err != nil {
		return Hashes{}, fmt.Errorf("hitung hash: %w", err)
	}
	return Hashes{
		Size:   n,
		MD5:    hex.EncodeToString(m.Sum(nil)),
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}
