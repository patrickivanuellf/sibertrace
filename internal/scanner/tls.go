package scanner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"sibertrace/pkg/models"
)

// probeTLS mengambil sertifikat server lalu memverifikasinya secara terpisah,
// sehingga sertifikat yang tidak tepercaya tetap dapat dianalisis.
func (s *URLScanner) probeTLS(ctx context.Context, host, port string) (*models.CertInfo, error) {
	if port == "" {
		port = "443"
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.Timeout},
		Config: &tls.Config{
			ServerName: host,
			// Verifikasi dilakukan manual di bawah agar sertifikat tidak tepercaya tetap terekam.
			InsecureSkipVerify: true, //nolint:gosec
		},
	}

	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("handshake TLS ke %s:%s: %w", host, port, err)
	}
	defer conn.Close()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, errors.New("koneksi bukan tls.Conn")
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("server tidak mengirim sertifikat")
	}

	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}

	info := certInfo(leaf)
	opts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: inter,
		CurrentTime:   time.Now(),
	}
	if _, err := leaf.Verify(opts); err != nil {
		info.VerifyError = err.Error()
	} else {
		info.Trusted = true
	}
	return info, nil
}

func certInfo(c *x509.Certificate) *models.CertInfo {
	sum := sha256.Sum256(c.Raw)
	return &models.CertInfo{
		Subject:       c.Subject.String(),
		Issuer:        c.Issuer.String(),
		SerialNumber:  strings.ToUpper(c.SerialNumber.Text(16)),
		DNSNames:      c.DNSNames,
		ValidFrom:     c.NotBefore.UTC(),
		ValidTo:       c.NotAfter.UTC(),
		DaysRemaining: int(time.Until(c.NotAfter).Hours() / 24),
		SHA256:        strings.ToUpper(hex.EncodeToString(sum[:])),
	}
}
