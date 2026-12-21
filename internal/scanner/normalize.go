package scanner

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

const maxInputLength = 2048

var hostPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Target adalah hasil validasi dan normalisasi input pengguna.
type Target struct {
	Input string
	URL   *url.URL
	Host  string
	IP    netip.Addr
	IsIP  bool
}

// NormalizeTarget memvalidasi input dan menghasilkan Target yang siap dipindai.
func NormalizeTarget(raw string) (*Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("target URL kosong")
	}
	if len(s) > maxInputLength {
		return nil, fmt.Errorf("target URL melebihi %d karakter", maxInputLength)
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse URL %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("skema %q tidak didukung, gunakan http atau https", u.Scheme)
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, fmt.Errorf("host tidak ditemukan pada %q", raw)
	}

	t := &Target{Input: raw, Host: host, URL: u}
	if ip, err := netip.ParseAddr(host); err == nil {
		t.IP = ip
		t.IsIP = true
	} else if len(host) > 253 || !hostPattern.MatchString(host) {
		return nil, fmt.Errorf("hostname tidak valid: %q (gunakan punycode untuk nama domain non-ASCII)", host)
	}

	// Kredensial dan fragment dibuang agar laporan tidak membocorkan rahasia.
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	switch {
	case u.Port() != "":
		u.Host = net.JoinHostPort(host, u.Port())
	case t.IsIP && t.IP.Is6():
		u.Host = "[" + host + "]"
	default:
		u.Host = host
	}
	return t, nil
}
