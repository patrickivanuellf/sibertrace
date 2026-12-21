package scanner

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"sibertrace/pkg/models"
)

const (
	defaultMaxRedirects = 5
	maxGeoIPs           = 3
	defaultGeoEndpoint  = "http://ip-api.com"
	defaultUserAgent    = "SiberTrace/1.0 (forensic-triage)"
)

// URLScanner mengorkestrasi seluruh pemindaian URL.
type URLScanner struct {
	Timeout      time.Duration
	MaxRedirects int
	GeoEndpoint  string
	UserAgent    string
}

// NewURLScanner membuat scanner dengan konfigurasi default.
func NewURLScanner(timeout time.Duration) *URLScanner {
	return &URLScanner{
		Timeout:      timeout,
		MaxRedirects: defaultMaxRedirects,
		GeoEndpoint:  defaultGeoEndpoint,
		UserAgent:    defaultUserAgent,
	}
}

// Scan menjalankan triage lengkap untuk satu target.
func (s *URLScanner) Scan(ctx context.Context, raw string) (*models.URLReport, error) {
	t, err := NormalizeTarget(raw)
	if err != nil {
		return nil, err
	}

	rep := &models.URLReport{
		Input:       raw,
		Normalized:  t.URL.String(),
		Host:        t.Host,
		IsIPLiteral: t.IsIP,
		GeneratedAt: time.Now().UTC(),
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	addErr := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		rep.Errors = append(rep.Errors, fmt.Sprintf(format, args...))
	}

	// Fase 1: DNS dan HTTP probing berjalan paralel.
	wg.Add(2)
	go func() {
		defer wg.Done()
		if t.IsIP {
			return
		}
		rep.DNS = lookupDNS(ctx, t.Host)
	}()
	go func() {
		defer wg.Done()
		hops, err := s.probeHTTP(ctx, t.URL.String())
		rep.Redirects = hops
		if err != nil {
			addErr("probe HTTP: %v", err)
		}
	}()
	wg.Wait()

	if n := len(rep.Redirects); n > 0 {
		rep.FinalURL = rep.Redirects[n-1].URL
	} else {
		rep.FinalURL = rep.Normalized
	}
	finalURL, perr := url.Parse(rep.FinalURL)
	if perr != nil {
		addErr("parse URL akhir: %v", perr)
	}

	// Fase 2: TLS pada URL akhir dan geolokasi berjalan paralel.
	wg.Add(2)
	go func() {
		defer wg.Done()
		if finalURL == nil || finalURL.Scheme != "https" {
			return
		}
		info, err := s.probeTLS(ctx, finalURL.Hostname(), finalURL.Port())
		if err != nil {
			addErr("probe TLS: %v", err)
			return
		}
		rep.TLS = info
	}()
	go func() {
		defer wg.Done()
		for _, ip := range collectIPs(t, rep.DNS) {
			if ctx.Err() != nil {
				return
			}
			g := s.lookupGeo(ctx, ip)
			mu.Lock()
			rep.Geo = append(rep.Geo, g)
			mu.Unlock()
		}
	}()
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return rep, fmt.Errorf("pemindaian dibatalkan: %w", err)
	}
	return rep, nil
}

// collectIPs mengumpulkan IP unik (maks. maxGeoIPs) untuk geolokasi.
func collectIPs(t *Target, d models.DNSRecords) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(a netip.Addr) {
		if len(out) >= maxGeoIPs {
			return
		}
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	if t.IsIP {
		add(t.IP)
		return out
	}
	candidates := append(append([]string{}, d.A...), d.AAAA...)
	for _, v := range candidates {
		if a, err := netip.ParseAddr(v); err == nil {
			add(a)
		}
	}
	return out
}
