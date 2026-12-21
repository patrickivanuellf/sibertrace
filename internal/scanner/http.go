package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"sibertrace/pkg/models"
)

// ErrTooManyRedirects dikembalikan jika rantai redirect melebihi batas.
var ErrTooManyRedirects = errors.New("jumlah redirect melebihi batas maksimum")

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// probeHTTP mengikuti redirect secara manual agar setiap hop tercatat.
func (s *URLScanner) probeHTTP(ctx context.Context, start string) ([]models.HopResult, error) {
	client := &http.Client{
		Timeout: s.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var hops []models.HopResult
	cur := start
	for step := 0; step <= s.MaxRedirects; step++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return hops, fmt.Errorf("bentuk request ke %s: %w", cur, err)
		}
		req.Header.Set("User-Agent", s.UserAgent)
		req.Header.Set("Accept", "*/*")

		resp, err := client.Do(req)
		if err != nil {
			return hops, fmt.Errorf("request ke %s: %w", cur, err)
		}
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()

		hops = append(hops, models.HopResult{
			Step:       step + 1,
			URL:        cur,
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Server:     resp.Header.Get("Server"),
			XPoweredBy: resp.Header.Get("X-Powered-By"),
		})

		loc := resp.Header.Get("Location")
		if !isRedirect(resp.StatusCode) || loc == "" {
			return hops, nil
		}

		base, err := url.Parse(cur)
		if err != nil {
			return hops, fmt.Errorf("parse URL dasar %s: %w", cur, err)
		}
		ref, err := url.Parse(loc)
		if err != nil {
			return hops, fmt.Errorf("header Location tidak valid %q: %w", loc, err)
		}
		next := base.ResolveReference(ref).String()
		hops[len(hops)-1].Location = next

		if step == s.MaxRedirects {
			return hops, ErrTooManyRedirects
		}
		cur = next
	}
	return hops, nil
}
