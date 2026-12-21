package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"sibertrace/pkg/models"
)

// lookupDNS menjalankan query A, AAAA, CNAME, NS, MX, dan TXT secara konkuren.
func lookupDNS(ctx context.Context, host string) models.DNSRecords {
	out := models.DNSRecords{Errors: make(map[string]string)}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	fail := func(kind string, err error) {
		if err == nil || isNotFound(err) {
			return
		}
		mu.Lock()
		out.Errors[kind] = err.Error()
		mu.Unlock()
	}

	r := net.DefaultResolver
	wg.Add(6)
	go func() {
		defer wg.Done()
		addrs, err := r.LookupNetIP(ctx, "ip4", host)
		out.A = addrsToStrings(addrs)
		fail("A", err)
	}()
	go func() {
		defer wg.Done()
		addrs, err := r.LookupNetIP(ctx, "ip6", host)
		out.AAAA = addrsToStrings(addrs)
		fail("AAAA", err)
	}()
	go func() {
		defer wg.Done()
		cname, err := r.LookupCNAME(ctx, host)
		cname = strings.TrimSuffix(cname, ".")
		if err == nil && !strings.EqualFold(cname, host) {
			out.CNAME = cname
		}
		fail("CNAME", err)
	}()
	go func() {
		defer wg.Done()
		nss, err := r.LookupNS(ctx, host)
		for _, ns := range nss {
			out.NS = append(out.NS, strings.TrimSuffix(ns.Host, "."))
		}
		fail("NS", err)
	}()
	go func() {
		defer wg.Done()
		mxs, err := r.LookupMX(ctx, host)
		for _, mx := range mxs {
			out.MX = append(out.MX, fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
		}
		fail("MX", err)
	}()
	go func() {
		defer wg.Done()
		txt, err := r.LookupTXT(ctx, host)
		out.TXT = txt
		fail("TXT", err)
	}()

	wg.Wait()
	return out
}

func addrsToStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// isNotFound mengenali respons NXDOMAIN / tidak ada record agar tidak dianggap error.
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
