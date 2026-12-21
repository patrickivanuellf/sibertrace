package report

import (
	"fmt"
	"strings"

	"sibertrace/pkg/models"
)

// Item adalah satu baris untuk tampilan interaktif (TUI).
type Item struct {
	Severity  models.Severity
	Kind      string
	Value     string
	Locations []string
	Count     int
	Mitre     string
	Detail    string
}

// View adalah ringkasan hasil yang dipakai tampilan interaktif.
type View struct {
	Score       int
	Verdict     string
	Indicators  []Item
	Permissions []Item
}

// BuildAPKView menyusun tampilan dari laporan APK, memakai aturan yang sama
// dengan keluaran terminal dan laporan Markdown.
func BuildAPKView(r *models.APKReport) View {
	findings := filterFindings(r.Findings)
	network, perms := splitFindings(findings)
	score := apkScore(findings)
	v := View{Score: score, Verdict: verdictAPK(findings, score).label}

	for _, f := range network {
		v.Indicators = append(v.Indicators, Item{
			Severity:  f.Severity,
			Kind:      kindShort(f.Category),
			Value:     f.Value,
			Locations: locationsOf(f),
			Count:     f.Count,
			Mitre:     mitreOrDash(mitreText(f)),
			Detail:    categoryLabel(f),
		})
	}
	for _, f := range perms {
		short := permShort(f.Value)
		v.Permissions = append(v.Permissions, Item{
			Severity:  f.Severity,
			Kind:      short,
			Value:     dashOr(permissionName(short), unclassified),
			Locations: locationsOf(f),
			Count:     f.Count,
			Mitre:     mitreOrDash(permissionMitreText(short)),
			Detail:    f.Value,
		})
	}
	return v
}

// BuildURLView menyusun tampilan dari hasil triage URL.
// Catatan risiko masuk ke Indicators, sedangkan DNS, rantai HTTP, dan TLS masuk ke Permissions.
func BuildURLView(r *models.URLReport) View {
	notes := assessURL(r)
	score := scoreOf(sevsOfNotes(notes))
	v := View{Score: score, Verdict: verdictURL(score).label}

	for _, n := range notes {
		v.Indicators = append(v.Indicators, Item{
			Severity: n.sev,
			Kind:     "risiko",
			Value:    n.text,
			Mitre:    "-",
		})
	}

	records := []struct {
		kind string
		vals []string
	}{
		{"DNS A", r.DNS.A},
		{"DNS AAAA", r.DNS.AAAA},
		{"DNS NS", r.DNS.NS},
		{"DNS MX", r.DNS.MX},
		{"DNS TXT", r.DNS.TXT},
	}
	for _, d := range records {
		if len(d.vals) > 0 {
			v.Permissions = append(v.Permissions, Item{
				Kind:  d.kind,
				Value: strings.Join(d.vals, ", "),
				Mitre: "-",
			})
		}
	}
	if r.DNS.CNAME != "" {
		v.Permissions = append(v.Permissions, Item{Kind: "DNS CNAME", Value: r.DNS.CNAME, Mitre: "-"})
	}
	for _, h := range r.Redirects {
		v.Permissions = append(v.Permissions, Item{
			Kind:   fmt.Sprintf("HTTP hop%d", h.Step),
			Value:  h.Status + "  " + h.URL,
			Mitre:  "-",
			Detail: "server " + valueOr(h.Server, "-") + " | x-powered-by " + valueOr(h.XPoweredBy, "-"),
		})
	}
	if c := r.TLS; c != nil {
		v.Permissions = append(v.Permissions, Item{
			Kind:   "TLS",
			Value:  c.Subject + " | issuer " + c.Issuer,
			Mitre:  "-",
			Detail: "berlaku hingga " + fmtDate(c.ValidTo) + " | sha256 " + c.SHA256,
		})
	}
	return v
}

// locationsOf mengembalikan daftar lokasi artefak untuk satu temuan.
func locationsOf(f models.Finding) []string {
	if len(f.Locations) > 0 {
		return f.Locations
	}
	if f.Location != "" {
		return []string{f.Location}
	}
	return nil
}

// mitreOrDash mengembalikan "-" jika tidak ada pemetaan MITRE ATT&CK.
func mitreOrDash(s string) string {
	if s == "" || s == noMitre {
		return "-"
	}
	return s
}
