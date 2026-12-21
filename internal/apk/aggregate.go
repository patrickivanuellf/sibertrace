package apk

import (
	"sort"
	"sync"

	"sibertrace/pkg/models"
)

// maxLocations membatasi jumlah lokasi yang disimpan per temuan agar memori tetap kecil.
const maxLocations = 50

type item struct {
	category string
	severity models.Severity
	value    string
	entries  map[string]struct{}
}

// aggregator mengumpulkan temuan unik lintas entri ZIP secara thread-safe.
type aggregator struct {
	mu    sync.Mutex
	items map[string]*item
}

func newAggregator() *aggregator {
	return &aggregator{items: make(map[string]*item)}
}

func (a *aggregator) add(category string, sev models.Severity, value, entry string) {
	key := category + "\x00" + value

	a.mu.Lock()
	defer a.mu.Unlock()

	it, ok := a.items[key]
	if !ok {
		it = &item{
			category: category,
			severity: sev,
			value:    value,
			entries:  make(map[string]struct{}),
		}
		a.items[key] = it
	}
	it.entries[entry] = struct{}{}
}

// findings menghasilkan daftar temuan terurut: severity menurun, lalu kategori, lalu nilai.
func (a *aggregator) findings() []models.Finding {
	a.mu.Lock()
	defer a.mu.Unlock()

	out := make([]models.Finding, 0, len(a.items))
	for _, it := range a.items {
		locs := make([]string, 0, len(it.entries))
		for e := range it.entries {
			locs = append(locs, e)
		}
		sort.Strings(locs)
		shown := locs
		if len(shown) > maxLocations {
			shown = shown[:maxLocations]
		}
		out = append(out, models.Finding{
			Category:  it.category,
			Severity:  it.severity,
			Value:     it.value,
			Location:  locs[0],
			Locations: shown,
			Count:     len(locs),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func severityRank(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 4
	case models.SeverityHigh:
		return 3
	case models.SeverityMedium:
		return 2
	case models.SeverityLow:
		return 1
	default:
		return 0
	}
}
