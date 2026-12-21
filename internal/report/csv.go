package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"

	"sibertrace/pkg/models"
)

// WriteViewCSV menulis indikator dan izin dari tampilan ke berkas CSV secara atomik.
func WriteViewCSV(path string, v View) error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"section", "severity", "kind", "value", "locations", "location_count", "mitre", "detail"}); err != nil {
		return fmt.Errorf("tulis header csv: %w", err)
	}
	if err := writeItems(w, "indicator", v.Indicators); err != nil {
		return err
	}
	if err := writeItems(w, "permission", v.Permissions); err != nil {
		return err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("tulis csv: %w", err)
	}
	return writeFileAtomic(path, buf.Bytes())
}

func writeItems(w *csv.Writer, section string, items []Item) error {
	for _, it := range items {
		rec := []string{
			section,
			string(it.Severity),
			csvSafe(it.Kind),
			csvSafe(it.Value),
			csvSafe(strings.Join(it.Locations, " ; ")),
			strconv.Itoa(it.Count),
			it.Mitre,
			csvSafe(it.Detail),
		}
		if err := w.Write(rec); err != nil {
			return fmt.Errorf("tulis baris csv: %w", err)
		}
	}
	return nil
}

// csvSafe menambahkan apostrof di depan sel yang bisa ditafsirkan sebagai rumus oleh spreadsheet.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var _ models.Severity // menjaga import tetap dipakai jika tipe ini diperluas
