// Package dashboard membaca log audit dan merender ringkasan operasi SiberTrace.
package dashboard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"sibertrace/internal/custody"
)

var (
	jakarta = time.FixedZone("WIB", 7*60*60)
	ansi    = regexp.MustCompile("\x1b\\[[0-9;]*m")
	levels  = []rune("▁▂▃▄▅▆▇█")
)

// Run merangkum satu eksekusi dari pasangan entri start dan finish.
type Run struct {
	RunID     string
	Sub       string
	Target    string
	Start     time.Time
	Finish    time.Time
	HasFinish bool
	Err       string
	Outputs   int
}

// Status mengembalikan keadaan eksekusi untuk ditampilkan.
func (r Run) Status() string {
	switch {
	case !r.HasFinish:
		return "RUNNING"
	case r.Err != "":
		return "FAIL"
	}
	return "OK"
}

// Snapshot adalah kondisi dashboard pada satu saat.
type Snapshot struct {
	Now      time.Time
	LogPath  string
	Missing  bool
	Entries  int
	ChainErr error
	Runs     []Run
	Buckets  [24]int
}

// Options mengatur tampilan dashboard.
type Options struct {
	Color    bool
	Width    int
	Rows     int
	Interval time.Duration
	Version  string
}

// Load membaca log audit dan menyusun snapshot. Log yang belum ada bukan error.
func Load(logPath string, now time.Time) (Snapshot, error) {
	s := Snapshot{Now: now, LogPath: logPath}
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		s.Missing = true
		return s, nil
	}

	f, err := os.Open(logPath)
	if err != nil {
		return s, fmt.Errorf("buka log audit: %w", err)
	}
	defer f.Close()

	runs := make(map[string]*Run)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		var ev custody.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return s, fmt.Errorf("log audit rusak pada entri %d: %w", s.Entries+1, err)
		}
		s.Entries++

		r, ok := runs[ev.RunID]
		if !ok {
			r = &Run{RunID: ev.RunID}
			runs[ev.RunID] = r
		}
		t, _ := time.Parse(time.RFC3339Nano, ev.TimeUTC)
		switch ev.Phase {
		case "start":
			r.Start = t
			r.Sub = subcommand(ev.Argv)
		case "finish":
			r.Finish = t
			r.HasFinish = true
			r.Target = ev.Target
			r.Err = ev.Error
			r.Outputs = len(ev.Outputs)
		}
	}
	if err := sc.Err(); err != nil {
		return s, fmt.Errorf("baca log audit: %w", err)
	}

	list := make([]Run, 0, len(runs))
	for _, r := range runs {
		list = append(list, *r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Start.After(list[j].Start) })
	s.Runs = list

	for _, r := range list {
		if r.Start.IsZero() {
			continue
		}
		age := now.Sub(r.Start)
		if age < 0 || age >= 24*time.Hour {
			continue
		}
		s.Buckets[23-int(age/time.Hour)]++
	}

	_, s.ChainErr = custody.VerifyLog(logPath)
	return s, nil
}

// Render menulis satu frame dashboard ke w.
func Render(w io.Writer, s Snapshot, o Options) {
	p := painter{on: o.Color}
	width := o.Width
	if width < 80 {
		width = 80
	}
	rule := p.paint("2", strings.Repeat("─", width))

	fmt.Fprintln(w, justify(
		p.paint("1;36", "SIBERTRACE")+"  ops dashboard  "+p.paint("2", "v"+o.Version),
		p.paint("2", s.Now.In(jakarta).Format("2006-01-02 15:04:05 WIB")), width))
	fmt.Fprintf(w, "%s %s\n", p.paint("2", "log  "), s.LogPath)
	fmt.Fprintf(w, "%s %s   %s %d\n", p.paint("2", "chain"), chainStatus(p, s), p.paint("2", "entries"), s.Entries)
	fmt.Fprintln(w, rule)

	total, ok, fail, running, sub := tally(s.Runs)
	okTxt := p.paint("1;32", fmt.Sprint(ok))
	failTxt := fmt.Sprint(fail)
	if fail > 0 {
		failTxt = p.paint("1;31", failTxt)
	}
	runTxt := fmt.Sprint(running)
	if running > 0 {
		runTxt = p.paint("1;33", runTxt)
	}
	fmt.Fprintf(w, "runs   total %d   ok %s   fail %s   running %s   url %d   apk %d\n",
		total, okTxt, failTxt, runTxt, sub["url"], sub["apk"])

	spark, peak := sparkline(s.Buckets)
	fmt.Fprintf(w, "activity 24h  %s  peak %d/jam\n", p.paint("36", spark), peak)
	fmt.Fprintln(w, rule)

	const (
		colTime   = 19
		colSub    = 4
		colStatus = 8
		colOut    = 3
		colRun    = 8
	)
	targetW := width - (colTime + colSub + colStatus + colOut + colRun + 5*2)
	if targetW < 10 {
		targetW = 10
	}
	hdr := padRight("TIME (UTC)", colTime) + "  " + padRight("SUB", colSub) + "  " +
		padRight("STATUS", colStatus) + "  " + padRight("OUT", colOut) + "  " +
		padRight("RUN", colRun) + "  " + "TARGET"
	fmt.Fprintln(w, p.paint("1", hdr))

	if len(s.Runs) == 0 {
		msg := "no runs recorded"
		if s.Missing {
			msg = "no audit log yet"
		}
		fmt.Fprintln(w, p.paint("2", msg))
	}
	for i, r := range s.Runs {
		if i >= o.Rows {
			break
		}
		st := r.Status()
		fmt.Fprintln(w,
			padRight(timeOf(r.Start), colTime)+"  "+
				padRight(valueOr(r.Sub, "-"), colSub)+"  "+
				p.paint(statusCode(st), padRight(st, colStatus))+"  "+
				padRight(fmt.Sprint(r.Outputs), colOut)+"  "+
				padRight(shortID(r.RunID), colRun)+"  "+
				truncate(valueOr(r.Target, "-"), targetW))
	}

	fmt.Fprintln(w, rule)
	if o.Interval > 0 {
		fmt.Fprintf(w, "%s\n", p.paint("2", fmt.Sprintf("refresh %s   ctrl+c keluar", o.Interval)))
	}
}

// tally menghitung ringkasan run.
func tally(runs []Run) (total, ok, fail, running int, sub map[string]int) {
	sub = make(map[string]int)
	for _, r := range runs {
		total++
		sub[r.Sub]++
		switch r.Status() {
		case "OK":
			ok++
		case "FAIL":
			fail++
		case "RUNNING":
			running++
		}
	}
	return
}

// sparkline menggambar grafik batang 24 jam dan mengembalikan nilai puncaknya.
func sparkline(b [24]int) (string, int) {
	peak := 0
	for _, v := range b {
		if v > peak {
			peak = v
		}
	}
	var sb strings.Builder
	for _, v := range b {
		if v == 0 || peak == 0 {
			sb.WriteRune('·')
			continue
		}
		sb.WriteRune(levels[v*(len(levels)-1)/peak])
	}
	return sb.String(), peak
}

func chainStatus(p painter, s Snapshot) string {
	switch {
	case s.Missing:
		return p.paint("2", "NO LOG")
	case s.ChainErr != nil:
		return p.paint("1;31", "BROKEN") + " " + truncate(s.ChainErr.Error(), 60)
	}
	return p.paint("1;32", "VERIFIED")
}

func statusCode(st string) string {
	switch st {
	case "OK":
		return "1;32"
	case "FAIL":
		return "1;31"
	case "RUNNING":
		return "1;33"
	}
	return ""
}

// subcommand mengambil nama subcommand dari argumen yang dicatat, misalnya "url" atau "apk".
func subcommand(argv []string) string {
	if len(argv) < 2 {
		return "-"
	}
	return argv[1]
}

func timeOf(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// justify menata kiri dan kanan dalam satu baris selebar width.
func justify(left, right string, width int) string {
	gap := width - visLen(left) - visLen(right)
	if gap < 1 {
		gap = 1
	}
	return left + strings.Repeat(" ", gap) + right
}

// visLen menghitung lebar tampilan tanpa kode ANSI.
func visLen(s string) int {
	return utf8.RuneCountInString(ansi.ReplaceAllString(s, ""))
}

func padRight(s string, n int) string {
	if v := visLen(s); v < n {
		return s + strings.Repeat(" ", n-v)
	}
	return s
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

type painter struct{ on bool }

func (p painter) paint(code, s string) string {
	if !p.on || code == "" || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
