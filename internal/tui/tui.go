// Package tui menampilkan dashboard interaktif layar penuh untuk satu target APK, ZIP, atau URL.
package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"sibertrace/internal/apk"
	"sibertrace/internal/custody"
	"sibertrace/internal/report"
	"sibertrace/internal/scanner"
	"sibertrace/pkg/models"
)

const (
	tabIndicators = iota
	tabPermissions
	tabAudit
	tabTimeline
	tabCount
)

var tabNames = []string{"indicators", "permissions/dns", "audit chain", "timeline"}

const (
	modeNormal = iota
	modeSearch
	modeHelp
	modeConfirm
)

var sortNames = []string{"severity", "value", "kind"}

// filterNames: indeks 2 (>=med) adalah filter awal agar baris LOW tidak mendominasi layar.
var filterNames = []string{"all", ">=high", ">=med"}

const (
	summaryRows   = 11 // 6 baris kiri/kanan, 1 severity, 1 breakdown, 3 temuan utama
	inspectorBody = 9  // baris isi inspector
	// Baris tetap: header, judul summary, summary, tab, toolbar, judul kolom, garis kolom,
	// judul inspector, isi inspector, status, footer.
	chromeRows = 1 + 1 + summaryRows + 1 + 1 + 1 + 1 + 1 + inspectorBody + 1 + 1
	colSev     = 6
	colKind    = 12
	colMitre   = 9
	fixedCols  = 2 + colSev + 2 + colKind + 2 + 2 + 2 + colMitre
)

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

var helpText = []string{
	"navigation   up/down or j/k   move selection       pgup/pgdn   page",
	"             g / G            first / last row     tab or 1-4  switch tab",
	"view         f  filter (all, >=high, >=med)        s  sort (severity, value, kind)",
	"             m  group rows by host (xN = count)    /  search (enter apply, ctrl-u clear)",
	"             p  pivot to the selected host         x  reset pivot, query and filter",
	"actions      o  open URL in browser (asks for y)   y  copy value to clipboard",
	"export       e  Markdown report + custody record   c  CSV indicators + custody record",
	"other        ?  this help (any key closes)         q  quit",
}

var (
	ansiRe   = regexp.MustCompile("\x1b\\[[0-9;]*m")
	nonAlnum = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// scanResult membawa hasil pemindaian dari goroutine ke loop tampilan.
type scanResult struct {
	apk *models.APKReport
	url *models.URLReport
	err error
}

// row adalah satu baris tampilan. Jika dikelompokkan, n dan members menyimpan anggotanya.
type row struct {
	it      report.Item
	n       int
	members []report.Item
}

// locations mengembalikan lokasi unik dari seluruh anggota baris.
func (r row) locations() []string {
	seen := make(map[string]bool)
	var out []string
	for _, mb := range r.members {
		for _, l := range mb.Locations {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	return out
}

// cols menyimpan lebar kolom VALUE dan LOCATION.
type cols struct {
	val int
	loc int
}

// runInfo merangkum satu eksekusi dari log audit.
type runInfo struct {
	start  time.Time
	finish time.Time
	done   bool
	failed bool
}

type model struct {
	version  string
	target   string
	isAPK    bool
	argv     []string
	logPath  string
	runID    string
	color    bool
	chainOK  bool
	chainMsg string

	scanning  bool
	startedAt time.Time
	endedAt   time.Time
	tick      int
	result    scanResult
	view      report.View
	parts     []report.ScorePart
	findings  []string
	audit     []report.Item
	timeline  []report.Item

	mode       int
	tab        int
	cursor     int
	offset     int
	rowsH      int
	sortMode   int
	filterMode int
	grouped    bool
	query      string
	searchBuf  string
	pivot      string
	pendingURL string

	status    string
	statusBad bool
}

// Run membuka dashboard layar penuh untuk target, lalu kembali saat pengguna keluar.
func Run(target, version string, color bool, argv []string, passwords []string) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("tui membutuhkan terminal interaktif")
	}
	logPath, err := custody.ResolveLogPath("")
	if err != nil {
		return err
	}

	m := &model{
		version:    version,
		argv:       argv,
		logPath:    logPath,
		color:      color,
		scanning:   true,
		startedAt:  time.Now(),
		rowsH:      10,
		filterMode: 2,
		grouped:    true,
	}
	m.isAPK = isAPKPath(target)
	if m.isAPK {
		abs, err := filepath.Abs(target)
		if err != nil {
			return fmt.Errorf("tentukan path absolut: %w", err)
		}
		target = abs
	}
	m.target = target
	m.setStatus("scanning", false)

	sess, err := custody.Start(version, argv)
	if err != nil {
		return fmt.Errorf("inisialisasi custody: %w", err)
	}
	sess.SetTarget(target)
	m.runID = sess.RunID()

	fd := int(os.Stdin.Fd())
	restore, err := enableRaw(fd)
	if err != nil {
		return err
	}
	defer restore()
	fmt.Print("\x1b[?1049h\x1b[?25l")
	defer fmt.Print("\x1b[?25h\x1b[?1049l")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan scanResult, 1)
	isAPK := m.isAPK
	go func() {
		res := runScan(ctx, target, isAPK, passwords)
		if res.apk != nil && res.apk.Container != "" {
			sess.SetTarget(apk.EvidenceLabel(res.apk))
		}
		if ferr := sess.Finish(res.err); ferr != nil && res.err == nil {
			res.err = fmt.Errorf("catat custody: %w", ferr)
		}
		done <- res
	}()

	m.refreshAudit()
	keys := make(chan string, 16)
	go readKeys(os.Stdin, keys)

	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()

	m.draw(fd)
	for {
		select {
		case res := <-done:
			m.scanning = false
			m.endedAt = time.Now()
			m.finishScan(res)
		case k, ok := <-keys:
			if !ok {
				return nil
			}
			if k == "ctrl-c" || (k == "q" && m.mode == modeNormal) {
				cancel()
				if m.scanning {
					select {
					case <-done:
					case <-time.After(3 * time.Second):
					}
				}
				return nil
			}
			m.handleKey(k)
		case <-tick.C:
			m.tick++
		}
		m.draw(fd)
	}
}

// runScan menjalankan analisis sesuai jenis target.
func runScan(ctx context.Context, target string, isAPK bool, passwords []string) scanResult {
	if isAPK {
		actx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		rep, err := apk.AnalyzeTarget(actx, target, passwords)
		return scanResult{apk: rep, err: err}
	}
	actx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rep, err := scanner.NewURLScanner(15*time.Second).Scan(actx, target)
	return scanResult{url: rep, err: err}
}

// finishScan menyimpan hasil pemindaian, membangun tampilan, dan memperbarui audit.
func (m *model) finishScan(res scanResult) {
	m.result = res
	m.resetCursor()
	m.parts = nil
	switch {
	case res.apk != nil:
		m.view = report.BuildAPKView(res.apk)
		m.parts = report.APKScoreParts(res.apk)
	case res.url != nil:
		m.view = report.BuildURLView(res.url)
	}
	m.findings = m.analystLines()
	m.refreshAudit()
	if res.err != nil {
		m.setStatus("error: "+res.err.Error(), true)
		return
	}
	m.setStatus(fmt.Sprintf("done in %s", fmtDur(m.elapsed())), false)
}

func (m *model) setStatus(msg string, bad bool) {
	m.status = msg
	m.statusBad = bad
}

// elapsed mengembalikan waktu sejak scan dimulai, atau durasi total jika sudah selesai.
func (m *model) elapsed() time.Duration {
	if m.scanning || m.endedAt.IsZero() {
		return time.Since(m.startedAt)
	}
	return m.endedAt.Sub(m.startedAt)
}

// handleKey memproses tombol sesuai mode yang sedang aktif.
func (m *model) handleKey(k string) {
	switch m.mode {
	case modeSearch:
		m.keySearch(k)
		return
	case modeHelp:
		m.mode = modeNormal
		return
	case modeConfirm:
		m.mode = modeNormal
		if k == "y" {
			m.openURL(m.pendingURL)
		} else {
			m.setStatus("cancelled", false)
		}
		return
	}

	n := len(m.rows())
	switch k {
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < n-1 {
			m.cursor++
		}
	case "pgup":
		m.cursor = max(m.cursor-m.pageSize(), 0)
	case "pgdn":
		m.cursor = min(m.cursor+m.pageSize(), max(n-1, 0))
	case "g":
		m.cursor = 0
	case "G":
		m.cursor = max(n-1, 0)
	case "tab":
		m.setTab((m.tab + 1) % tabCount)
	case "1", "2", "3", "4":
		m.setTab(int(k[0] - '1'))
	case "/":
		m.searchBuf = m.query
		m.mode = modeSearch
		m.setStatus("search: type, enter to apply, ctrl-u to clear", false)
	case "s":
		m.sortMode = (m.sortMode + 1) % len(sortNames)
		m.resetCursor()
		m.setStatus("sort: "+sortNames[m.sortMode], false)
	case "f":
		m.filterMode = (m.filterMode + 1) % len(filterNames)
		m.resetCursor()
		m.setStatus("filter: "+filterNames[m.filterMode], false)
	case "m":
		m.grouped = !m.grouped
		m.resetCursor()
		m.setStatus("group by host: "+onOff(m.grouped), false)
	case "p":
		m.pivotSelected()
	case "x":
		m.pivot, m.query, m.filterMode = "", "", 0
		m.resetCursor()
		m.setStatus("pivot, query and filter reset", false)
	case "o":
		m.askOpen()
	case "y":
		m.copySelected()
	case "e":
		m.export("md")
	case "c":
		m.export("csv")
	case "?":
		m.mode = modeHelp
	}
}

// keySearch mengelola input pada mode pencarian.
func (m *model) keySearch(k string) {
	switch k {
	case "enter":
		m.query = m.searchBuf
		m.mode = modeNormal
		m.resetCursor()
		m.setStatus("query: "+valueOr(m.query, "(cleared)"), false)
	case "backspace":
		r := []rune(m.searchBuf)
		if len(r) > 0 {
			m.searchBuf = string(r[:len(r)-1])
		}
	case "ctrl-u":
		m.searchBuf = ""
	default:
		if len(k) == 1 && k[0] >= 32 && k[0] < 127 {
			m.searchBuf += k
		}
	}
}

func (m *model) setTab(t int) {
	m.tab = t
	m.resetCursor()
}

func (m *model) resetCursor() {
	m.cursor, m.offset = 0, 0
}

func (m *model) clampCursor(n int) {
	if n == 0 {
		m.cursor = 0
		return
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
}

func (m *model) pageSize() int {
	return max(m.rowsH-1, 1)
}

// ensureVisible menggeser offset agar baris kursor selalu terlihat.
func (m *model) ensureVisible() {
	if m.rowsH < 1 {
		return
	}
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+m.rowsH {
		m.offset = m.cursor - m.rowsH + 1
	}
	if m.offset < 0 {
		m.offset = 0
	}
}

// selected mengembalikan baris yang sedang dipilih.
func (m *model) selected() (row, bool) {
	rows := m.rows()
	if len(rows) == 0 {
		return row{}, false
	}
	m.clampCursor(len(rows))
	return rows[m.cursor], true
}

// rows menyusun baris untuk tab aktif.
func (m *model) rows() []row {
	return m.rowsFor(m.tab)
}

// rowsFor menyusun baris untuk tab tertentu setelah filter, sortir, dan pengelompokan.
func (m *model) rowsFor(tab int) []row {
	switch tab {
	case tabIndicators:
		return m.prepare(m.view.Indicators)
	case tabPermissions:
		return m.prepare(m.view.Permissions)
	case tabAudit:
		return m.plain(m.audit)
	}
	return m.plain(m.timeline)
}

// sourceFor mengembalikan seluruh item sebelum filter untuk tab tertentu.
func (m *model) sourceFor(tab int) []report.Item {
	switch tab {
	case tabIndicators:
		return m.view.Indicators
	case tabPermissions:
		return m.view.Permissions
	case tabAudit:
		return m.audit
	}
	return m.timeline
}

// plain menyusun baris tanpa sortir atau pengelompokan, hanya dengan pencarian.
func (m *model) plain(items []report.Item) []row {
	out := make([]row, 0, len(items))
	for _, it := range items {
		if matchQuery(it, m.query) {
			out = append(out, row{it: it, n: 1, members: []report.Item{it}})
		}
	}
	return out
}

// prepare menerapkan pivot, filter, pencarian, sortir, lalu pengelompokan per host.
func (m *model) prepare(items []report.Item) []row {
	var kept []report.Item
	for _, it := range items {
		if m.pivot != "" && !containsFold(it.Value+" "+it.Detail, m.pivot) {
			continue
		}
		if !m.passesFilter(it) || !matchQuery(it, m.query) {
			continue
		}
		kept = append(kept, it)
	}
	sort.SliceStable(kept, func(i, j int) bool { return m.less(kept[i], kept[j]) })

	if !m.grouped {
		out := make([]row, 0, len(kept))
		for _, it := range kept {
			out = append(out, row{it: it, n: 1, members: []report.Item{it}})
		}
		return out
	}

	idx := make(map[string]int)
	var out []row
	for _, it := range kept {
		k := groupKey(it)
		if i, ok := idx[k]; ok {
			out[i].n++
			out[i].members = append(out[i].members, it)
			continue
		}
		idx[k] = len(out)
		out = append(out, row{it: it, n: 1, members: []report.Item{it}})
	}
	return out
}

func (m *model) passesFilter(it report.Item) bool {
	switch m.filterMode {
	case 1:
		return sevRank(it.Severity) >= 3
	case 2:
		return sevRank(it.Severity) >= 2
	}
	return true
}

// less menentukan urutan baris sesuai mode sortir.
func (m *model) less(a, b report.Item) bool {
	switch m.sortMode {
	case 1:
		return a.Value < b.Value
	case 2:
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	}
	ra, rb := sevRank(a.Severity), sevRank(b.Severity)
	if ra != rb {
		return ra > rb
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.Value < b.Value
}

// pivotSelected mengaktifkan pivot ke host dari baris yang dipilih.
func (m *model) pivotSelected() {
	if m.tab != tabIndicators && m.tab != tabPermissions {
		m.setStatus("pivot works on indicators and permissions", true)
		return
	}
	r, ok := m.selected()
	if !ok {
		return
	}
	m.pivot = strings.ToLower(hostOf(r.it.Value))
	m.resetCursor()
	m.setStatus("pivot on "+m.pivot, false)
}

// askOpen meminta konfirmasi sebelum membuka URL di browser.
func (m *model) askOpen() {
	r, ok := m.selected()
	if !ok {
		return
	}
	v := r.it.Value
	if !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
		m.setStatus("value is not a URL", true)
		return
	}
	m.pendingURL = v
	m.mode = modeConfirm
	m.setStatus("open in browser: "+v+"  (y = yes, any other key = cancel)", true)
}

// openURL membuka URL di browser. URL diteruskan sebagai argumen, bukan lewat shell.
func (m *model) openURL(target string) {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	if err := exec.Command(name, target).Start(); err != nil {
		m.setStatus("open failed: "+err.Error(), true)
		return
	}
	m.setStatus("opened "+target, false)
}

// copySelected menyalin nilai baris yang dipilih ke clipboard.
func (m *model) copySelected() {
	r, ok := m.selected()
	if !ok {
		return
	}
	name, args := "xclip", []string{"-selection", "clipboard"}
	if runtime.GOOS == "darwin" {
		name, args = "pbcopy", nil
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(r.it.Value)
	if err := cmd.Run(); err != nil {
		m.setStatus("copy failed: "+err.Error(), true)
		return
	}
	m.setStatus("copied to clipboard", false)
}

// export menulis laporan (md atau csv) dan mencatatnya ke custody sebagai eksekusi tersendiri.
func (m *model) export(format string) {
	if m.scanning {
		m.setStatus("scan still running", true)
		return
	}
	if m.result.apk == nil && m.result.url == nil {
		m.setStatus("nothing to export", true)
		return
	}

	name := exportName(m.target, format)
	sess, err := custody.Start(m.version, m.argv)
	if err != nil {
		m.setStatus("custody: "+err.Error(), true)
		return
	}
	if m.result.apk != nil && m.result.apk.Container != "" {
		sess.SetTarget(apk.EvidenceLabel(m.result.apk))
	} else {
		sess.SetTarget(m.target)
	}

	var werr error
	switch {
	case format == "csv":
		werr = report.WriteViewCSV(name, m.view)
	case m.isAPK:
		werr = report.WriteAPKMarkdown(name, m.result.apk)
	default:
		werr = report.WriteURLMarkdown(name, m.result.url)
	}
	if werr == nil {
		sess.AddOutput(name)
	}
	ferr := sess.Finish(werr)
	m.refreshAudit()

	switch {
	case werr != nil:
		m.setStatus("export failed: "+werr.Error(), true)
	case ferr != nil:
		m.setStatus("report written, custody failed: "+ferr.Error(), true)
	default:
		m.setStatus(fmt.Sprintf("exported %s  |  run %s  |  sidecar %s%s",
			name, shortID(sess.RunID()), name, custody.SidecarSuffix), false)
	}
}

// refreshAudit membaca ulang log audit, memeriksa rantainya, dan menyusun tab audit dan timeline.
func (m *model) refreshAudit() {
	if _, err := os.Stat(m.logPath); errors.Is(err, os.ErrNotExist) {
		m.chainOK, m.chainMsg = false, "no log"
		m.audit, m.timeline = nil, nil
		return
	}
	events, err := readEvents(m.logPath)
	if err != nil {
		m.chainOK, m.chainMsg = false, "unreadable"
		m.audit, m.timeline = nil, nil
		return
	}
	n, verr := custody.VerifyLog(m.logPath)
	m.chainOK = verr == nil
	m.chainMsg = fmt.Sprintf("VERIFIED (%d)", n)
	if verr != nil {
		m.chainMsg = "BROKEN"
	}

	runs := make(map[string]*runInfo)
	for _, ev := range events {
		ri, ok := runs[ev.RunID]
		if !ok {
			ri = &runInfo{}
			runs[ev.RunID] = ri
		}
		t, _ := time.Parse(time.RFC3339Nano, ev.TimeUTC)
		switch ev.Phase {
		case "start":
			ri.start = t
		case "finish":
			ri.finish, ri.done, ri.failed = t, true, ev.Error != ""
		}
	}

	audit := make([]report.Item, 0, len(events))
	timeline := make([]report.Item, 0, len(events))
	for _, ev := range events {
		ri := runs[ev.RunID]
		t, _ := time.Parse(time.RFC3339Nano, ev.TimeUTC)
		icon, dur := "…", "-"
		if ri.done {
			icon = "✓"
			if ri.failed {
				icon = "✗"
			}
			dur = ri.finish.Sub(ri.start).Round(100 * time.Millisecond).String()
		}

		locs := make([]string, 0, len(ev.Outputs))
		for _, o := range ev.Outputs {
			locs = append(locs, o.Path)
		}
		detail := fmt.Sprintf("run %s | seq %d | entry %s | prev %s | duration %s",
			shortID(ev.RunID), ev.Seq, shortID(ev.EntryHash), shortID(ev.PrevHash), dur)
		if ev.Error != "" {
			detail += " | error: " + ev.Error
		}
		if len(ev.Outputs) > 0 {
			detail += " | sha256 " + ev.Outputs[0].SHA256
		}
		argv := argvText(ev.Argv)

		audit = append(audit, report.Item{
			Kind:      icon + " " + ev.Phase,
			Value:     argv,
			Locations: locs,
			Count:     len(locs),
			Mitre:     "-",
			Detail:    detail,
		})
		timeline = append(timeline, report.Item{
			Kind:      t.UTC().Format("15:04:05"),
			Value:     ev.Phase + "  " + argv,
			Locations: locs,
			Count:     len(locs),
			Mitre:     "-",
			Detail:    detail,
		})
	}
	for i, j := 0, len(audit)-1; i < j; i, j = i+1, j-1 {
		audit[i], audit[j] = audit[j], audit[i]
	}
	m.audit, m.timeline = audit, timeline
}

// draw menggambar satu frame penuh dari posisi kursor kiri atas.
func (m *model) draw(fd int) {
	w, h := windowSize(fd)
	W := max(w-1, 60)
	lines := m.render(W, h)
	if len(lines) > h {
		lines = lines[:h]
	}
	var sb strings.Builder
	sb.WriteString("\x1b[H")
	for i, l := range lines {
		sb.WriteString(l)
		sb.WriteString("\x1b[K")
		if i < len(lines)-1 {
			sb.WriteString("\n")
		}
	}
	sb.WriteString("\x1b[J")
	fmt.Print(sb.String())
}

// render menyusun seluruh baris layar. Terminal minimal 32 baris agar seluruh panel tampil.
func (m *model) render(W, H int) []string {
	lines := []string{m.headerLine(W), m.section("summary", W)}
	lines = append(lines, m.summaryLines(W)...)
	lines = append(lines, m.tabLine(W), m.toolbarLine(W))
	c := layout(W)
	lines = append(lines, m.colHeader(c))

	m.rowsH = max(H-chromeRows, 3)
	if m.mode == modeHelp {
		for i := 0; i < m.rowsH; i++ {
			if i < len(helpText) {
				lines = append(lines, padTo(" "+helpText[i], W))
			} else {
				lines = append(lines, strings.Repeat(" ", W))
			}
		}
	} else {
		rows := m.rows()
		m.clampCursor(len(rows))
		m.ensureVisible()
		for r := 0; r < m.rowsH; r++ {
			i := m.offset + r
			switch {
			case i < len(rows):
				lines = append(lines, m.itemRow(rows[i], i == m.cursor, c))
			case r == 0 && len(rows) == 0:
				lines = append(lines, padTo("  "+m.paint("2", m.emptyText()), W))
			default:
				lines = append(lines, strings.Repeat(" ", W))
			}
		}
	}

	lines = append(lines, m.section("inspector", W))
	lines = append(lines, m.inspectorLines(W)...)
	lines = append(lines, m.statusLine(W), m.footerLine(W))
	return lines
}

// section menulis pemisah bagian: judul cyan di kiri, garis tipis mengisi sisanya.
func (m *model) section(title string, W int) string {
	head := "── " + m.paint("1;36", title) + " "
	fill := max(W-visLen(head), 0)
	return head + m.paint("2", strings.Repeat("─", fill))
}

func (m *model) headerLine(W int) string {
	left := " " + m.paint("1;36", "sibertrace") + m.paint("2", " v"+m.version) +
		"  " + m.paint("2", runtime.GOOS+"/"+runtime.GOARCH) + "  " + m.stateText()
	right := "custody " + m.paint(m.chainCode(), m.chainMsg) + " "
	mid := ""
	if room := W - visLen(left) - visLen(right) - 2; room > 10 {
		mid = "  " + m.paint("2", truncPlain(m.target, room-2))
	}
	pad := max(W-visLen(left)-visLen(mid)-visLen(right), 1)
	return padTo(left+mid+strings.Repeat(" ", pad)+right, W)
}

// stateText menampilkan status scan dengan titik indikator berwarna.
func (m *model) stateText() string {
	switch {
	case m.scanning:
		return m.paint("1;33", "● "+spinner[m.tick%len(spinner)]+" scanning") +
			m.paint("2", " "+fmtDur(m.elapsed()))
	case m.result.err != nil:
		return m.paint("1;31", "● error")
	}
	return m.paint("1;32", "● done") + m.paint("2", " "+fmtDur(m.elapsed()))
}

func (m *model) chainCode() string {
	switch {
	case m.chainMsg == "no log":
		return "2"
	case m.chainOK:
		return "1;32"
	}
	return "1;31"
}

// summaryLines menyusun ringkasan dua kolom, distribusi severity, rincian skor, dan temuan utama.
func (m *model) summaryLines(W int) []string {
	half := W / 2
	left := m.summaryLeft(half - 2)
	right := m.summaryRight(W - half - 2)

	out := make([]string, 0, summaryRows)
	for i := 0; i < 6; i++ {
		out = append(out, padTo(left[i], half)+right[i])
	}
	out = append(out, padTo(m.severityLine(), W))
	out = append(out, padTo(m.breakdownLine(), W))
	for i := 0; i < 3; i++ {
		if i < len(m.findings) {
			out = append(out, padTo("  "+m.paint("2", "· ")+truncPlain(m.findings[i], W-4), W))
		} else {
			out = append(out, strings.Repeat(" ", W))
		}
	}
	return out
}

func (m *model) summaryLeft(cw int) []string {
	w := max(cw-11, 8)
	var out []string
	switch {
	case m.result.apk != nil:
		r := m.result.apk
		typ := "apk"
		if r.EntryCipher != "" && r.EntryCipher != "none" {
			typ = "apk in zip (" + r.EntryCipher + ")"
		}
		out = append(out,
			"target   : "+truncPlain(m.target, w),
			"type     : "+truncPlain(typ, w),
			"size     : "+humanSize(r.Size))
		parts := hardWrap(r.SHA256, w)
		out = append(out, "sha256   : "+parts[0])
		if len(parts) > 1 {
			out = append(out, "           "+parts[1])
		}
		out = append(out, fmt.Sprintf("entries  : %d", r.EntriesScanned))
	case m.result.url != nil:
		r := m.result.url
		out = append(out,
			"target   : "+truncPlain(m.target, w),
			"type     : url",
			"final    : "+truncPlain(valueOr(r.FinalURL, "-"), w),
			"hops     : "+plural(len(r.Redirects), "hop"),
			"tls      : "+tlsLabel(r.TLS),
			"geo      : "+plural(len(r.Geo), "lookup"))
	default:
		out = append(out,
			"target   : "+truncPlain(m.target, w),
			"type     : "+kindOfTarget(m.isAPK),
			"state    : scanning")
	}
	return fit(out, 6)
}

func (m *model) summaryRight(cw int) []string {
	if m.result.apk == nil && m.result.url == nil {
		return fit([]string{
			kvLine("score", "-"),
			kvLine("verdict", "-"),
			kvLine("elapsed", fmtDur(m.elapsed())),
		}, 6)
	}
	score := m.view.Score
	out := []string{
		kvLine("score", m.scoreBar(score)+" "+m.paint(scoreCode(score), fmt.Sprintf("%3d/100", score))),
		kvLine("verdict", m.paint(scoreCode(score), truncPlain(m.view.Verdict, max(cw-13, 10)))),
		kvLine("indicators", fmt.Sprint(len(m.view.Indicators))),
		kvLine("perms/dns", fmt.Sprint(len(m.view.Permissions))),
		kvLine("run", shortID(m.runID)),
		kvLine("elapsed", fmtDur(m.elapsed())),
	}
	return fit(out, 6)
}

// severityLine menampilkan jumlah temuan per tingkat keparahan dari seluruh tampilan.
func (m *model) severityLine() string {
	counts := make(map[models.Severity]int)
	for _, it := range m.view.Indicators {
		counts[it.Severity]++
	}
	for _, it := range m.view.Permissions {
		counts[it.Severity]++
	}
	levels := []models.Severity{
		models.SeverityCritical, models.SeverityHigh, models.SeverityMedium,
		models.SeverityLow, models.SeverityInfo,
	}
	parts := make([]string, 0, len(levels))
	for _, s := range levels {
		parts = append(parts, m.paint(sevCode(s), sevName(s))+" "+fmt.Sprint(counts[s]))
	}
	return "  severity  : " + strings.Join(parts, "   ")
}

// breakdownLine menampilkan sumber poin skor, dan menandai sumbu yang sudah mencapai batas.
func (m *model) breakdownLine() string {
	switch {
	case m.result.apk == nil && m.result.url == nil:
		return "  breakdown : " + m.paint("2", "waiting for scan")
	case m.result.url != nil:
		return "  breakdown : " + m.paint("2", "url targets are scored from risk notes")
	case len(m.parts) == 0:
		return "  breakdown : " + m.paint("2", "no scoring signals")
	}
	items := make([]string, 0, len(m.parts))
	for _, p := range m.parts {
		s := fmt.Sprintf("%s %d/%d", p.Label, p.Points, p.Max)
		if p.Points >= p.Max {
			s += " (cap)"
		}
		items = append(items, s)
	}
	return "  breakdown : " + strings.Join(items, "   ")
}

func (m *model) tabLine(W int) string {
	parts := make([]string, 0, tabCount)
	for i, name := range tabNames {
		label := fmt.Sprintf(" %d %s %s ", i+1, name, m.countLabel(i))
		if i == m.tab {
			parts = append(parts, m.paint("1;7", label))
		} else {
			parts = append(parts, m.paint("2", label))
		}
	}
	return padTo(" "+strings.Join(parts, " "), W)
}

// countLabel menampilkan jumlah total, atau jumlah tampil dan total jika ada filter.
func (m *model) countLabel(tab int) string {
	total := len(m.sourceFor(tab))
	shown := len(m.rowsFor(tab))
	if shown == total {
		return fmt.Sprintf("(%d)", total)
	}
	return fmt.Sprintf("(%d/%d)", shown, total)
}

func (m *model) toolbarLine(W int) string {
	if m.tab >= tabAudit {
		return padTo(" "+m.paint("2", "query "+valueOr(m.query, "-")), W)
	}
	s := fmt.Sprintf(" sort %s   filter %s   group %s   query %s   pivot %s",
		sortNames[m.sortMode], filterNames[m.filterMode], onOff(m.grouped),
		valueOr(m.query, "-"), valueOr(m.pivot, "-"))
	return padTo(m.paint("2", s), W)
}

func (m *model) colHeader(c cols) string {
	plain := "  " + padTo("SEV", colSev) + "  " + padTo("KIND", colKind) + "  " +
		padTo("VALUE", c.val) + "  " + padTo("LOCATION", c.loc) + "  " + "MITRE"
	return m.paint("1", padTo(plain, fixedCols+c.val+c.loc))
}

// layout membagi lebar sisa menjadi VALUE (55%) dan LOCATION (sisanya).
func layout(W int) cols {
	rem := max(W-fixedCols, 20)
	val := rem * 55 / 100
	return cols{val: val, loc: rem - val}
}

func (m *model) itemRow(r row, sel bool, c cols) string {
	it := r.it
	value := it.Value
	locs := it.Locations
	if r.n > 1 {
		value += fmt.Sprintf(" (x%d)", r.n)
		locs = r.locations()
	}
	body := "  " + padTo(truncPlain(kindLabel(it.Kind), colKind), colKind) +
		"  " + padTo(truncPlain(value, c.val), c.val) +
		"  " + padTo(truncPlain(locText(locs), c.loc), c.loc) +
		"  " + mitreShort(it.Mitre)

	mark := "  "
	if sel {
		mark = m.paint("1;36", "› ")
		body = m.paint("1", body)
	}
	return mark + m.paint(sevCode(it.Severity), padTo(sevName(it.Severity), colSev)) + body
}

// inspectorLines menampilkan detail baris yang dipilih, termasuk alasan aturan dan bukti.
func (m *model) inspectorLines(W int) []string {
	rows := m.rows()
	if len(rows) == 0 {
		return fit([]string{m.paint("2", "no item selected")}, inspectorBody)
	}
	m.clampCursor(len(rows))
	r := rows[m.cursor]
	it := r.it
	cw := W - 2

	out := []string{fmt.Sprintf("kind     : %s   severity : %s", kindLabel(it.Kind), sevLong(it.Severity))}
	out = append(out, prefixWrap("value    : ", it.Value, cw)...)
	out = append(out, prefixWrap("why      : ", m.why(it), cw)...)
	out = append(out, prefixWrap("mitre    : ", valueOr(it.Mitre, "-"), cw)...)
	out = append(out, m.evidenceLine(cw))
	if r.n > 1 {
		out = append(out, fmt.Sprintf("occurrences: %d on one host", r.n))
		for _, mb := range r.members {
			out = append(out, prefixWrap("  - ", mb.Value+"  @ "+locText(mb.Locations), cw)...)
		}
	} else {
		out = append(out, fmt.Sprintf("locations: %d", max(it.Count, len(it.Locations))))
		for _, l := range it.Locations {
			out = append(out, prefixWrap("  - ", l, cw)...)
		}
	}

	if len(out) > inspectorBody {
		hidden := len(out) - (inspectorBody - 1)
		out = append(out[:inspectorBody-1], m.paint("2", fmt.Sprintf("... %d more line(s), see exported report", hidden)))
	}
	return fit(out, inspectorBody)
}

// evidenceLine menampilkan hash barang bukti yang bisa disalin.
func (m *model) evidenceLine(cw int) string {
	switch {
	case m.result.apk != nil && m.result.apk.Container != "":
		return truncPlain("evidence : zip sha256 "+m.result.apk.ContainerSHA256, cw)
	case m.result.apk != nil:
		return truncPlain("evidence : sha256 "+m.result.apk.SHA256, cw)
	case m.result.url != nil:
		return truncPlain("evidence : "+m.result.url.Normalized, cw)
	}
	return "evidence : -"
}

// why menjelaskan aturan yang memicu temuan, atau menyatakan bahwa baris hanya data observasi.
func (m *model) why(it report.Item) string {
	if m.tab == tabAudit || m.tab == tabTimeline {
		return "custody event"
	}
	if m.result.url != nil {
		if it.Kind == "risiko" {
			return "analyst note from url triage thresholds"
		}
		return "observed record, no rule applied"
	}
	return whyRule(it.Kind)
}

// whyRule mengembalikan deskripsi aturan untuk satu kategori indikator atau izin.
func whyRule(kind string) string {
	switch kind {
	case "telegram_token":
		return "rule telegram_bot_token: <digits>:<35 chars> pattern matched"
	case "telegram_api":
		return "rule telegram_api_endpoint: api.telegram.org/bot path matched"
	case "c2_url":
		return "rule c2_url: external http(s) host, not in benign or placeholder lists"
	case "onion_url":
		return "rule onion_url: tor hidden-service address (informational)"
	case "ipv4_public":
		return "rule hardcoded_public_ipv4: global unicast address; version strings can match"
	case "phone_id":
		return "rule indonesian_phone: +628 or 08 pattern matched"
	}
	if isPermName(kind) {
		return "rule dangerous_permission: android.permission reference found"
	}
	return "-"
}

// isPermName mengenali nama izin pendek seperti READ_SMS.
func isPermName(s string) bool {
	return s != "" && strings.ToUpper(s) == s && !strings.Contains(s, " ") && strings.Contains(s, "_")
}

// kindLabel memberi nama yang lebih mudah dibaca untuk kategori teknis.
func kindLabel(k string) string {
	switch k {
	case "ipv4_public":
		return "ipv4 (embedded)"
	case "phone_id":
		return "phone (id)"
	case "telegram_token":
		return "telegram token"
	case "telegram_api":
		return "telegram api"
	case "onion_url":
		return "onion url"
	}
	return k
}

// analystLines menyusun tiga temuan utama dalam bahasa Inggris yang ringkas.
func (m *model) analystLines() []string {
	switch {
	case m.result.apk != nil:
		return apkFindings(m.result.apk.Findings)
	case m.result.url != nil:
		r := m.result.url
		return []string{
			fmt.Sprintf("%s; %s.", plural(len(r.Redirects), "redirect hop"), tlsSentence(r.TLS)),
			fmt.Sprintf("%s; %s.", plural(len(r.DNS.A)+len(r.DNS.AAAA), "DNS address"), plural(len(r.Geo), "geo lookup")),
			fmt.Sprintf("%s raised by triage rules.", plural(len(m.view.Indicators), "risk note")),
		}
	}
	return nil
}

// apkFindings membuat kalimat temuan utama untuk APK.
func apkFindings(fs []models.Finding) []string {
	tokens, netHits := 0, 0
	hasSMS, hasCtrl := false, false
	for _, f := range fs {
		switch f.Category {
		case "telegram_bot_token":
			tokens++
		case "c2_url", "telegram_api_endpoint":
			netHits++
		case "dangerous_permission":
			switch strings.TrimPrefix(f.Value, "android.permission.") {
			case "RECEIVE_SMS", "READ_SMS", "SEND_SMS":
				hasSMS = true
			case "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW":
				hasCtrl = true
			}
		}
	}

	out := make([]string, 0, 3)
	if tokens > 0 {
		out = append(out, fmt.Sprintf("%s embedded; likely exfiltration channel.", plural(tokens, "Telegram bot token")))
	} else {
		out = append(out, "no Telegram bot token embedded.")
	}
	switch {
	case hasSMS && netHits > 0:
		out = append(out, "OTP-theft pattern: SMS permission with external network indicators.")
	case hasSMS:
		out = append(out, "SMS/OTP permission present without external network indicators.")
	default:
		out = append(out, "no SMS/OTP permission requested.")
	}
	if hasCtrl {
		out = append(out, "device-control permission present (package install, accessibility, or device admin).")
	} else {
		out = append(out, "no device-control permission requested.")
	}
	return out
}

func tlsSentence(c *models.CertInfo) string {
	switch {
	case c == nil:
		return "no TLS session"
	case c.Trusted:
		return "TLS certificate trusted"
	}
	return "TLS certificate NOT trusted"
}

func tlsLabel(c *models.CertInfo) string {
	switch {
	case c == nil:
		return "none"
	case c.Trusted:
		return "trusted"
	}
	return "untrusted"
}

func kindOfTarget(isAPK bool) string {
	if isAPK {
		return "apk"
	}
	return "url"
}

func (m *model) statusLine(W int) string {
	code := "2"
	if m.statusBad {
		code = "1;31"
	}
	return padTo(" "+m.paint(code, m.status), W)
}

// footerLine menampilkan tombol yang relevan dengan tab aktif.
func (m *model) footerLine(W int) string {
	switch m.mode {
	case modeSearch:
		return padTo(m.paint("1;36", "/ ")+m.searchBuf+"_   enter apply   ctrl-u clear", W)
	case modeConfirm:
		return padTo(m.paint("1;33", "open URL in browser?  y = yes, any other key = cancel"), W)
	}
	if m.tab >= tabAudit {
		return padTo(m.paint("2", "↑↓ move  pgup/pgdn page  tab tabs  / search  e export  ? help  q quit"), W)
	}
	return padTo(m.paint("2", "↑↓ move  tab tabs  / search  f filter  m group  p pivot  y copy  o open  e export  c csv  ? help  q quit"), W)
}

func (m *model) scoreBar(score int) string {
	const cells = 10
	filled := score * cells / 100
	return "[" + m.paint(scoreCode(score), strings.Repeat("█", filled)) +
		strings.Repeat("░", cells-filled) + "]"
}

func (m *model) paint(code, s string) string {
	if !m.color || code == "" || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (m *model) emptyText() string {
	switch {
	case m.scanning:
		return "scanning..."
	case m.query != "" || m.pivot != "" || m.filterMode != 0:
		return "no matches for current filters (x resets)"
	}
	return "no items"
}

// readKeys membaca tombol dari terminal dan mengirimkannya sebagai nama tombol.
func readKeys(f *os.File, out chan<- string) {
	defer close(out)
	for {
		b, err := readByte(f)
		if err != nil {
			return
		}
		switch {
		case b == 3:
			out <- "ctrl-c"
		case b == 9:
			out <- "tab"
		case b == 13 || b == 10:
			out <- "enter"
		case b == 127 || b == 8:
			out <- "backspace"
		case b == 21:
			out <- "ctrl-u"
		case b == 27:
			b2, err := readByte(f)
			if err != nil {
				return
			}
			if b2 != '[' && b2 != 'O' {
				continue
			}
			b3, err := readByte(f)
			if err != nil {
				return
			}
			switch b3 {
			case 'A':
				out <- "up"
			case 'B':
				out <- "down"
			case '5', '6':
				// Urutan ESC [ 5 ~ (PgUp) dan ESC [ 6 ~ (PgDn) diakhiri '~'.
				if _, err := readByte(f); err != nil {
					return
				}
				if b3 == '5' {
					out <- "pgup"
				} else {
					out <- "pgdn"
				}
			}
		case b >= 32 && b < 127:
			out <- string(rune(b))
		}
	}
}

func readByte(f *os.File) (byte, error) {
	var b [1]byte
	for {
		n, err := f.Read(b[:])
		if n == 1 {
			return b[0], nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// readEvents membaca seluruh entri log audit.
func readEvents(path string) ([]custody.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("buka log audit: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var evs []custody.Event
	for sc.Scan() {
		var ev custody.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return nil, fmt.Errorf("log audit rusak: %w", err)
		}
		evs = append(evs, ev)
	}
	return evs, sc.Err()
}

// exportName membuat nama berkas laporan dengan stempel waktu UTC.
func exportName(target, ext string) string {
	slug := strings.Trim(nonAlnum.ReplaceAllString(filepath.Base(target), "_"), "_")
	if len(slug) > 40 {
		slug = slug[:40]
	}
	return fmt.Sprintf("sibertrace-%s-%s.%s", slug, time.Now().UTC().Format("20060102-150405"), ext)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func isAPKPath(target string) bool {
	fi, err := os.Stat(target)
	return err == nil && fi.Mode().IsRegular()
}

// hostOf mengambil hostname huruf kecil dari URL, atau nilai asli jika bukan URL.
func hostOf(v string) string {
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	return v
}

// groupKey menentukan kunci pengelompokan: kategori dan host.
func groupKey(it report.Item) string {
	return it.Kind + "|" + hostOf(it.Value)
}

func matchQuery(it report.Item, q string) bool {
	if q == "" {
		return true
	}
	hay := strings.ToLower(it.Kind + " " + it.Value + " " + it.Detail + " " + strings.Join(it.Locations, " "))
	return strings.Contains(hay, strings.ToLower(q))
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func sevRank(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 4
	case models.SeverityHigh:
		return 3
	case models.SeverityMedium:
		return 2
	case models.SeverityLow:
		return 1
	}
	return 0
}

func sevName(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "CRIT"
	case models.SeverityHigh:
		return "HIGH"
	case models.SeverityMedium:
		return "MED"
	case models.SeverityLow:
		return "LOW"
	case models.SeverityInfo:
		return "INFO"
	}
	return "-"
}

func sevLong(s models.Severity) string {
	if s == "" {
		return "-"
	}
	return strings.ToUpper(string(s))
}

// sevCode hanya memberi warna pada tag severity.
func sevCode(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "1;31"
	case models.SeverityHigh:
		return "1;33"
	case models.SeverityMedium:
		return "36"
	case models.SeverityLow:
		return "2"
	}
	return ""
}

func scoreCode(score int) string {
	switch {
	case score >= 70:
		return "1;31"
	case score >= 40:
		return "1;33"
	case score >= 15:
		return "36"
	}
	return "1;32"
}

// mitreShort mengambil kode teknik saja, misalnya "T1041,T1071.001".
func mitreShort(s string) string {
	if s == "" || s == "-" || s == "Tidak ada pemetaan langsung" {
		return "-"
	}
	var codes []string
	for _, part := range strings.Split(s, "; ") {
		if f := strings.Fields(part); len(f) > 0 {
			codes = append(codes, f[0])
		}
	}
	if len(codes) == 0 {
		return "-"
	}
	return strings.Join(codes, ",")
}

func locText(locs []string) string {
	switch len(locs) {
	case 0:
		return "-"
	case 1:
		return locs[0]
	}
	return fmt.Sprintf("%s (+%d)", locs[0], len(locs)-1)
}

func argvText(argv []string) string {
	if len(argv) > 1 {
		return strings.Join(argv[1:], " ")
	}
	return "-"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// plural menulis jumlah dengan kata benda tunggal atau jamak.
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// kvLine menulis pasangan label dan nilai dengan label rata kiri selebar 10 kolom.
func kvLine(label, value string) string {
	return padTo(label, 10) + " : " + value
}

func shortID(id string) string {
	if id == "" {
		return "-"
	}
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func fmtDur(d time.Duration) string {
	return d.Round(100 * time.Millisecond).String()
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// fit memotong atau mengisi daftar baris hingga tepat n baris.
func fit(lines []string, n int) []string {
	if len(lines) > n {
		return lines[:n]
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return lines
}

// visLen menghitung lebar tampilan tanpa kode ANSI.
func visLen(s string) int {
	return utf8.RuneCountInString(ansiRe.ReplaceAllString(s, ""))
}

// padTo menambah spasi di kanan sampai lebar n, atau memotong jika lebih panjang.
func padTo(s string, n int) string {
	v := visLen(s)
	if v > n {
		return truncPlain(s, n)
	}
	return s + strings.Repeat(" ", n-v)
}

// truncPlain memotong teks polos ke n kolom dan memberi "..." jika terpotong.
func truncPlain(s string, n int) string {
	plain := ansiRe.ReplaceAllString(s, "")
	r := []rune(plain)
	if len(r) <= n {
		return plain
	}
	if n <= 3 {
		return string(r[:max(n, 0)])
	}
	return string(r[:n-3]) + "..."
}

// hardWrap memecah teks menjadi potongan selebar n tanpa menghilangkan isinya.
func hardWrap(s string, n int) []string {
	n = max(n, 1)
	r := []rune(s)
	if len(r) == 0 {
		return []string{""}
	}
	var out []string
	for len(r) > n {
		out = append(out, string(r[:n]))
		r = r[n:]
	}
	return append(out, string(r))
}

// prefixWrap menulis teks panjang dengan label di baris pertama dan indentasi di baris berikutnya.
func prefixWrap(prefix, text string, cw int) []string {
	parts := hardWrap(text, max(cw-visLen(prefix), 10))
	ind := strings.Repeat(" ", visLen(prefix))
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		if i == 0 {
			out = append(out, prefix+p)
		} else {
			out = append(out, ind+p)
		}
	}
	return out
}
