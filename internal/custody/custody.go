// Package custody mencatat jejak eksekusi (audit trail) dan integritas laporan.
// Log audit berbentuk hash chain: setiap entri memuat hash entri sebelumnya,
// sehingga perubahan atau penghapusan entri di tengah dapat dideteksi.
package custody

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const (
	// EnvLogPath menimpa lokasi log audit standar.
	EnvLogPath = "SIBERTRACE_AUDIT_LOG"
	// SidecarSuffix ditambahkan ke path laporan untuk membentuk nama file sidecar.
	SidecarSuffix = ".custody.json"

	genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
	maxLineSize = 16 << 20
)

// ErrChainBroken dikembalikan saat rantai log audit tidak utuh.
var ErrChainBroken = errors.New("rantai log audit tidak utuh")

// Output adalah berkas laporan yang dihasilkan satu eksekusi beserta hash-nya.
type Output struct {
	Path   string `json:"path"`
	Size   int64  `json:"size_bytes"`
	SHA256 string `json:"sha256"`
}

// Event adalah satu entri log audit. EntryHash dihitung dari seluruh field lain
// termasuk PrevHash, sehingga mengubah satu field saja akan membatalkan hash.
type Event struct {
	Seq       int64    `json:"seq"`
	Phase     string   `json:"phase"`
	RunID     string   `json:"run_id"`
	TimeUTC   string   `json:"time_utc"`
	Tool      string   `json:"tool"`
	Version   string   `json:"version"`
	GoVersion string   `json:"go_version"`
	Platform  string   `json:"platform"`
	Host      string   `json:"host"`
	User      string   `json:"user"`
	PID       int      `json:"pid"`
	Cwd       string   `json:"cwd"`
	Argv      []string `json:"argv"`
	Target    string   `json:"target,omitempty"`
	Outputs   []Output `json:"outputs,omitempty"`
	Error     string   `json:"error,omitempty"`
	PrevHash  string   `json:"prev_hash"`
	EntryHash string   `json:"entry_hash"`
}

// Sidecar disimpan di samping setiap laporan sebagai catatan integritas.
type Sidecar struct {
	RunID      string   `json:"run_id"`
	Tool       string   `json:"tool"`
	Version    string   `json:"version"`
	Target     string   `json:"target,omitempty"`
	Report     string   `json:"report_file"`
	SHA256     string   `json:"sha256"`
	SizeBytes  int64    `json:"size_bytes"`
	CreatedUTC string   `json:"created_utc"`
	Argv       []string `json:"argv"`
	Host       string   `json:"host"`
	User       string   `json:"user"`
	AuditSeq   int64    `json:"audit_seq"`
	AuditEntry string   `json:"audit_entry_hash"`
}

// Session merekam satu eksekusi dari awal hingga laporan selesai ditulis.
type Session struct {
	version string
	runID   string
	argv    []string
	logPath string
	target  string
	outputs []string
}

// ResolveLogPath menentukan lokasi log: argumen, lalu environment, lalu ~/.sibertrace/audit.jsonl.
func ResolveLogPath(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if env := os.Getenv(EnvLogPath); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("tentukan direktori home: %w", err)
	}
	return filepath.Join(home, ".sibertrace", "audit.jsonl"), nil
}

// Start membuat sesi baru dan langsung menulis entri "start" ke log.
// Entri ini tetap tercatat meskipun proses berhenti di tengah jalan.
func Start(version string, argv []string) (*Session, error) {
	id, err := newRunID()
	if err != nil {
		return nil, err
	}
	logPath, err := ResolveLogPath("")
	if err != nil {
		return nil, err
	}
	s := &Session{version: version, runID: id, argv: argv, logPath: logPath}
	if err := appendEvent(logPath, s.event("start")); err != nil {
		return nil, err
	}
	return s, nil
}

// RunID mengembalikan identitas unik eksekusi ini.
func (s *Session) RunID() string { return s.runID }

// LogPath mengembalikan lokasi log audit yang dipakai sesi ini.
func (s *Session) LogPath() string { return s.logPath }

// SetTarget mencatat target analisis (URL atau path APK).
func (s *Session) SetTarget(t string) { s.target = t }

// AddOutput mendaftarkan laporan yang sudah ditulis agar diberi hash dan sidecar.
func (s *Session) AddOutput(path string) { s.outputs = append(s.outputs, path) }

// Finish menulis entri "finish" berisi hash setiap laporan, lalu membuat sidecar.
// runErr dicatat apa adanya, sehingga eksekusi yang gagal pun tetap tercatat.
func (s *Session) Finish(runErr error) error {
	ev := s.event("finish")
	ev.Target = s.target
	if runErr != nil {
		ev.Error = runErr.Error()
	}
	for _, p := range s.outputs {
		o, err := fingerprint(p)
		if err != nil {
			return fmt.Errorf("hitung hash %s: %w", p, err)
		}
		ev.Outputs = append(ev.Outputs, o)
	}
	if err := appendEvent(s.logPath, ev); err != nil {
		return err
	}
	for _, o := range ev.Outputs {
		sc := Sidecar{
			RunID:      s.runID,
			Tool:       "sibertrace",
			Version:    s.version,
			Target:     s.target,
			Report:     filepath.Base(o.Path),
			SHA256:     o.SHA256,
			SizeBytes:  o.Size,
			CreatedUTC: ev.TimeUTC,
			Argv:       s.argv,
			Host:       ev.Host,
			User:       ev.User,
			AuditSeq:   ev.Seq,
			AuditEntry: ev.EntryHash,
		}
		b, err := json.MarshalIndent(sc, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal sidecar: %w", err)
		}
		if err := os.WriteFile(o.Path+SidecarSuffix, append(b, '\n'), 0o644); err != nil {
			return fmt.Errorf("tulis sidecar %s: %w", o.Path+SidecarSuffix, err)
		}
	}
	return nil
}

// event menyiapkan metadata eksekusi untuk satu fase.
func (s *Session) event(phase string) *Event {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "tidak-diketahui"
	}
	uname := os.Getenv("USER")
	if u, err := user.Current(); err == nil && u.Username != "" {
		uname = u.Username
	}
	if uname == "" {
		uname = "tidak-diketahui"
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "tidak-diketahui"
	}
	return &Event{
		Phase:     phase,
		RunID:     s.runID,
		TimeUTC:   time.Now().UTC().Format(time.RFC3339Nano),
		Tool:      "sibertrace",
		Version:   s.version,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Host:      host,
		User:      uname,
		PID:       os.Getpid(),
		Cwd:       cwd,
		Argv:      s.argv,
	}
}

// fingerprint menghitung SHA-256 dan ukuran sebuah berkas dengan streaming.
func fingerprint(path string) (Output, error) {
	f, err := os.Open(path)
	if err != nil {
		return Output{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Output{}, err
	}
	return Output{Path: path, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// hashEvent menghitung hash entri dengan EntryHash dikosongkan terlebih dahulu.
func hashEvent(ev *Event) (string, error) {
	c := *ev
	c.EntryHash = ""
	b, err := json.Marshal(&c)
	if err != nil {
		return "", fmt.Errorf("marshal entri: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// appendEvent menambahkan entri ke log di bawah kunci berkas eksklusif,
// sehingga dua proses SiberTrace tidak merusak rantai secara bersamaan.
func appendEvent(path string, ev *Event) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("buat direktori log: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("buka log audit %s: %w", path, err)
	}
	defer f.Close()

	fd := int(f.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("kunci log audit: %w", err)
	}
	defer func() { _ = syscall.Flock(fd, syscall.LOCK_UN) }()

	lastSeq, lastHash, err := readTail(f)
	if err != nil {
		return err
	}
	ev.Seq = lastSeq + 1
	ev.PrevHash = lastHash
	sum, err := hashEvent(ev)
	if err != nil {
		return err
	}
	ev.EntryHash = sum

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal entri audit: %w", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("pindah ke akhir log: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("tulis entri audit: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sinkronisasi log audit: %w", err)
	}
	return nil
}

// readTail membaca nomor urut dan hash entri terakhir. Log kosong menghasilkan genesis.
func readTail(f *os.File) (int64, string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, "", fmt.Errorf("baca log audit: %w", err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineSize)
	var seq int64
	hash := genesisHash
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return 0, "", fmt.Errorf("log audit rusak: %w", err)
		}
		seq, hash = ev.Seq, ev.EntryHash
	}
	if err := sc.Err(); err != nil {
		return 0, "", fmt.Errorf("baca log audit: %w", err)
	}
	return seq, hash, nil
}

// VerifyLog memeriksa seluruh rantai: nomor urut, tautan prev_hash, dan isi setiap entri.
// Mengembalikan jumlah entri yang berhasil diverifikasi.
func VerifyLog(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("buka log audit: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineSize)
	prevHash := genesisHash
	var prevSeq int64
	n := 0
	for sc.Scan() {
		n++
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return n, fmt.Errorf("%w: baris %d tidak dapat diurai", ErrChainBroken, n)
		}
		if ev.Seq != prevSeq+1 {
			return n, fmt.Errorf("%w: nomor urut terputus pada entri %d", ErrChainBroken, n)
		}
		if ev.PrevHash != prevHash {
			return n, fmt.Errorf("%w: prev_hash tidak cocok pada entri %d", ErrChainBroken, n)
		}
		want, err := hashEvent(&ev)
		if err != nil {
			return n, err
		}
		if want != ev.EntryHash {
			return n, fmt.Errorf("%w: isi entri %d telah diubah", ErrChainBroken, n)
		}
		prevSeq, prevHash = ev.Seq, ev.EntryHash
	}
	if err := sc.Err(); err != nil {
		return n, fmt.Errorf("baca log audit: %w", err)
	}
	return n, nil
}

// ReportCheck adalah hasil verifikasi satu laporan terhadap sidecar dan log audit.
type ReportCheck struct {
	ReportPath  string
	Sidecar     Sidecar
	ComputedSHA string
	HashMatch   bool
	EntryFound  bool
	ChainCount  int
	ChainErr    error
}

// VerifyReport mencocokkan hash laporan dengan sidecar, lalu memastikan entri audit
// yang dirujuk ada di log dan rantai log utuh.
func VerifyReport(reportPath, logPath string) (ReportCheck, error) {
	res := ReportCheck{ReportPath: reportPath}

	b, err := os.ReadFile(reportPath + SidecarSuffix)
	if err != nil {
		return res, fmt.Errorf("baca sidecar: %w", err)
	}
	if err := json.Unmarshal(b, &res.Sidecar); err != nil {
		return res, fmt.Errorf("sidecar tidak valid: %w", err)
	}

	o, err := fingerprint(reportPath)
	if err != nil {
		return res, fmt.Errorf("hitung hash laporan: %w", err)
	}
	res.ComputedSHA = o.SHA256
	res.HashMatch = o.SHA256 == res.Sidecar.SHA256

	res.ChainCount, res.ChainErr = VerifyLog(logPath)
	if res.ChainErr == nil {
		res.EntryFound, err = hasEntry(logPath, res.Sidecar.AuditSeq, res.Sidecar.AuditEntry)
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// hasEntry memeriksa apakah log memuat entri dengan nomor urut dan hash tertentu.
func hasEntry(logPath string, seq int64, hash string) (bool, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return false, fmt.Errorf("buka log audit: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineSize)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return false, fmt.Errorf("log audit rusak: %w", err)
		}
		if ev.Seq == seq && ev.EntryHash == hash {
			return true, nil
		}
	}
	return false, sc.Err()
}

// newRunID membuat identitas acak 128-bit untuk setiap eksekusi.
func newRunID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("buat run ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Outputs mengembalikan daftar laporan yang terdaftar pada sesi ini.
func (s *Session) Outputs() []string { return s.outputs }
