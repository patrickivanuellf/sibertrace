// Command sibertrace adalah CLI triase URL dan analisis statis APK untuk investigasi forensik.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sibertrace/internal/apk"
	"sibertrace/internal/custody"
	"sibertrace/internal/report"
	"sibertrace/internal/scanner"
)

type exportOpts struct {
	jsonPath string
	mdPath   string
}

func (e exportOpts) validate() error {
	if e.jsonPath != "" && !strings.EqualFold(filepath.Ext(e.jsonPath), ".json") {
		return errors.New("-o harus berekstensi .json")
	}
	if e.mdPath != "" && !strings.EqualFold(filepath.Ext(e.mdPath), ".md") {
		return errors.New("--markdown harus berekstensi .md")
	}
	return nil
}

// save menulis laporan JSON dan Markdown, lalu mendaftarkannya ke sesi custody.
func (e exportOpts) save(sess *custody.Session, data any, writeMD func(string) error) error {
	if e.jsonPath != "" {
		if err := report.WriteJSON(e.jsonPath, data); err != nil {
			return err
		}
		sess.AddOutput(e.jsonPath)
		fmt.Fprintf(os.Stderr, "[+] Laporan JSON disimpan: %s\n", e.jsonPath)
	}
	if e.mdPath != "" {
		if err := writeMD(e.mdPath); err != nil {
			return err
		}
		sess.AddOutput(e.mdPath)
		fmt.Fprintf(os.Stderr, "[+] Laporan Markdown disimpan: %s\n", e.mdPath)
	}
	return nil
}

type commonFlags struct {
	export  exportOpts
	timeout time.Duration
	noColor bool
}

func newFlagSet(name string, defaultTimeout time.Duration, cf *commonFlags) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { printUsage(os.Stderr) }
	fs.StringVar(&cf.export.jsonPath, "o", "", "simpan laporan JSON (.json)")
	fs.StringVar(&cf.export.jsonPath, "export", "", "alias dari -o")
	fs.StringVar(&cf.export.mdPath, "markdown", "", "simpan laporan Markdown (.md)")
	fs.DurationVar(&cf.timeout, "timeout", defaultTimeout, "batas waktu operasi")
	fs.BoolVar(&cf.noColor, "no-color", false, "nonaktifkan warna ANSI")
	return fs
}

// parseTarget memungkinkan flag ditulis sebelum maupun sesudah argumen posisional.
func parseTarget(fs *flag.FlagSet, args []string) (string, error) {
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return "", err
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		rest = rest[1:]
	}
	if len(positional) != 1 {
		return "", fmt.Errorf("diperlukan tepat satu argumen target, diterima %d", len(positional))
	}
	return positional[0], nil
}

func useColor(disabled bool) bool {
	if disabled || os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func runURL(ctx context.Context, args []string, sess *custody.Session) error {
	var cf commonFlags
	fs := newFlagSet("url", 15*time.Second, &cf)
	target, err := parseTarget(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := cf.export.validate(); err != nil {
		return err
	}
	sess.SetTarget(target)

	sc := scanner.NewURLScanner(cf.timeout)
	rep, err := sc.Scan(ctx, target)
	if err != nil {
		return err
	}
	report.PrintURL(os.Stdout, rep, useColor(cf.noColor))
	return cf.export.save(sess, rep, func(p string) error {
		return report.WriteURLMarkdown(p, rep)
	})
}

func runAPK(ctx context.Context, args []string, sess *custody.Session) error {
	var cf commonFlags
	var password string
	fs := newFlagSet("apk", 10*time.Minute, &cf)
	fs.StringVar(&password, "password", apk.DefaultPassword, "password arsip ZIP terenkripsi (dicoba lebih dulu)")

	path, err := parseTarget(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := cf.export.validate(); err != nil {
		return err
	}

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("akses file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s bukan file reguler", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("tentukan path absolut: %w", err)
	}
	sess.SetTarget(abs)

	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".apk" && ext != ".zip" {
		fmt.Fprintln(os.Stderr, "[!] Peringatan: ekstensi bukan .apk/.zip, file tetap dianalisis sebagai ZIP")
	}

	actx, cancel := context.WithTimeout(ctx, cf.timeout)
	defer cancel()

	rep, err := apk.AnalyzeTarget(actx, abs, apk.PasswordList(password))
	if err != nil {
		return err
	}
	if rep.Container != "" {
		sess.SetTarget(apk.EvidenceLabel(rep))
	}

	report.PrintAPK(os.Stdout, rep, useColor(cf.noColor))
	return cf.export.save(sess, rep, func(p string) error {
		return report.WriteAPKMarkdown(p, rep)
	})
}

// redactArgs menyensor nilai password sebelum argumen dicatat ke log audit.
func redactArgs(in []string) []string {
	out := make([]string, 0, len(in))
	redactNext := false
	for _, a := range in {
		switch {
		case redactNext:
			out = append(out, "***")
			redactNext = false
		case a == "--password" || a == "-password":
			out = append(out, a)
			redactNext = true
		case strings.HasPrefix(a, "--password="), strings.HasPrefix(a, "-password="):
			name := a[:strings.Index(a, "=")]
			out = append(out, name+"=***")
		default:
			out = append(out, a)
		}
	}
	return out
}

// runWithCustody menjalankan subcommand analisis dan selalu mencatat hasilnya ke log audit.
func runWithCustody(ctx context.Context, sub string, args []string) error {
	sess, err := custody.Start(report.ToolVersion, redactArgs(os.Args))
	if err != nil {
		return fmt.Errorf("inisialisasi custody: %w", err)
	}

	var runErr error
	if sub == "url" {
		runErr = runURL(ctx, args, sess)
	} else {
		runErr = runAPK(ctx, args, sess)
	}

	if ferr := sess.Finish(runErr); ferr != nil {
		return errors.Join(runErr, fmt.Errorf("catat custody: %w", ferr))
	}
	if len(sess.Outputs()) > 0 {
		fmt.Fprintf(os.Stderr, "[+] Custody run ID: %s\n", sess.RunID())
		fmt.Fprintf(os.Stderr, "[+] Log audit        : %s\n", sess.LogPath())
	}
	return runErr
}

// runVerify memeriksa integritas laporan atau rantai log audit.
func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	chainOnly := fs.Bool("chain", false, "hanya verifikasi rantai log audit")
	logOverride := fs.String("log", "", "path log audit (default: SIBERTRACE_AUDIT_LOG atau ~/.sibertrace/audit.jsonl)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	logPath, err := custody.ResolveLogPath(*logOverride)
	if err != nil {
		return err
	}

	if *chainOnly {
		n, err := custody.VerifyLog(logPath)
		if err != nil {
			return fmt.Errorf("verifikasi GAGAL setelah %d entri: %w", n, err)
		}
		fmt.Printf("[OK] Rantai log audit utuh: %d entri (%s)\n", n, logPath)
		return nil
	}

	if fs.NArg() != 1 {
		return errors.New("gunakan: sibertrace verify [--log path] <laporan>  atau  sibertrace verify --chain")
	}
	res, err := custody.VerifyReport(fs.Arg(0), logPath)
	if err != nil {
		return err
	}

	sc := res.Sidecar
	fmt.Printf("Laporan          : %s\n", res.ReportPath)
	fmt.Printf("Run ID           : %s\n", sc.RunID)
	fmt.Printf("Dibuat (UTC)     : %s\n", sc.CreatedUTC)
	fmt.Printf("Host / User      : %s / %s\n", sc.Host, sc.User)
	fmt.Printf("Target           : %s\n", valueOr(sc.Target, "-"))
	fmt.Printf("SHA-256 tercatat : %s\n", sc.SHA256)
	fmt.Printf("SHA-256 sekarang : %s\n", res.ComputedSHA)
	fmt.Printf("Entri audit      : seq %d\n", sc.AuditSeq)

	var problems []string
	if res.HashMatch {
		fmt.Println("[OK] Isi laporan cocok dengan hash yang tercatat.")
	} else {
		problems = append(problems, "isi laporan tidak cocok dengan hash yang tercatat")
	}
	if res.ChainErr != nil {
		problems = append(problems, res.ChainErr.Error())
	} else {
		fmt.Printf("[OK] Rantai log audit utuh (%d entri).\n", res.ChainCount)
		if res.EntryFound {
			fmt.Println("[OK] Entri audit yang dirujuk ditemukan.")
		} else {
			problems = append(problems, "entri audit yang dirujuk tidak ditemukan di log")
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("verifikasi GAGAL: %s", strings.Join(problems, "; "))
	}
	fmt.Println("[OK] Laporan terverifikasi.")
	return nil
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `SiberTrace CLI v%s - triase URL dan analisis statis APK untuk investigasi forensik.

Penggunaan:
  sibertrace url <target-url> [opsi]
  sibertrace apk <file.apk|file.zip> [--password pass] [opsi]
  sibertrace tui <file.apk|file.zip|url> [--password pass]
  sibertrace verify [--log path] <laporan>
  sibertrace verify --chain [--log path]
  sibertrace version

Opsi analisis:
  -o, --export <file.json>   simpan laporan JSON
      --markdown <file.md>   simpan laporan Markdown (siap cetak)
      --timeout <durasi>     batas waktu (default url 15s, apk 10m)
      --password <pass>      password arsip ZIP (default infected; juga mencoba malware, virus)
      --no-color             nonaktifkan warna ANSI

Arsip ZIP:
  ZipCrypto dan WinZip AES-256 didukung. Arsip 7z tidak didukung.
  Entri .apk dimuat ke memori (maksimal 100 MB) dan tidak ditulis ke disk.

Chain of custody:
  Setiap eksekusi dicatat ke log audit berantai hash. Password disensor pada log.
  Lokasi log: SIBERTRACE_AUDIT_LOG, atau ~/.sibertrace/audit.jsonl.

Gunakan hanya pada target dan barang bukti yang memiliki izin atau kewenangan hukum.
`, report.ToolVersion)
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "url", "apk":
		return runWithCustody(ctx, args[0], args[1:])
	case "tui":
		return runTUI(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "version":
		fmt.Printf("sibertrace %s\n", report.ToolVersion)
		return nil
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		return nil
	default:
		return fmt.Errorf("subcommand tidak dikenal: %q (lihat --help)", args[0])
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
