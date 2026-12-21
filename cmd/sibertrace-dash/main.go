// Command sibertrace-dash menampilkan dashboard operasi SiberTrace secara live di terminal.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sibertrace/internal/custody"
	"sibertrace/internal/dashboard"
)

const version = "1.2.0-prod"

func main() {
	logFlag := flag.String("log", "", "path log audit (default: SIBERTRACE_AUDIT_LOG atau ~/.sibertrace/audit.jsonl)")
	once := flag.Bool("once", false, "tampilkan satu frame lalu keluar")
	interval := flag.Duration("interval", 2*time.Second, "interval refresh")
	width := flag.Int("width", 100, "lebar tampilan dalam kolom")
	rows := flag.Int("rows", 15, "jumlah baris riwayat")
	noColor := flag.Bool("no-color", false, "nonaktifkan warna ANSI")
	flag.Parse()

	logPath, err := custody.ResolveLogPath(*logFlag)
	if err != nil {
		fail(err)
	}

	tty := isTerminal(os.Stdout)
	opts := dashboard.Options{
		Color:   tty && !*noColor && os.Getenv("NO_COLOR") == "",
		Width:   *width,
		Rows:    *rows,
		Version: version,
	}

	if *once || !tty {
		snap, err := dashboard.Load(logPath, time.Now())
		if err != nil {
			fail(err)
		}
		dashboard.Render(os.Stdout, snap, opts)
		return
	}

	opts.Interval = *interval
	if err := live(logPath, opts, *interval); err != nil {
		fail(err)
	}
}

// live menggambar ulang dashboard pada layar alternatif sampai Ctrl+C.
func live(logPath string, opts dashboard.Options, every time.Duration) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Print("\x1b[?1049h\x1b[?25l")
	defer fmt.Print("\x1b[?25h\x1b[?1049l")

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		var buf bytes.Buffer
		snap, err := dashboard.Load(logPath, time.Now())
		if err != nil {
			fmt.Fprintf(&buf, "error: %v\n", err)
		} else {
			dashboard.Render(&buf, snap, opts)
		}
		frame := strings.ReplaceAll(buf.String(), "\n", "\x1b[K\n")
		fmt.Print("\x1b[H" + frame + "\x1b[J")

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
