package main

import (
	"flag"
	"fmt"
	"os"

	"sibertrace/internal/apk"
	"sibertrace/internal/report"
	"sibertrace/internal/tui"
)

// runTUI menjalankan dashboard layar penuh untuk satu target APK, ZIP terenkripsi, atau URL.
func runTUI(args []string) error {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	noColor := fs.Bool("no-color", false, "nonaktifkan warna ANSI")
	password := fs.String("password", apk.DefaultPassword, "password arsip ZIP (dicoba lebih dulu)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("gunakan: sibertrace tui <file.apk|file.zip|url> [--password pass] [--no-color]")
	}
	color := !*noColor && os.Getenv("NO_COLOR") == ""
	return tui.Run(fs.Arg(0), report.ToolVersion, color, redactArgs(os.Args), apk.PasswordList(*password))
}
