//go:build darwin || linux

package tui

import (
	"fmt"
	"syscall"
	"unsafe"
)

// winsize sesuai struktur struct winsize di sistem Unix.
type winsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

func getTermios(fd int, t *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlGetTermios, uintptr(unsafe.Pointer(t)))
	if errno != 0 {
		return errno
	}
	return nil
}

func setTermios(fd int, t *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlSetTermios, uintptr(unsafe.Pointer(t)))
	if errno != 0 {
		return errno
	}
	return nil
}

// enableRaw mematikan echo dan mode baris agar tombol dibaca satu per satu.
// Fungsi yang dikembalikan memulihkan pengaturan terminal semula.
func enableRaw(fd int) (func(), error) {
	var orig syscall.Termios
	if err := getTermios(fd, &orig); err != nil {
		return nil, fmt.Errorf("baca atribut terminal: %w", err)
	}
	raw := orig
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Iflag &^= syscall.IXON | syscall.ICRNL
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if err := setTermios(fd, &raw); err != nil {
		return nil, fmt.Errorf("atur mode raw: %w", err)
	}
	return func() { _ = setTermios(fd, &orig) }, nil
}

// windowSize mengembalikan lebar dan tinggi terminal. Nilai cadangan 100x30 dipakai jika gagal.
func windowSize(fd int) (int, int) {
	var ws winsize
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 || ws.Col == 0 || ws.Row == 0 {
		return 100, 30
	}
	return int(ws.Col), int(ws.Row)
}
