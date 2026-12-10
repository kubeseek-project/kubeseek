//go:build linux || darwin

package main

import (
	"os"
	"syscall"
	"unsafe"
)

func enableVT(*os.File) bool { return true }

// termWidth is the column count of the terminal f is (0: unknown).
func termWidth(f *os.File) int {
	var ws struct{ Row, Col, X, Y uint16 }
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws))); e != 0 {
		return 0
	}
	return int(ws.Col)
}
