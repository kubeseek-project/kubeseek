package main

import (
	"os"
	"strings"
)

// Colors are used on a terminal only, and not when NO_COLOR is set
// (https://no-color.org) or TERM is dumb. On Windows the console is first
// switched to escape sequence processing; where that fails there is no
// color.

const (
	cBold = "1"
	cDim  = "2"
	// 256-color tones a little softer than the bright basic ones: the same
	// on every terminal theme, and a page of them stays readable
	cRed    = "38;5;167"
	cYellow = "38;5;179"
	cGreen  = "38;5;108"
	cCyan   = "38;5;73"
	cBlue   = "38;5;110"
)

// colorOn reports whether f gets colors.
func colorOn(f *os.File, getenv func(string) string) bool {
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(f) && enableVT(f)
}

func paint(on bool, code, s string) string {
	if !on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// c paints s for stdout, e for stderr.
func (a *app) c(code, s string) string { return paint(a.color, code, s) }
func (a *app) e(code, s string) string { return paint(a.colorErr, code, s) }

// bar is a proportion bar of width cells: n of total filled.
func bar(n, total, width int) (filled, rest string) {
	k := 0
	if total > 0 {
		k = (n*width + total/2) / total
		if n > 0 && k == 0 {
			k = 1
		}
	}
	return strings.Repeat("█", k), strings.Repeat("░", width-k)
}
