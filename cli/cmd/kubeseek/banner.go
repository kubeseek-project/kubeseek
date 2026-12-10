package main

import (
	"fmt"
	"io"
	"strings"
)

// The banner is the name in ASCII letters (the shapes of FIGlet's standard
// font, 5 lines, 44 columns) with the tagline and the version under it. It
// is drawn above the help of kubeseek itself (kubeseek, kubeseek -h,
// kubeseek help) and above `kubeseek version`, and only where stdout gets
// colors (a terminal, no NO_COLOR, TERM not dumb) at least bannerCols wide:
// never in a pipe, a file or a command that does work. "Kube" is in the
// terminal's own text color, "Seek" in blue. Letters only: a logo picture
// was too coarse in terminal blocks.

const (
	bannerCols = 50        // narrower terminals get no banner
	seekColor  = "38;5;33" // blue, 256-color: the same on every terminal theme
)

// wordmark is "KubeSeek"; the columns from wordSplit on are "Seek".
var wordmark = [...]string{
	` _  __      _          ____            _    `,
	`| |/ /_   _| |__   ___/ ___|  ___  ___| | __`,
	`| ' /| | | | '_ \ / _ \___ \ / _ \/ _ \ |/ /`,
	`| . \| |_| | |_) |  __/___) |  __/  __/   < `,
	`|_|\_\\__,_|_.__/ \___|____/ \___|\___|_|\_\`,
}

const wordSplit = 22

// showBanner reports whether the banner goes to stdout.
func (a *app) showBanner() bool {
	if !a.color {
		return false
	}
	w := a.cols()
	return w == 0 || w >= bannerCols
}

// start is the screen of kubeseek alone: the banner (where it shows), the
// commands to begin with, and where the rest is. The full help
// (kubeseek -h) is too long for a first look.
func (a *app) start(w io.Writer) {
	if a.showBanner() {
		a.banner(w, a.c)
	} else {
		fmt.Fprintln(w, a.t("root_short"))
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, a.t("start_title"))
	t := &table{}
	t.add(a.c(cCyan, "kubeseek scan"), a.t("start_scan"))
	t.add(a.c(cCyan, "kubeseek report DIR"), a.t("start_report"))
	t.add(a.c(cCyan, "kubeseek scenarios"), a.t("start_scenarios"))
	t.add(a.c(cCyan, "kubeseek install"), a.t("start_install"))
	t.print(w, "  ")
	fmt.Fprintln(w)
	fmt.Fprintln(w, a.tf("start_more", a.c(cCyan, "kubeseek --help")))
}

// scanBanner opens scan (scan and scan DIR, once the flags have passed)
// with the banner on stderr, beside the step lines, so stdout (the summary)
// stays as it was. Only where stderr is a terminal with colors at least
// bannerCols wide, and not with --progress-json, whose stderr is for
// programs.
func (a *app) scanBanner(progressJSON bool) {
	if progressJSON || !a.tty || !a.colorErr {
		return
	}
	if w := a.cols(); w != 0 && w < bannerCols {
		return
	}
	a.banner(a.stderr, a.e)
}

// banner writes the name, then the tagline and the version on one line, in
// the colors of paint (a.c for stdout, a.e for stderr).
func (a *app) banner(w io.Writer, paint func(code, s string) string) {
	fmt.Fprintln(w)
	for _, line := range wordmark {
		kube, seek := line[:wordSplit], strings.TrimRight(line[wordSplit:], " ")
		fmt.Fprintln(w, strings.TrimRight(kube+paint(seekColor, seek), " "))
	}
	v := version
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		v = "v" + v
	}
	fmt.Fprintln(w, a.t("banner_tag")+"  "+paint(cDim, v))
	fmt.Fprintln(w)
}
