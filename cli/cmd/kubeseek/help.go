package main

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// usage prints a command's usage in the layout common to kubectl, gh and
// trivy: usage line, examples, commands by group, basic flags, advanced
// flags, global flags.
func (a *app) usage(c *cobra.Command) error {
	w := c.OutOrStderr()
	fmt.Fprintf(w, "%s\n  %s\n", a.t("usage"), a.useLine(c))
	if c.Example != "" {
		fmt.Fprintf(w, "\n%s\n%s\n", a.t("examples"), strings.TrimRight(c.Example, "\n"))
	}
	if c.HasAvailableSubCommands() {
		a.commandList(w, c)
	}

	basic, adv := []*pflag.Flag{}, []*pflag.Flag{}
	c.LocalFlags().VisitAll(func(f *pflag.Flag) {
		switch {
		case f.Hidden:
		case len(f.Annotations[tierAnnotation]) > 0:
			adv = append(adv, f)
		default:
			basic = append(basic, f)
		}
	})
	var global []*pflag.Flag
	c.InheritedFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			global = append(global, f)
		}
	})
	width := 0
	for _, fs := range [][]*pflag.Flag{basic, adv, global} {
		for _, f := range fs {
			width = max(width, utf8.RuneCountInString(a.flagLeft(f)))
		}
	}
	width = min(width, 34)
	for _, s := range []struct {
		key   string
		flags []*pflag.Flag
	}{{"flags", basic}, {"advanced_flags", adv}, {"global_flags", global}} {
		if len(s.flags) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", a.t(s.key))
		for _, f := range s.flags {
			left, help := a.flagLeft(f), a.flagHelp(f)
			if utf8.RuneCountInString(left) > width {
				fmt.Fprintf(w, "  %s\n  %s   %s\n", left, strings.Repeat(" ", width), help)
				continue
			}
			fmt.Fprintf(w, "  %s   %s\n", padRight(left, width), help)
		}
	}
	if c.HasAvailableSubCommands() {
		fmt.Fprintf(w, "\n%s\n", a.tf("more_help", c.CommandPath()))
	}
	return nil
}

// useLine is the usage line with the placeholders in the help language.
func (a *app) useLine(c *cobra.Command) string {
	flags := ""
	if c.HasAvailableFlags() {
		flags = " [" + a.t("flags_word") + "]"
	}
	if c.HasAvailableSubCommands() {
		return c.CommandPath() + " <" + a.t("command_word") + ">" + flags
	}
	line := c.UseLine()
	line = strings.TrimSuffix(line, " [flags]")
	return line + flags
}

// commandList prints the subcommands by group, in declaration order.
func (a *app) commandList(w io.Writer, c *cobra.Command) {
	width := 0
	for _, s := range c.Commands() {
		if s.IsAvailableCommand() || s.Name() == "help" {
			width = max(width, len(s.Name()))
		}
	}
	print := func(title, group string) {
		var lines []string
		for _, s := range c.Commands() {
			if (s.IsAvailableCommand() || s.Name() == "help") && s.GroupID == group {
				lines = append(lines, fmt.Sprintf("  %-*s   %s", width, s.Name(), s.Short))
			}
		}
		if len(lines) > 0 {
			fmt.Fprintf(w, "\n%s\n%s\n", title, strings.Join(lines, "\n"))
		}
	}
	for _, g := range c.Groups() {
		print(g.Title, g.ID)
	}
	print(a.t("commands"), "")
}

// flagLeft is "-o, --output DIR" or "    --html".
func (a *app) flagLeft(f *pflag.Flag) string {
	s := "    --" + f.Name
	if f.Shorthand != "" {
		s = "-" + f.Shorthand + ", --" + f.Name
	}
	if arg := flagArg(f); arg != "" {
		s += " " + arg
	}
	return s
}

func flagArg(f *pflag.Flag) string {
	if a := f.Annotations[argAnnotation]; len(a) > 0 {
		return a[0]
	}
	switch f.Value.Type() {
	case "bool":
		return ""
	case "int", "int64":
		return "N"
	case "duration":
		return "DURATION"
	}
	return "VALUE"
}

// flagHelp is the usage with the default, when it is not the zero value.
func (a *app) flagHelp(f *pflag.Flag) string {
	switch f.DefValue {
	case "", "0", "false", "[]":
		return f.Usage
	}
	if f.Name == "help" {
		return f.Usage
	}
	return f.Usage + " " + a.tf("default_value", f.DefValue)
}

// ---- tables ----

// cellWidth is the terminal width of s: East Asian wide characters (Hangul,
// CJK, full-width forms) take two columns; color sequences (ESC [ ... m)
// take none.
func cellWidth(s string) int {
	n := 0
	esc := false
	for _, r := range s {
		switch {
		case esc:
			esc = !(r >= 0x40 && r <= 0x7E && r != '[')
		case r == 0x1b:
			esc = true
		case r >= 0x1100 && r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF, r >= 0xAC00 && r <= 0xD7A3,
			r >= 0xF900 && r <= 0xFAFF, r >= 0xFE30 && r <= 0xFE4F, r >= 0xFF00 && r <= 0xFF60, r >= 0xFFE0 && r <= 0xFFE6:
			n += 2
		default:
			n++
		}
	}
	return n
}

func padRight(s string, w int) string {
	if d := w - cellWidth(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, w int) string {
	if d := w - cellWidth(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

// table prints rows in columns two spaces apart; right marks the columns
// aligned right (numbers). The last column is not padded.
type table struct {
	rows  [][]string
	right map[int]bool
}

func (t *table) add(cells ...string) { t.rows = append(t.rows, cells) }

func (t *table) print(w io.Writer, indent string) {
	for _, l := range t.lines() {
		fmt.Fprintln(w, indent+l)
	}
}

// lines are the rows laid out, without indent.
func (t *table) lines() []string {
	var out []string
	widths := map[int]int{}
	for _, r := range t.rows {
		for i, c := range r {
			widths[i] = max(widths[i], cellWidth(c))
		}
	}
	for _, r := range t.rows {
		var b strings.Builder
		for i, c := range r {
			if i > 0 {
				b.WriteString("  ")
			}
			switch {
			case t.right[i]:
				b.WriteString(padLeft(c, widths[i]))
			case i == len(r)-1:
				b.WriteString(c)
			default:
				b.WriteString(padRight(c, widths[i]))
			}
		}
		out = append(out, strings.TrimRight(b.String(), " "))
	}
	return out
}
