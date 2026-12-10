package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Errors that cobra and pflag make in English are reworded here in the
// help language, with what to do next.

var (
	reUnknownCmd = regexp.MustCompile(`^unknown command "(.*)" for "(.*)"`)
	reNArgs      = regexp.MustCompile(`^(accepts|accepts at most|requires at least) (\d+) arg\(s\), (?:received|only received) (\d+)`)
	reBetween    = regexp.MustCompile(`^accepts between (\d+) and (\d+) arg\(s\), received (\d+)`)
)

// cobraError rewords an error of cobra's argument checks.
func (a *app) cobraError(cmd *cobra.Command, err error) *exitError {
	msg := err.Error()
	ex := &exitError{code: exitUsage, err: err}
	if m := reUnknownCmd.FindStringSubmatch(msg); m != nil {
		ex.err = errors.New(a.tf("e_unknown_cmd", m[1]))
		if cmd.SuggestionsMinimumDistance <= 0 {
			cmd.SuggestionsMinimumDistance = 2
		}
		for _, s := range cmd.SuggestionsFor(m[1]) {
			ex.hints = append(ex.hints, a.hint("h_did_you_mean", cmd.CommandPath()+" "+s))
		}
		ex.hints = append(ex.hints, a.hint("h_commands", cmd.CommandPath()))
		return ex
	}
	if m := reNArgs.FindStringSubmatch(msg); m != nil {
		want, _ := strconv.Atoi(m[2])
		got, _ := strconv.Atoi(m[3])
		key := map[string]string{"accepts": "e_nargs", "accepts at most": "e_nargs_max", "requires at least": "e_nargs_min"}[m[1]]
		ex.err = errors.New(a.tf(key, cmd.CommandPath(), want, got))
	} else if m := reBetween.FindStringSubmatch(msg); m != nil {
		ex.err = errors.New(a.tf("e_nargs_between", cmd.CommandPath(), m[1], m[2], m[3]))
	} else {
		return ex
	}
	ex.hints = append(ex.hints, a.hint("h_usage", a.useLine(cmd)), a.hint("h_help", cmd.CommandPath()))
	return ex
}

// flagError rewords a pflag parse error of command c.
func (a *app) flagError(c *cobra.Command, err error) error {
	ex := &exitError{code: exitUsage, err: err}
	var notExist *pflag.NotExistError
	var needs *pflag.ValueRequiredError
	var invalid *pflag.InvalidValueError
	switch {
	case errors.As(err, &notExist):
		name := notExist.GetSpecifiedName()
		if s := notExist.GetSpecifiedShortnames(); len(s) == 1 {
			ex.err = errors.New(a.tf("e_unknown_flag", "-"+s))
		} else if s != "" {
			ex.err = errors.New(a.tf("e_unknown_short", "-"+name[:1], "-"+s))
		} else {
			ex.err = errors.New(a.tf("e_unknown_flag", "--"+name))
			if near := nearestFlag(c, name); near != "" {
				ex.hints = append(ex.hints, a.hint("h_did_you_mean", "--"+near))
			}
		}
		ex.hints = append(ex.hints, a.hint("h_flags", c.CommandPath()))
	case errors.As(err, &needs):
		f := needs.GetFlag()
		ex.err = errors.New(a.tf("e_flag_needs", "--"+f.Name))
		ex.hints = append(ex.hints, a.hint("h_flag_form", strings.TrimSpace(a.flagLeft(f)), f.Usage))
	case errors.As(err, &invalid):
		f := invalid.GetFlag()
		why := errors.Unwrap(invalid)
		reason := ""
		var ne *strconv.NumError
		switch {
		case errors.As(why, &ne) && errors.Is(ne.Err, strconv.ErrRange):
			reason = a.t("e_why_range")
		case errors.As(why, &ne):
			reason = a.t("e_why_parse")
		case why != nil:
			reason = why.Error()
		}
		ex.err = errors.New(a.tf("e_flag_invalid", "--"+f.Name, invalid.GetValue(), reason))
		ex.hints = append(ex.hints, a.hint("h_flag_form", strings.TrimSpace(a.flagLeft(f)), f.Usage))
	}
	return ex
}

// nearestFlag is the flag of c (its own or inherited, not hidden) closest
// to a mistyped name, or "" when none is close.
func nearestFlag(c *cobra.Command, name string) string {
	best, bestD := "", 3
	visit := func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		d := editDistance(name, f.Name)
		if strings.HasPrefix(f.Name, name) && len(name) >= 3 {
			d = min(d, 1)
		}
		if d < bestD {
			best, bestD = f.Name, d
		}
	}
	c.Flags().VisitAll(visit)
	c.InheritedFlags().VisitAll(visit)
	if bestD > max(1, len(name)/3) {
		return ""
	}
	return best
}

func editDistance(s, t string) int {
	prev := make([]int, len(t)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(s); i++ {
		cur := make([]int, len(t)+1)
		cur[0] = i
		for j := 1; j <= len(t); j++ {
			cost := 1
			if s[i-1] == t[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(t)]
}

// groupRun is the RunE of a command that only groups subcommands: alone it
// prints its help, with an argument it reports an unknown command.
func groupRun(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unknown command %q for %q", args[0], c.CommandPath())
	}
	return c.Help()
}
