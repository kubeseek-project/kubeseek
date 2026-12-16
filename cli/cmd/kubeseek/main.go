// Command kubeseek is the standalone user CLI: scan [DIR], collect, report,
// scenarios [ID] and the install commands. It imports no
// engine or collector package: it runs scenario-engine and
// kubeseek-collector as processes and reads what they write (opts.go,
// tools.go).
//
// Exit codes: 0 ok, 1 --fail-on-paths and a path holds, 2 usage error,
// 3 runtime error.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	exitOK      = 0
	exitPaths   = 1
	exitUsage   = 2
	exitRuntime = 3
)

// app is one invocation's environment.
type app struct {
	lang     string
	ctx      context.Context
	stdout   io.Writer
	stderr   io.Writer
	stdin    io.Reader // install and uninstall: answers
	in       bool      // stdin is a terminal
	getenv   func(string) string
	now      func() time.Time
	tty      bool       // stderr is a terminal: show human progress
	color    bool       // colors on stdout
	colorErr bool       // colors on stderr
	vt       bool       // stderr takes cursor movement (progress on two lines)
	cols     func() int // width of the terminal on stderr
	toolEnv  []string   // tests: added to the tools' environment
	dir      string     // tests: where relative files kubeseek writes go ("" the working directory)
	outTTY   bool       // stdout is a terminal (kubeseek alone opens the shell)
	inShell  bool       // the command runs in the kubeseek shell
	lastDir  string     // results directory of the last scan (report without DIR)
	intr     interrupts // what Ctrl+C does now
	// the result screen (explore.go): open now; the digest the summary
	// read, and of which report, so the screen does not read it again
	exploring    bool
	lastDigest   *digestDoc
	lastDigestOf string
	// lines reads stdin by lines for the screen's questions, one buffer
	// for all of them (of stdin linesOf)
	lines   *bufio.Reader
	linesOf io.Reader
	// screens opened (a result screen after a scan shows as one more), and
	// whether the work a screen ran asked to quit (explore.go)
	explores int
	runQuit  bool
	inHome   bool         // the first screen is open (home.go)
	dashFwd  *dashForward // the dashboard the first screen opened (dashopen.go)
	serveFwd *dashForward // and the server on this computer
	// onImport is told while kubeseek serve puts scan results into the
	// dashboard before the server starts (serveimport.go)
	onImport func(bool)
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt)
	tty := isTerminal(os.Stderr)
	a := &app{ctx: ctx, stdout: os.Stdout, stderr: os.Stderr, stdin: os.Stdin, in: isTerminal(os.Stdin),
		getenv: os.Getenv, now: time.Now, tty: tty, outTTY: isTerminal(os.Stdout),
		color: colorOn(os.Stdout, os.Getenv), colorErr: colorOn(os.Stderr, os.Getenv),
		vt:   tty && os.Getenv("TERM") != "dumb" && enableVT(os.Stderr),
		cols: func() int { return termWidth(os.Stderr) }}
	a.onInterrupt(cancel) // a command: Ctrl+C stops it (the shell changes this)
	go func() {
		for range sigs {
			a.interrupt()
		}
	}()
	code := a.run(os.Args[1:])
	signal.Stop(sigs)
	cancel()
	os.Exit(code)
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// exitError carries the exit code of a failure (or of the path gate, with
// a nil err).
type exitError struct {
	code  int
	err   error
	hints [][2]string // what to do next: label, command
}

// withHints adds next-step hints to a usage or runtime error.
func withHints(err error, hints ...[2]string) error {
	var ex *exitError
	if errors.As(err, &ex) {
		ex.hints = append(ex.hints, hints...)
	}
	return err
}

// hint is one next-step line: a message key and its argument.
func (a *app) hint(key string, args ...any) [2]string {
	parts := strings.SplitN(a.tf(key, args...), "\t", 2)
	if len(parts) == 1 {
		return [2]string{parts[0], ""}
	}
	return [2]string{parts[0], parts[1]}
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit %d", e.code)
	}
	return e.err.Error()
}

func usageErr(err error) error { return &exitError{code: exitUsage, err: err} }
func runtimeErr(err error) error {
	if err == nil {
		return nil
	}
	var ex *exitError
	if errors.As(err, &ex) {
		return err
	}
	return &exitError{code: exitRuntime, err: err}
}

// run executes one command line and returns the exit code.
func (a *app) run(args []string) int {
	a.lang = detectLang(args, a.getenv)
	root := a.newRoot()
	root.SetArgs(args)
	root.SetOut(a.stdout)
	root.SetErr(a.stderr)
	cmd, err := root.ExecuteC()
	if err == nil {
		return exitOK
	}
	var ex *exitError
	if !errors.As(err, &ex) {
		// cobra's own errors: unknown command, wrong number of arguments
		ex = a.cobraError(cmd, err)
	}
	if ex.err == nil {
		return ex.code
	}
	if a.inShell && a.ctx.Err() != nil { // Ctrl+C: the shell says it once
		return ex.code
	}
	fmt.Fprintf(a.stderr, "%s %v\n", a.e(cRed, a.t("error")+":"), ex.err)
	if len(ex.hints) > 0 {
		t := &table{}
		for _, h := range ex.hints {
			t.add(h[0], a.e(cCyan, h[1]))
		}
		fmt.Fprintln(a.stderr)
		t.print(a.stderr, "  ")
	} else if ex.code == exitUsage {
		fmt.Fprintln(a.stderr, a.tf("see_help", cmd.CommandPath()))
	}
	return ex.code
}

func (a *app) newRoot() *cobra.Command {
	cobra.EnableCommandSorting = false // the help lists commands in the order below
	root := &cobra.Command{
		Use:           "kubeseek",
		Short:         a.t("root_short"),
		Long:          a.t("root_long"),
		Example:       a.t("ex_root"),
		SilenceErrors: true,
		SilenceUsage:  true,
		// kubeseek alone: at a terminal the first screen (home.go), or the
		// shell (shell.go) where the cursor cannot move; else the short
		// start screen; --help has the rest. In the shell a line of flags
		// with no command gets the shell's own list instead.
		// Other words still fail as unknown commands (cobra checks the
		// root's arguments against its subcommands).
		RunE: func(c *cobra.Command, _ []string) error {
			if a.inShell {
				a.shellNoCommand()
				return nil
			}
			if !a.inShell && !a.inHome && a.interactive() && a.outTTY {
				if a.cursorScreen() && a.getenv("CI") == "" {
					return a.home()
				}
				a.shell() // wait for commands
				return nil
			}
			a.start(c.OutOrStdout())
			return nil
		},
	}
	lang := ""
	a.own(root.PersistentFlags(), basic, "lang", "", "lang_flag", &lang)
	root.SetFlagErrorFunc(a.flagError)
	root.DisableSuggestions = true // cobraError suggests, in the help language
	root.SetUsageFunc(a.usage)
	help := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) {
		if c == root && a.showBanner() {
			a.banner(c.OutOrStdout(), a.c)
		}
		help(c, args)
	})
	root.AddGroup(&cobra.Group{ID: "scan", Title: a.t("group_scan")},
		&cobra.Group{ID: "install", Title: a.t("group_install")},
		&cobra.Group{ID: "scenarios", Title: a.t("group_scenarios")},
		&cobra.Group{ID: "other", Title: a.t("group_other")})
	for _, c := range []*cobra.Command{a.scanCmd(), a.collectCmd(), a.reportCmd(), a.checksCmd(), a.assetsCmd(), a.diffCmd()} {
		c.GroupID = "scan"
		root.AddCommand(c)
	}
	for _, c := range []*cobra.Command{a.installCmd(), a.accessCmd(), a.settingsCmd(), a.dashboardCmd(), a.serveCmd(), a.mcpCmd(), a.resultsCmd(), a.uninstallCmd()} {
		c.GroupID = "install"
		root.AddCommand(c)
	}
	s := a.scenariosCmd()
	s.GroupID = "scenarios"
	root.AddCommand(s)
	v := a.versionCmd()
	v.GroupID = "other"
	doc := a.doctorCmd()
	doc.GroupID = "other"
	root.AddCommand(doc)
	// analyze (= scan DIR) and probe admission (= collect --probe-admission,
	// or its plan alone) stay for older scripts, out of the help
	root.AddCommand(v, a.analyzeCmd(), a.probeCmd(), a.debugCmd())
	// cobra's own help and completion commands, made now to localize them
	root.SetHelpCommandGroupID("other")
	root.SetCompletionCommandGroupID("other")
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, c := range root.Commands() {
		switch c.Name() {
		case "help":
			c.Short, c.GroupID = a.t("help_short"), "other"
		case "completion":
			c.Short, c.GroupID = a.t("completion_short"), "other"
		}
	}
	a.localizeHelp(root)
	return root
}

// localizeHelp defines every command's --help before cobra adds its English one.
// It also keeps the flags in declaration order: most used first, --help last.
func (a *app) localizeHelp(c *cobra.Command) {
	c.Flags().SortFlags = false
	c.PersistentFlags().SortFlags = false
	c.Flags().BoolP("help", "h", false, a.tf("help_for", c.Name()))
	for _, s := range c.Commands() {
		a.localizeHelp(s)
	}
}

const (
	tierAnnotation = "kubeseek_tier"
	argAnnotation  = "kubeseek_arg"
)

// ownArgs are the help placeholders of the kubeseek-only options, by
// message key.
var ownArgs = map[string]string{
	"lang_flag":     "ko|en",
	"f_output_scan": "DIR", "f_output_collect": "DIR", "f_scenario": "ID", "f_scenario_rep": "ID",
	"f_format_report": "text|json|html|csv|ocsf|asff", "f_aws_account": "ID", "f_aws_region": "REGION", "f_aws_product": "ARN", "f_output_file": "FILE", "f_scenarios_dir": "DIR",
	"f_format_list": "table|json", "f_new_id": "ID", "f_new_name": "NAME", "f_new_output": "FILE",
	"f_registry": "FILE", "f_helper": "ID", "f_protocol": "NAME", "f_request": "LINE",
	"f_criterion": "NAME", "f_criteria": "FILE",
	"f_image": "IMAGE", "f_kubectl_config": "FILE", "f_kubectl_context": "NAME", "f_schedule": "CRON",
	"f_group": "NAME", "f_node_selector": "KEY=VALUE",
	"f_output_plain": "FILE", "f_output_diff": "FILE", "f_checks_exceptions": "FILE", "f_aws_supplement": "FILE",
	"f_aws_cluster": "NAME", "f_aws_collect_region": "REGION", "f_aws_profile": "PROFILE", "f_aws_input_dir": "DIR",
}

func contains(s []string, x string) bool {
	for _, y := range s {
		if y == x {
			return true
		}
	}
	return false
}
