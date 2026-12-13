package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// scenariosCmd is `scenarios [ID]`: the list, or one scenario. The former
// subcommands list, show ID and new stay, hidden (new is for scenario
// authors).
func (a *app) scenariosCmd() *cobra.Command {
	var dirs []string
	format := "table"
	run := func(id string) error {
		switch format {
		case "json", "table":
		default:
			return withHints(usageErr(errors.New(a.tf("e_format", format))), a.hint("h_values", "table, json"))
		}
		if id == "" {
			return a.listScenarios(dirs, format)
		}
		return a.showScenario(id, dirs, format)
	}
	c := &cobra.Command{
		Use:     "scenarios [ID]",
		Short:   a.t("scenarios_short"),
		Long:    a.t("scenarios_long"),
		Example: a.t("ex_scenarios"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return run("")
			}
			return run(args[0])
		},
	}
	a.own(c.Flags(), basic, "format", "", "f_format_list", &format)
	a.own(c.Flags(), advanced, "scenarios-dir", "", "f_scenarios_dir", dirsVar{&dirs})

	list := &cobra.Command{
		Use:    "list",
		Short:  a.t("list_short"),
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE:   func(c *cobra.Command, args []string) error { return run("") },
	}
	show := &cobra.Command{
		Use:    "show ID",
		Short:  a.t("show_short"),
		Args:   cobra.ExactArgs(1),
		Hidden: true,
		RunE:   func(c *cobra.Command, args []string) error { return run(args[0]) },
	}
	for _, s := range []*cobra.Command{list, show} {
		a.own(s.Flags(), basic, "format", "", "f_format_list", &format)
		a.own(s.Flags(), advanced, "scenarios-dir", "", "f_scenarios_dir", dirsVar{&dirs})
	}

	id, name, out := "KubeSeek-900", "New scenario", ""
	newCmd := &cobra.Command{
		Use:    "new",
		Short:  a.t("new_short"),
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE: func(c *cobra.Command, args []string) error {
			args = []string{"template", "--id", id, "--name", name}
			if out != "" {
				args = append(args, "--out", out)
			}
			return toolFailed(a.runTool(&toolRun{tool: engineTool, args: args, stdout: a.stdout}), engineRun)
		},
	}
	a.own(newCmd.Flags(), basic, "id", "", "f_new_id", &id)
	a.own(newCmd.Flags(), basic, "name", "", "f_new_name", &name)
	a.own(newCmd.Flags(), basic, "output", "o", "f_new_output", &out)

	c.AddCommand(list, show, newCmd)
	return c
}

func (a *app) listScenarios(dirs []string, format string) error {
	cat, err := a.catalog(dirs)
	if err != nil {
		return err
	}
	if format == "json" {
		_, err := a.stdout.Write(cat.raw)
		return runtimeErr(err)
	}
	// the paths scan evaluates: of a built-in scenario those of the default
	// selection (the others are variants it leaves out), of a user
	// scenario every path
	byRef := map[string]int{}
	for _, k := range cat.DefaultSelection.Keys {
		byRef[k.Ref]++
	}
	for _, k := range cat.CloudSelection.Keys {
		byRef[k.Ref]++
	}
	t := &table{right: map[int]bool{1: true}}
	t.add(a.t("col_id"), a.t("col_paths"), a.t("col_name"))
	paths := 0
	for _, d := range cat.Definitions {
		id := d.ID
		if d.Namespace != "builtin" {
			id += " (" + d.Namespace + ")"
			byRef[d.Ref] = len(d.PathIDs)
		}
		paths += byRef[d.Ref]
		t.add(id, fmt.Sprint(byRef[d.Ref]), d.Name)
	}
	t.print(a.stdout, "")
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, a.tf("list_total", len(cat.Definitions), paths))
	fmt.Fprintln(a.stdout, a.t("list_hint"))
	for _, dg := range cat.Registration {
		fmt.Fprintf(a.stderr, "%s: %s: %s (%s)\n", a.t("error"), dg.File, dg.Reason, dg.Status)
	}
	return nil
}

func (a *app) showScenario(id string, dirs []string, format string) error {
	out, err := a.engine(append([]string{"show", "--id", id}, scenarioArgs(dirs)...)...)
	var te *toolError
	if errors.As(err, &te) && strings.HasPrefix(te.msg, "scenario_not_found") {
		return withHints(usageErr(errors.New(a.tf("e_unknown_scen", id))), a.hint("h_list"))
	}
	if err != nil {
		return toolFailed(err, engineRun)
	}
	if format == "json" {
		_, err := a.stdout.Write(out)
		return runtimeErr(err)
	}
	var d definitionDoc
	if err := json.Unmarshal(out, &d); err != nil {
		return runtimeErr(fmt.Errorf("%s show: %v", engineTool, err))
	}
	a.showDefinition(&d)
	return nil
}

// definitionDoc is what `scenario-engine show` prints.
type definitionDoc struct {
	Ref      string `json:"definition_ref"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	File     string `json:"file"`
	Overview string `json:"overview"`
	Start    string `json:"start"`
	Paths    []struct {
		ID    string `json:"id"`
		Steps []struct {
			Name string `json:"name"`
		} `json:"steps"`
		Default      bool `json:"default_selected"`
		CloudDefault bool `json:"cloud_default"`
	} `json:"paths"`
}

func (a *app) showDefinition(d *definitionDoc) {
	w := a.stdout
	fmt.Fprintf(w, "%s  %s\n", d.ID, d.Name)
	if d.Overview != "" {
		fmt.Fprintf(w, "\n  %s\n", strings.Join(strings.Fields(d.Overview), " "))
	}
	fmt.Fprintln(w)
	head := &table{}
	head.add(a.t("show_ref"), d.Ref)
	head.add(a.t("show_file"), d.File)
	head.print(w, "  ")
	if d.Start != "" {
		fmt.Fprintf(w, "\n%s\n", a.t("show_start"))
		for _, part := range strings.Split(strings.Join(strings.Fields(d.Start), " "), " / ") {
			fmt.Fprintf(w, "  - %s\n", part)
		}
	}
	// only the paths scan evaluates (as in the list): a built-in
	// scenario's default selection, every path of a user scenario
	builtin := strings.HasPrefix(d.Ref, "builtin:")
	paths := &table{}
	n := 0
	for _, p := range d.Paths {
		if builtin && !p.Default && !p.CloudDefault {
			continue
		}
		var names []string
		for _, s := range p.Steps {
			names = append(names, s.Name)
		}
		paths.add(p.ID, strings.Join(names, " → "))
		n++
	}
	fmt.Fprintf(w, "\n%s\n", a.tf("show_paths", n))
	paths.print(w, "  ")
}

func (a *app) probeCmd() *cobra.Command {
	c := &cobra.Command{Use: "probe", Short: a.t("probe_short"), RunE: groupRun, Hidden: true}
	adm := &cobra.Command{
		Use:   "admission DIR",
		Short: a.t("admission_short"),
		Long:  a.t("admission_long"),
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			fs := c.Flags()
			if d, err := time.ParseDuration(value(fs, "request-timeout")); err != nil || d <= 0 {
				return usageErr(errors.New("--request-timeout must be a positive duration"))
			}
			dir := args[0]
			snap := filepath.Join(dir, snapshotFile)
			if !exists(snap) {
				return withHints(runtimeErr(errors.New(a.tf("e_no_snapshot", dir))), a.hint("h_collect", dir))
			}
			targs := []string{"probe-admission", "--snapshot", snap}
			if s := filepath.Join(dir, supplementFile); exists(s) {
				targs = append(targs, "--supplement", s)
			}
			execute, _ := fs.GetBool("execute")
			out := filepath.Join(dir, probesFile)
			if execute {
				targs = append(targs, "--out", out)
			}
			targs = append(targs, toolArgs(fs, engineProbe)...)
			if err := a.runTool(&toolRun{tool: engineTool, args: targs, stdout: a.stdout}); err != nil {
				return toolFailed(err, engineProbe)
			}
			if execute {
				fmt.Fprintln(a.stdout, a.tf("wrote", out))
			}
			return nil
		},
	}
	a.addOptions(adm.Flags(), engineProbe)
	c.AddCommand(adm)
	return c
}
func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: a.t("version_short"),
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			rev := ""
			if bi, ok := debug.ReadBuildInfo(); ok {
				for _, s := range bi.Settings {
					if s.Key == "vcs.revision" && len(s.Value) >= 7 {
						rev = " " + s.Value[:7]
					}
				}
			}
			if a.showBanner() {
				a.banner(a.stdout, a.c)
			}
			fmt.Fprintf(a.stdout, "kubeseek %s%s (%s %s/%s)\n", version, rev, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}

func (a *app) debugCmd() *cobra.Command {
	c := &cobra.Command{Use: "debug", Short: a.t("debug_short"), Hidden: true, RunE: groupRun}
	var reg, helper, protocol, req string
	np := &cobra.Command{
		Use:  "native-probe",
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			args = []string{"native-probe", "--registry", reg, "--helper", helper, "--protocol", protocol, "--request", req}
			return toolFailed(a.runTool(&toolRun{tool: engineTool, args: args, stdout: a.stdout}), engineRun)
		},
	}
	fs := np.Flags()
	a.own(fs, basic, "registry", "", "f_registry", &reg)
	a.own(fs, basic, "helper", "", "f_helper", &helper)
	a.own(fs, basic, "protocol", "", "f_protocol", &protocol)
	a.own(fs, basic, "request", "", "f_request", &req)
	c.AddCommand(np)
	return c
}
