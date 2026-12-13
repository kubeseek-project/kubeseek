package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

// kubeseek imports no engine or collector package (the monorepo's cli
// module may import contracts only): it runs scenario-engine and
// kubeseek-collector as processes and passes its options on under their
// names. The option tables here hold the kubeseek name, the help text and
// the name of the flag of the command it is passed to. Only options the
// user set are passed, so the commands' own defaults apply; the defaults
// shown in help repeat them. An option marked own has a kubeseek default
// instead, which is always passed.

type tier int

const (
	basic    tier = iota // help, first screen
	advanced             // help, "Advanced flags"
	hidden               // accepted, not shown
)

// option is one flag passed to a tool.
type option struct {
	name, short string
	spec        string // the tool's flag name
	tier        tier
	arg         string // help placeholder
	key         string // message key of the help text
	kind        string // string, int, bool or list
	def         string // the default, shown in help
	own         bool   // def is kubeseek's own default, passed even when unset
	zero        string // passed for a zero duration (kubeseek's "no limit")
}

// noLimit is the evaluation timeout kubeseek passes for --timeout 0:
// scenario-engine takes only a positive one, so a hundred years.
const noLimit = "876000h"

// engineRun are the options of `scenario-engine run` that kubeseek offers.
// The inputs and --out come from the results directory. The evaluation has
// no time limit unless one is given: scenario-engine's default 30s does not
// cover a whole cluster (tested clusters took 1m30s to over 20 minutes), and how
// long a cluster takes is not known before.
var engineRun = []option{
	{name: "timeout", spec: "timeout", tier: basic, arg: "DURATION", key: "f_timeout", kind: "string", def: "0", own: true, zero: noLimit},
	{name: "scenarios-dir", spec: "scenarios", tier: advanced, arg: "DIR", key: "f_scenarios_dir", kind: "list"},
	{name: "cloud-paths", spec: "cloud-paths", tier: advanced, arg: "auto|on|off", key: "f_cloud_paths", kind: "string", def: "auto"},
	// engine tuning and measurement: accepted, not shown in help
	{name: "models", spec: "models", tier: hidden, arg: "MODELS", key: "f_models", kind: "string", def: "AUTO"},
	{name: "selection", spec: "selection", tier: hidden, arg: "FILE", key: "f_selection", kind: "string"},
	{name: "detail", spec: "report-format", tier: hidden, arg: "findings|full", key: "f_detail", kind: "string", def: "findings"},
	{name: "workers", spec: "workers", tier: hidden, arg: "N", key: "f_workers", kind: "int", def: "0"},
	{name: "max-candidates", spec: "max-candidates", tier: hidden, arg: "N", key: "f_max_candidates", kind: "int", def: "256"},
	{name: "input-limit-scale", spec: "input-limit-scale", tier: hidden, arg: "N", key: "f_input_limit_scale", kind: "int", def: "1"},
	{name: "controller-catalog", spec: "controller-catalog", tier: hidden, arg: "FILE", key: "f_controller_catalog", kind: "string"},
	{name: "native-registry", spec: "native-registry", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v133", spec: "native-v133", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v134", spec: "native-v134", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v136", spec: "native-v136", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v133-sha256", spec: "native-v133-sha256", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v134-sha256", spec: "native-v134-sha256", tier: hidden, key: "f_native", kind: "string"},
	{name: "native-v136-sha256", spec: "native-v136-sha256", tier: hidden, key: "f_native", kind: "string"},
}

// collectorCollect are the options of `kubeseek-collector collect`; the
// first two (and --allow-insecure-tls) also go to `target`.
var collectorCollect = []option{
	{name: "kubeconfig", spec: "kubeconfig", tier: basic, arg: "FILE", key: "f_kubeconfig", kind: "string"},
	{name: "context", spec: "context", tier: basic, arg: "NAME", key: "f_context", kind: "string"},
	{name: "request-timeout", spec: "timeout", tier: advanced, arg: "DURATION", key: "f_request_timeout", kind: "string", def: "60s"},
	{name: "page-size", spec: "page-size", tier: advanced, arg: "N", key: "f_page_size", kind: "int", def: "500"},
	{name: "allow-insecure-tls", spec: "allow-insecure-tls", tier: advanced, key: "f_allow_insecure", kind: "bool"},
	{name: "exclude-self", spec: "exclude-self", tier: advanced, key: "f_exclude_self", kind: "bool"},
}

// engineProbe are the options of `scenario-engine probe-admission`.
var engineProbe = []option{
	{name: "execute", spec: "execute", tier: basic, key: "f_execute", kind: "bool"},
	{name: "kubeconfig", spec: "kubeconfig", tier: basic, arg: "FILE", key: "f_kubeconfig", kind: "string"},
	{name: "context", spec: "context", tier: basic, arg: "NAME", key: "f_context", kind: "string"},
	{name: "namespace", short: "n", spec: "namespace", tier: advanced, arg: "NAMESPACE", key: "f_namespace", kind: "list"},
	{name: "user", spec: "user", tier: advanced, arg: "USER", key: "f_user", kind: "list"},
	{name: "serviceaccounts", spec: "serviceaccounts", tier: advanced, key: "f_serviceaccounts", kind: "bool"},
	{name: "self-user", spec: "self-user", tier: advanced, arg: "USER", key: "f_self_user", kind: "string"},
	{name: "max-probes", spec: "max-probes", tier: advanced, arg: "N", key: "f_max_probes", kind: "int", def: "2000"},
	{name: "request-timeout", spec: "timeout", tier: advanced, arg: "DURATION", key: "f_request_timeout", kind: "string", def: "10s"},
}

// addOptions declares the options on fs.
func (a *app) addOptions(fs *pflag.FlagSet, opts []option) {
	for _, o := range opts {
		help := a.t(o.key)
		var f *pflag.Flag
		switch o.kind {
		case "int":
			n, _ := strconv.Atoi(o.def)
			fs.IntP(o.name, o.short, n, help)
		case "bool":
			fs.BoolP(o.name, o.short, false, help)
		case "list":
			fs.StringArrayP(o.name, o.short, nil, help)
		default:
			fs.StringP(o.name, o.short, o.def, help)
		}
		f = fs.Lookup(o.name)
		a.annotate(f, o.tier, o.arg)
	}
}

// own declares a kubeseek-only option: its value is bound to p.
func (a *app) own(fs *pflag.FlagSet, t tier, name, short, key string, p any) {
	help := a.t(key)
	switch v := p.(type) {
	case *string:
		fs.StringVarP(v, name, short, *v, help)
	case *bool:
		fs.BoolVarP(v, name, short, *v, help)
	case *int:
		fs.IntVarP(v, name, short, *v, help)
	case *[]string:
		fs.StringSliceVarP(v, name, short, nil, help) // ids: repeatable and comma-separated
	case dirsVar:
		fs.StringArrayVarP(v.p, name, short, nil, help) // paths: repeatable, never split
	default:
		panic(fmt.Sprintf("own: %T", p))
	}
	a.annotate(fs.Lookup(name), t, ownArgs[key])
}

// dirsVar binds a repeatable path option (no comma splitting).
type dirsVar struct{ p *[]string }

func (a *app) annotate(f *pflag.Flag, t tier, arg string) {
	f.Annotations = map[string][]string{}
	if arg != "" {
		f.Annotations[argAnnotation] = []string{arg}
	}
	switch t {
	case advanced:
		f.Annotations[tierAnnotation] = []string{"advanced"}
	case hidden:
		f.Hidden = true
	}
}

// toolArgs are the tool flags of the options the user set (and of those
// with a kubeseek default), in table order.
func toolArgs(fs *pflag.FlagSet, opts []option, only ...string) []string {
	var out []string
	for _, o := range opts {
		if len(only) > 0 && !contains(only, o.name) {
			continue
		}
		f := fs.Lookup(o.name)
		if f == nil || !f.Changed && !o.own {
			continue
		}
		switch o.kind {
		case "list":
			vs, _ := fs.GetStringArray(o.name)
			for _, v := range vs {
				out = append(out, "--"+o.spec, v)
			}
		case "bool":
			out = append(out, "--"+o.spec+"="+f.Value.String())
		default:
			v := f.Value.String()
			if d, err := time.ParseDuration(v); o.zero != "" && err == nil && d == 0 {
				v = o.zero
			}
			out = append(out, "--"+o.spec, v)
		}
	}
	return out
}

// value is an option's value as kubeseek sees it (the default when unset).
func value(fs *pflag.FlagSet, name string) string {
	if f := fs.Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

func list(fs *pflag.FlagSet, name string) []string {
	vs, _ := fs.GetStringArray(name)
	return vs
}

// checkRun refuses bad values of the run options before anything is
// collected. scenario-engine checks them again; these repeat its rules
// for an early, localized error.
func checkRun(fs *pflag.FlagSet) error {
	n := func(name string) int { v, _ := fs.GetInt(name); return v }
	if d, err := time.ParseDuration(value(fs, "timeout")); err != nil || d < 0 {
		return errors.New("--timeout must be 0 (no limit) or a positive duration")
	}
	switch value(fs, "detail") {
	case "findings", "full":
	default:
		return fmt.Errorf("unsupported --detail %q", value(fs, "detail"))
	}
	switch n("workers") {
	case 0, 1, 2, 4:
	default:
		return errors.New("--workers must be 0 (auto), 1, 2 or 4")
	}
	if m := n("max-candidates"); m < 0 || m > 10000 {
		return errors.New("--max-candidates must be within 1..10000 (0 selects the default 256)")
	}
	switch strings.ToLower(strings.TrimSpace(value(fs, "cloud-paths"))) {
	case "", "auto", "on", "off":
	default:
		return fmt.Errorf("unsupported --cloud-paths %q (use auto, on or off)", value(fs, "cloud-paths"))
	}
	if s := n("input-limit-scale"); s < 1 || s > 64 {
		return errors.New("--input-limit-scale must be within 1..64")
	}
	return nil
}

// moreTime is the --timeout to suggest after timeout ran out: twice as
// long, at least 10m, written as a person would ("10m", "1h30m").
func moreTime(timeout string) string {
	d, _ := time.ParseDuration(timeout)
	if d *= 2; d < 10*time.Minute {
		d = 10 * time.Minute
	}
	d = d.Round(time.Minute)
	s := d.String() // 10m0s, 1h30m0s
	s = strings.TrimSuffix(s, "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// checkCollect refuses bad values of the collection options.
func checkCollect(fs *pflag.FlagSet) error {
	if p, _ := fs.GetInt("page-size"); p < 1 || p > 5000 {
		return errors.New("--page-size must be within 1..5000")
	}
	if d, err := time.ParseDuration(value(fs, "request-timeout")); err != nil || d < time.Second {
		return errors.New("--request-timeout must be at least 1s")
	}
	return nil
}

// kubeseekNames renames a tool's flag names in its message to the kubeseek
// names.
func kubeseekNames(msg string, opts []option) string {
	for _, o := range opts {
		if o.spec == o.name {
			continue
		}
		for _, sep := range []string{" ", "\"", ":", ","} {
			msg = strings.ReplaceAll(msg, "--"+o.spec+sep, "--"+o.name+sep)
		}
		if strings.HasSuffix(msg, "--"+o.spec) {
			msg = strings.TrimSuffix(msg, "--"+o.spec) + "--" + o.name
		}
	}
	return msg
}
