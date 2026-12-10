package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
)

// install and uninstall put KubeSeek's scheduled scan, and with --dashboard
// the dashboard server, in a cluster. kubeseek
// renders the manifests of deploy/ and hands them to kubectl, which does
// every write and the cluster's sign-in (EKS, GKE and AKS plugins
// included). scan and collect keep to GET requests: they never run kubectl.

const kubectlTool = "kubectl"

// kube runs kubectl with the user's --kubeconfig and --context.
type kube struct {
	a      *app
	path   string
	global []string
}

func (a *app) newKube(kubeconfig, context string) (*kube, error) {
	path, err := a.toolPath(kubectlTool)
	if err != nil || !exists(path) {
		return nil, withHints(runtimeErr(errors.New(a.tf("e_tool_missing", kubectlTool))),
			a.hint("h_kubectl"), a.hint("h_dry_run"))
	}
	k := &kube{a: a, path: path}
	if kubeconfig != "" {
		k.global = append(k.global, "--kubeconfig", kubeconfig)
	}
	if context != "" {
		k.global = append(k.global, "--context", context)
	}
	return k, nil
}

func (k *kube) cmd(stdin io.Reader, args ...string) *exec.Cmd {
	c := exec.CommandContext(k.a.ctx, k.path, append(append([]string{}, k.global...), args...)...)
	c.Env = append(os.Environ(), k.a.toolEnv...)
	c.Stdin = stdin
	return c
}

// out runs kubectl and returns its stdout; a failure carries its stderr.
func (k *kube) out(args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	c := k.cmd(nil, args...)
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = fmt.Sprintf("%s exited with %d", kubectlTool, ee.ExitCode())
		}
		return stdout.String(), &toolError{tool: kubectlTool, code: ee.ExitCode(), msg: msg}
	}
	return stdout.String(), err
}

// stream runs kubectl with its output on kubeseek's.
func (k *kube) stream(stdin io.Reader, args ...string) error {
	c := k.cmd(stdin, args...)
	c.Stdout, c.Stderr = k.a.stdout, k.a.stderr
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return runtimeErr(errors.New(k.a.tf("e_kubectl_failed", ee.ExitCode())))
		}
		return runtimeErr(err)
	}
	return nil
}

// line is a kubectl command line for the user to run, with the same
// --kubeconfig and --context.
func (k *kube) line(args ...string) string {
	return strings.Join(append(append([]string{kubectlTool}, k.global...), args...), " ")
}

// target is the context and API server kubectl would use.
func (k *kube) target() (string, error) {
	ctx := ""
	for i := 0; i+1 < len(k.global); i++ {
		if k.global[i] == "--context" {
			ctx = k.global[i+1]
		}
	}
	if ctx == "" {
		out, err := k.out("config", "current-context")
		if err != nil {
			return "", withHints(runtimeErr(errors.New(k.a.tf("e_no_context", err))), k.a.hint("h_context"))
		}
		ctx = strings.TrimSpace(out)
	}
	server, err := k.out("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	if err != nil {
		return "", withHints(runtimeErr(errors.New(k.a.tf("e_no_context", err))), k.a.hint("h_context"))
	}
	return fmt.Sprintf("%s (%s)", ctx, strings.TrimSpace(server)), nil
}

// permission is one `kubectl auth can-i` question of install.
type permission struct {
	verb, resource string
	namespaced     bool   // in the kubeseek namespace
	all            bool   // in every namespace
	why            string // message key, for one the plain create does not explain
}

func installPermissions(s installSpec) []permission {
	ps := []permission{
		{verb: "create", resource: "namespaces"},
		{verb: "create", resource: "serviceaccounts", namespaced: true},
		{verb: "create", resource: "clusterroles.rbac.authorization.k8s.io"},
		{verb: "create", resource: "clusterrolebindings.rbac.authorization.k8s.io"},
		{verb: "create", resource: "persistentvolumeclaims", namespaced: true},
		{verb: "create", resource: "cronjobs.batch", namespaced: true},
	}
	if s.networkPolicy {
		ps = append(ps, permission{verb: "create", resource: "networkpolicies.networking.k8s.io", namespaced: true})
	}
	if s.dashboard {
		ps = append(ps, permission{verb: "create", resource: "deployments.apps", namespaced: true},
			permission{verb: "create", resource: "services", namespaced: true})
	}
	if s.secrets {
		// Kubernetes lets no one grant a permission they do not hold
		// (or bind on the role)
		ps = append(ps, permission{verb: "list", resource: "secrets", all: true, why: "why_secrets"})
	}
	return ps
}

// missing asks kubectl auth can-i for each permission and returns the
// ones denied.
func (k *kube) missing(ps []permission) ([]string, error) {
	var out []string
	for _, p := range ps {
		args := []string{"auth", "can-i", p.verb, p.resource}
		if p.namespaced {
			args = append(args, "-n", installNamespace)
		} else if p.all {
			args = append(args, "--all-namespaces")
		}
		ans, err := k.out(args...)
		ans = strings.TrimSpace(ans)
		switch {
		case strings.HasPrefix(ans, "yes"):
			continue
		case strings.HasPrefix(ans, "no"):
			s := p.verb + " " + p.resource
			if p.why != "" {
				s += " (" + k.a.t(p.why) + ")"
			}
			out = append(out, s)
		case err != nil:
			return nil, withHints(runtimeErr(errors.New(k.a.tf("e_cluster", err))), k.a.hint("h_context"))
		default:
			return nil, runtimeErr(errors.New(k.a.tf("e_cluster", ans)))
		}
	}
	return out, nil
}

// prompter asks questions on stderr and reads the answers from stdin.
type prompter struct {
	a  *app
	in *bufio.Reader
}

func (a *app) prompter() *prompter { return &prompter{a: a, in: bufio.NewReader(a.stdin)} }

// ask returns the answer, or def for an empty one (or the end of input).
func (p *prompter) ask(q, def string) string {
	fmt.Fprint(p.a.stderr, q+" ")
	l, _ := p.in.ReadString('\n')
	if l = strings.TrimSpace(l); l == "" {
		return def
	}
	return l
}

// yes asks a yes/no question; def is the answer for Enter.
func (p *prompter) yes(q string, def bool) bool {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		ans := p.ask(q+" "+hint, map[bool]string{true: "y", false: "n"}[def])
		if p.a.ctx.Err() != nil { // Ctrl+C in the kubeseek shell: no
			fmt.Fprintln(p.a.stderr)
			return false
		}
		switch strings.ToLower(ans) {
		case "y", "yes", "예", "네", "ㅇ":
			return true
		case "n", "no", "아니요", "아니오", "ㄴ":
			return false
		}
	}
}

// interactive: kubeseek may ask (stdin and stderr are terminals).
func (a *app) interactive() bool { return a.in && a.tty }

func (a *app) installCmd() *cobra.Command {
	s := installSpec{schedule: defaultSchedule}
	var kubeconfig, context string
	var dryRun, yes, noSecrets, noDashboard bool
	c := &cobra.Command{
		Use:     "install",
		Short:   a.t("install_short"),
		Long:    a.t("install_long"),
		Example: a.t("ex_install"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			fs := c.Flags()
			s.secrets = !noSecrets
			if s.dashboard && noDashboard {
				return usageErr(errors.New(a.t("e_dashboard_both")))
			}
			if s.storageClass != "" && !validStorageClass(s.storageClass) {
				return usageErr(errors.New(a.tf("e_storage_class", s.storageClass)))
			}
			if s.image == "" {
				return withHints(usageErr(errors.New(a.t("e_no_image"))), a.hint("h_image_build"), a.hint("h_image_flag"))
			}
			if !validImage(s.image) {
				return usageErr(errors.New(a.tf("e_image", s.image)))
			}
			if !validSchedule(s.schedule) {
				return withHints(usageErr(errors.New(a.tf("e_schedule", s.schedule))), a.hint("h_schedule"))
			}
			if dryRun {
				y, err := renderManifests(s)
				if err != nil {
					return runtimeErr(err)
				}
				_, err = io.WriteString(a.stdout, y)
				return runtimeErr(err)
			}
			ask := a.interactive() && !yes
			if !ask && !yes {
				return withHints(usageErr(errors.New(a.t("e_confirm"))), a.hint("h_yes", "kubeseek install"), a.hint("h_dry_run"))
			}
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			target, err := k.target()
			if err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, a.tf("inst_target", target))
			var p *prompter
			if ask {
				p = a.prompter()
				if !fs.Changed("dashboard") && !fs.Changed("no-dashboard") {
					s.dashboard = p.yes(a.t("q_dashboard"), false)
				}
				if !fs.Changed("no-secrets") {
					s.secrets = p.yes(a.t("q_secrets"), true)
				}
				if !fs.Changed("schedule") {
					for {
						s.schedule = p.ask(a.tf("q_schedule", defaultSchedule), defaultSchedule)
						if validSchedule(s.schedule) {
							break
						}
						fmt.Fprintln(a.stderr, a.tf("e_schedule", s.schedule))
					}
				}
			}
			miss, err := k.missing(installPermissions(s))
			if err != nil {
				return err
			}
			if len(miss) > 0 {
				return withHints(runtimeErr(errors.New(a.tf("e_permissions", strings.Join(miss, ", ")))), a.hint("h_admin"))
			}
			y, err := renderManifests(s)
			if err != nil {
				return runtimeErr(err)
			}
			existing, _ := k.out("get", "cronjob", scanCronJob, "-n", installNamespace, "--ignore-not-found", "-o", "name")
			a.installPlan(s, y, strings.TrimSpace(existing) != "", k.storageNote(s))
			if ask && !p.yes(a.t("q_continue"), false) {
				fmt.Fprintln(a.stdout, a.t("cancelled"))
				return nil
			}
			err = k.stream(strings.NewReader(y), "apply", "--server-side", "--field-manager=kubeseek", "--force-conflicts", "-f", "-")
			if err != nil {
				return withHints(err, a.hint("h_dry_run"))
			}
			if s.dashboard {
				if err := a.waitDashboard(k); err != nil {
					return err
				}
			}
			a.installNext(k, s)
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "image", "", "f_image", &s.image)
	a.own(fs, basic, "yes", "y", "f_yes_install", &yes)
	a.own(fs, basic, "dry-run", "", "f_dry_run", &dryRun)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	a.own(fs, basic, "dashboard", "", "f_dashboard", &s.dashboard)
	a.own(fs, basic, "no-dashboard", "", "f_no_dashboard", &noDashboard)
	a.own(fs, advanced, "schedule", "", "f_schedule", &s.schedule)
	a.own(fs, advanced, "no-secrets", "", "f_no_secrets", &noSecrets)
	a.own(fs, advanced, "exclude-self", "", "f_install_exclude_self", &s.excludeSelf)
	a.own(fs, advanced, "storage-class", "", "f_storage_class", &s.storageClass)
	a.own(fs, advanced, "network-policy", "", "f_network_policy", &s.networkPolicy)
	return c
}

// storageNote warns, before anything is written, when the volumes may stay
// Pending: no StorageClass is chosen and the cluster has no default one
// (clusters with local volumes only), or the chosen one does not
// exist (it can still bind a PersistentVolume of that class made by hand).
// It says nothing when kubectl cannot tell.
func (k *kube) storageNote(s installSpec) string {
	if s.storageClass != "" {
		out, err := k.out("get", "storageclass", s.storageClass, "--ignore-not-found", "-o", "name")
		if err == nil && strings.TrimSpace(out) == "" {
			return k.a.tf("warn_storage_class_missing", s.storageClass)
		}
		return ""
	}
	out, err := k.out("get", "storageclass", "-o", `jsonpath={range .items[*]}{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}{"\n"}{end}`)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "true" {
			return ""
		}
	}
	return k.a.t("warn_no_default_storage")
}

// waitDashboard waits until the dashboard server is ready. When it is not,
// the usual cause is a volume left Pending, so the error names the claims
// that are.
func (a *app) waitDashboard(k *kube) error {
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, a.t("inst_wait_dashboard"))
	err := k.stream(nil, "-n", installNamespace, "rollout", "status", "deployment/"+dashboardDeployment, "--timeout=5m")
	if err == nil {
		return nil
	}
	var hints [][2]string
	out, _ := k.out("-n", installNamespace, "get", "pvc", "-o", `jsonpath={range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}`)
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "Pending" {
			hints = append(hints, a.hint("h_pvc_pending", f[0], k.line("-n", installNamespace, "describe", "pvc", f[0])))
		}
	}
	if len(hints) > 0 {
		hints = append(hints, a.hint("h_storage_class"))
	}
	hints = append(hints, a.hint("h_dashboard_pods", k.line("-n", installNamespace, "get", "pods", "-l", "app.kubernetes.io/component=dashboard")))
	return withHints(runtimeErr(errors.New(a.t("e_dashboard_not_ready"))), hints...)
}

// installPlan shows what install will create or update and the
// permissions it grants.
func (a *app) installPlan(s installSpec, y string, existing bool, storage string) {
	w := a.stdout
	fmt.Fprintln(w, a.tf("inst_image", s.image))
	fmt.Fprintln(w, a.tf("inst_schedule", s.schedule))
	fmt.Fprintln(w, a.t(map[bool]string{true: "inst_dashboard_on", false: "inst_dashboard_off"}[s.dashboard]))
	if s.excludeSelf {
		fmt.Fprintln(w, a.t("inst_exclude_self"))
	}
	if s.storageClass != "" {
		fmt.Fprintln(w, a.tf("inst_storage_class", s.storageClass))
	}
	fmt.Fprintln(w)
	if existing {
		fmt.Fprintln(w, a.t("inst_update"))
	}
	fmt.Fprintln(w, a.t("inst_resources"))
	t := &table{}
	for _, r := range resources(y) {
		name := r.name
		if r.namespace != "" {
			name = r.namespace + "/" + r.name
		}
		t.add(r.kind, name)
	}
	t.print(w, "  ")
	fmt.Fprintln(w)
	fmt.Fprintln(w, a.t("inst_grants"))
	fmt.Fprintln(w, "  - "+a.t("grant_read"))
	if s.secrets {
		fmt.Fprintln(w, "  - "+a.c(cYellow, a.t("grant_secrets")))
	} else {
		fmt.Fprintln(w, "  - "+a.c(cYellow, a.t("grant_no_secrets")))
	}
	if s.dashboard {
		fmt.Fprintln(w, "  - "+a.t("grant_dashboard"))
	}
	fmt.Fprintln(w)
	if storage != "" {
		fmt.Fprintln(w, a.c(cYellow, storage))
		fmt.Fprintln(w)
	}
}

// installNext tells how to run the first scan now and where the results are.
func (a *app) installNext(k *kube, s installSpec) {
	job := "kubeseek-scan-" + a.now().UTC().Format("200601021504")
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, a.c(cGreen, a.t("inst_done")))
	fmt.Fprintln(a.stdout, a.t("next_steps"))
	t := &table{}
	t.add(a.t("next_first"), a.c(cCyan, k.line("-n", installNamespace, "create", "job", "--from=cronjob/"+scanCronJob, job)))
	t.add(a.t("next_logs"), a.c(cCyan, k.line("-n", installNamespace, "logs", "-f", "job/"+job)))
	t.add(a.t("next_results"), a.c(cCyan, strings.Join(append([]string{"kubeseek", "results", "pull"}, k.global...), " ")))
	if s.dashboard {
		t.add(a.t("next_dashboard"), a.c(cCyan, strings.Join(append([]string{"kubeseek", "dashboard"}, k.global...), " ")))
	}
	t.add(a.t("next_remove"), a.c(cCyan, "kubeseek uninstall"))
	t.print(a.stdout, "  ")
}

// uninstallTargets are what uninstall deletes; the volumes (scan results,
// server data) and the namespace holding them stay unless --delete-results.
var uninstallTargets = []string{
	"deployment/" + dashboardDeployment, "service/" + dashboardService,
	"cronjob/" + scanCronJob, "job/kubeseek-scan", "pod/kubeseek-results-reader",
	"networkpolicy/kubeseek-api-only",
	"clusterrolebinding/kubeseek-secrets-list", "clusterrole/kubeseek-secrets-list",
	"clusterrolebinding/kubeseek-read", "clusterrole/kubeseek-read",
	"serviceaccount/kubeseek",
}

func (a *app) uninstallCmd() *cobra.Command {
	var kubeconfig, context string
	var yes, results bool
	c := &cobra.Command{
		Use:     "uninstall",
		Short:   a.t("uninstall_short"),
		Long:    a.t("uninstall_long"),
		Example: a.t("ex_uninstall"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ask := a.interactive() && !yes
			if !ask && !yes {
				return withHints(usageErr(errors.New(a.t("e_confirm"))), a.hint("h_yes", "kubeseek uninstall"))
			}
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			target, err := k.target()
			if err != nil {
				return err
			}
			targets := append([]string{}, uninstallTargets...)
			if results {
				targets = append(targets, "namespace/"+installNamespace)
			}
			fmt.Fprintln(a.stdout, a.tf("inst_target", target))
			fmt.Fprintln(a.stdout, a.t("uninst_delete"))
			for _, t := range targets {
				fmt.Fprintln(a.stdout, "  "+t)
			}
			if results {
				fmt.Fprintln(a.stdout, a.c(cYellow, a.t("uninst_results_gone")))
			} else {
				fmt.Fprintln(a.stdout, a.t("uninst_results_kept"))
			}
			fmt.Fprintln(a.stdout)
			if ask && !a.prompter().yes(a.t("q_continue"), false) {
				fmt.Fprintln(a.stdout, a.t("cancelled"))
				return nil
			}
			args := append([]string{"-n", installNamespace, "delete", "--ignore-not-found"}, targets...)
			if err := k.stream(nil, args...); err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, a.c(cGreen, a.t("uninst_done")))
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "yes", "y", "f_yes_uninstall", &yes)
	a.own(fs, basic, "delete-results", "", "f_delete_results", &results)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	return c
}
