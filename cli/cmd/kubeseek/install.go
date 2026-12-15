package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

// install and uninstall put KubeSeek's scheduled scan, and with --dashboard
// the dashboard server, in a cluster. kubeseek
// renders the manifests of deploy/ and hands them to kubectl, which does
// every write and the cluster's sign-in (EKS, GKE and AKS plugins
// included). scan and collect keep to GET requests: they never run kubectl.

const kubectlTool = "kubectl"

func init() {
	for k, v := range installAskMessages {
		messages[k] = v
	}
}

// installAskMessages: the first questions of install at a terminal, when
// neither --image nor --agentless says how to install.
var installAskMessages = map[string][2]string{
	"q_mode":          {"How to install?", "어떻게 설치할까요?"},
	"mode_incluster":  {"1) In-cluster: a CronJob runs scheduled scans with the scanner image you built (the dashboard is optional)", "1) 인클러스터: 직접 빌드한 스캐너 이미지로 CronJob이 정기 스캔합니다(대시보드도 고를 수 있음)"},
	"mode_agentless":  {"2) Agentless: only read-only access for scans from outside (nothing runs in the cluster)", "2) 에이전트리스: 밖에서 스캔할 읽기 전용 권한만 설치합니다(클러스터에서 도는 것 없음)"},
	"q_mode_pick":     {"Number [1]:", "번호 [1]:"},
	"e_mode_pick":     {"Answer 1 or 2.", "1이나 2로 답하세요."},
	"image_none":      {"KubeSeek publishes no image: build it and push it to a registry the cluster can pull from.", "KubeSeek은 이미지를 배포하지 않습니다. 직접 빌드해서 클러스터가 받을 수 있는 레지스트리에 올리세요."},
	"image_push":      {"Push:\tdocker push REGISTRY/kubeseek:TAG", "올리기:\tdocker push REGISTRY/kubeseek:TAG"},
	"h_dry_incluster": {"YAML only (1, in-cluster):\tkubeseek install --image IMAGE --dry-run", "YAML만 받기(1, 클러스터 안):\tkubeseek install --image IMAGE --dry-run"},
	"h_dry_agentless": {"YAML only (2, agentless):\tkubeseek install --agentless --dry-run", "YAML만 받기(2, 에이전트리스):\tkubeseek install --agentless --dry-run"},
	"q_image":         {"Scanner image (e.g. registry.example.com/kubeseek:1.0):", "스캐너 이미지 주소(예: registry.example.com/kubeseek:1.0):"},
}

// askHow asks how to install, then the image for an install in the
// cluster. ok is false when the questions were stopped (Ctrl+C, the end
// of input).
func (a *app) askHow(p *prompter, s *installSpec, mode bool) (ok bool) {
	if mode {
		fmt.Fprintln(a.stderr, a.t("q_mode"))
		fmt.Fprintln(a.stderr, "  "+a.t("mode_incluster"))
		fmt.Fprintln(a.stderr, "  "+a.t("mode_agentless"))
		for {
			ans, ok := p.line(a.t("q_mode_pick"), "1")
			if !ok {
				return false
			}
			if ans == "1" || ans == "2" {
				s.agentless = ans == "2"
				break
			}
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("e_mode_pick")))
		}
		if s.agentless {
			return true
		}
		fmt.Fprintln(a.stderr)
	}
	fmt.Fprintln(a.stderr, a.t("image_none"))
	t := &table{}
	for _, key := range []string{"h_image_build", "image_push"} {
		h := a.hint(key)
		t.add(h[0], a.e(cCyan, h[1]))
	}
	t.print(a.stderr, "  ")
	for {
		v, ok := p.line(a.t("q_image"), "")
		if !ok {
			return false
		}
		if validImage(v) {
			s.image = v
			return true
		}
		if v != "" {
			fmt.Fprintln(a.stderr, a.e(cYellow, a.tf("e_image", v)))
		}
	}
}

// kube runs kubectl with the user's --kubeconfig and --context.
type kube struct {
	a      *app
	path   string
	global []string
}

func (a *app) newKube(kubeconfig, context string) (*kube, error) {
	if err := a.haveKubectl(a.hint("h_dry_run")); err != nil {
		return nil, err
	}
	path, _ := a.toolPath(kubectlTool)
	k := &kube{a: a, path: path}
	if kubeconfig != "" {
		k.global = append(k.global, "--kubeconfig", kubeconfig)
	}
	if context != "" {
		k.global = append(k.global, "--context", context)
	}
	return k, nil
}

// haveKubectl: kubectl is found, else its error: how to get it, then
// hints (what works without it).
func (a *app) haveKubectl(hints ...[2]string) error {
	if path, err := a.toolPath(kubectlTool); err == nil && exists(path) {
		return nil
	}
	return withHints(runtimeErr(errors.New(a.tf("e_tool_missing", kubectlTool))), append(a.kubectlHints(runtime.GOOS, runtime.GOARCH), hints...)...)
}

// kubectlHints are how to get kubectl on this computer: the command of
// its OS (shown, never run), the version note, then the other ways. The
// cluster version is not looked up: that would take a connection of its
// own, and kubectl is what connects.
func (a *app) kubectlHints(goos, goarch string) [][2]string {
	switch goos {
	case "windows":
		return [][2]string{a.hint("h_kubectl_windows"), a.hint("h_kubectl_skew_pkg"), a.hint("h_kubectl_more")}
	case "darwin":
		return [][2]string{a.hint("h_kubectl_darwin"), a.hint("h_kubectl_skew_pkg"), a.hint("h_kubectl_more")}
	case "linux":
		return [][2]string{a.hint("h_kubectl_linux", goarch), a.hint("h_kubectl_skew_linux"), a.hint("h_kubectl_more")}
	}
	return [][2]string{a.hint("h_kubectl")}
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
	sub            string // a subresource (token)
	namespaced     bool   // in the kubeseek namespace
	all            bool   // in every namespace
	why            string // message key, for one the plain create does not explain
}

func installPermissions(s installSpec) []permission {
	if s.agentless {
		ps := []permission{
			{verb: "create", resource: "namespaces"},
			{verb: "create", resource: "serviceaccounts", namespaced: true},
			{verb: "create", resource: "clusterroles.rbac.authorization.k8s.io"},
			{verb: "create", resource: "clusterrolebindings.rbac.authorization.k8s.io"},
		}
		if s.secrets {
			ps = append(ps, permission{verb: "list", resource: "secrets", all: true, why: "why_secrets"})
		}
		return ps
	}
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
		if p.sub != "" {
			args = append(args, "--subresource="+p.sub)
		}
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

// line asks for one line: def for an empty one; ok is false at the end
// of input or on Ctrl+C.
func (p *prompter) line(q, def string) (string, bool) {
	fmt.Fprint(p.a.stderr, q+" ")
	l, err := p.in.ReadString('\n')
	if p.a.ctx.Err() != nil || (err != nil && strings.TrimSpace(l) == "") {
		fmt.Fprintln(p.a.stderr)
		return "", false
	}
	if l = strings.TrimSpace(l); l == "" {
		return def, true
	}
	return l, true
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
		if v, ok := yesNo(ans); ok {
			return v
		}
	}
}

// must asks a yes/no question with no default: Enter asks again. ok is
// false at the end of input or on Ctrl+C, where nothing was answered.
func (p *prompter) must(q string) (v, ok bool) {
	for {
		fmt.Fprint(p.a.stderr, q+" [y/n] ")
		l, err := p.in.ReadString('\n')
		if p.a.ctx.Err() != nil {
			fmt.Fprintln(p.a.stderr)
			return false, false
		}
		if v, ok := yesNo(strings.TrimSpace(l)); ok {
			return v, true
		}
		if err != nil {
			fmt.Fprintln(p.a.stderr)
			return false, false
		}
	}
}

func yesNo(ans string) (v, ok bool) {
	switch strings.ToLower(ans) {
	case "y", "yes", "예", "네", "ㅇ":
		return true, true
	case "n", "no", "아니요", "아니오", "ㄴ":
		return false, true
	}
	return false, false
}

// interactive: kubeseek may ask (stdin and stderr are terminals).
func (a *app) interactive() bool { return a.in && a.tty }

func (a *app) installCmd() *cobra.Command {
	s := installSpec{schedule: defaultSchedule, group: defaultGroup}
	var kubeconfig, context string
	var dryRun, yes, secrets, noSecrets, noDashboard, scanNow bool
	var nodeSelectors []string
	var af accessFlags
	c := &cobra.Command{
		Use:     "install",
		Short:   a.t("install_short"),
		Long:    a.t("install_long"),
		Example: a.t("ex_install"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			fs := c.Flags()
			af.read(c)
			// The Secret list has no default: without --secrets or
			// --no-secrets it is asked, --yes or not (a terminal is needed).
			if fs.Changed("secrets") && fs.Changed("no-secrets") {
				return usageErr(errors.New(a.t("e_secrets_both")))
			}
			chosen := fs.Changed("secrets") || fs.Changed("no-secrets")
			s.secrets = !noSecrets
			if fs.Changed("secrets") {
				s.secrets = secrets
			}
			// at a terminal, how to install and the image are asked when
			// the flags do not say (one prompter: answers typed ahead stay)
			var p *prompter
			if !s.agentless && s.image == "" && !dryRun && !yes && a.interactive() && !fs.Changed("group") {
				inCluster := false
				for _, name := range []string{"dashboard", "no-dashboard", "schedule", "storage-class", "network-policy", "exclude-self", "node-selector", "scan-now"} {
					inCluster = inCluster || fs.Changed(name)
				}
				// without kubectl nothing can be installed: say so before asking
				if err := a.haveKubectl(a.hint("h_dry_incluster"), a.hint("h_dry_agentless")); err != nil {
					return err
				}
				p = a.prompter()
				if !a.askHow(p, &s, !inCluster) {
					fmt.Fprintln(a.stdout, a.t("cancelled"))
					return nil
				}
			}
			if s.agentless {
				for _, name := range []string{"image", "dashboard", "no-dashboard", "schedule", "storage-class", "network-policy", "exclude-self", "node-selector", "scan-now"} {
					if fs.Changed(name) {
						return usageErr(errors.New(a.tf("e_agentless_flag", "--"+name)))
					}
				}
				if ok, prefix := validGroup(s.group); !ok {
					if prefix != "" {
						return usageErr(errors.New(a.tf("e_group_reserved", s.group, prefix)))
					}
					return usageErr(errors.New(a.tf("e_group", s.group)))
				}
			} else {
				if fs.Changed("group") {
					return usageErr(errors.New(a.t("e_group_needs_agentless")))
				}
				if n := af.any(); n != "" {
					return usageErr(errors.New(a.tf("e_access_needs_agentless", n)))
				}
				if s.dashboard && noDashboard {
					return usageErr(errors.New(a.t("e_dashboard_both")))
				}
				if s.storageClass != "" && !validStorageClass(s.storageClass) {
					return usageErr(errors.New(a.tf("e_storage_class", s.storageClass)))
				}
				if ns, bad, ok := parseNodeSelectors(nodeSelectors); !ok {
					return usageErr(errors.New(a.tf("e_node_selector", bad)))
				} else {
					s.nodeSelector = ns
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
			}
			if dryRun {
				// nothing is applied, so nothing is asked: the YAML keeps the
				// Secret file and says so
				if !chosen {
					fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warn_secrets_dry_run")))
				}
				y, err := renderManifests(s)
				if err != nil {
					return runtimeErr(err)
				}
				_, err = io.WriteString(a.stdout, y)
				return runtimeErr(err)
			}
			ask := a.interactive() && !yes
			dryHint, adminHint := a.hint("h_dry_run"), a.hint("h_admin")
			if s.agentless {
				dryHint, adminHint = a.hint("h_dry_run_agentless"), a.hint("h_admin_agentless")
			}
			cmd := "kubeseek install"
			if s.agentless {
				cmd = "kubeseek install --agentless"
			}
			if !ask && !yes {
				return withHints(usageErr(errors.New(a.t("e_confirm"))), a.hint("h_yes", cmd), dryHint)
			}
			if !chosen && !a.interactive() {
				return withHints(usageErr(errors.New(a.t("e_secrets_choice"))), a.hint("h_secrets_yes", cmd), a.hint("h_secrets_no", cmd))
			}
			if err := a.haveKubectl(dryHint); err != nil { // the YAML of this install
				return err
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
			if p == nil && (ask || !chosen) {
				p = a.prompter()
			}
			if ask && !s.agentless && !fs.Changed("dashboard") && !fs.Changed("no-dashboard") {
				s.dashboard = p.yes(a.t("q_dashboard"), false)
			}
			if !chosen {
				fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warn_no_secrets")))
				v, ok := p.must(a.t("q_secrets"))
				if !ok {
					fmt.Fprintln(a.stdout, a.t("cancelled"))
					return nil
				}
				s.secrets = v
			}
			if ask {
				if !s.agentless && !fs.Changed("schedule") {
					for {
						s.schedule = p.ask(a.tf("q_schedule", defaultSchedule), defaultSchedule)
						if validSchedule(s.schedule) {
							break
						}
						fmt.Fprintln(a.stderr, a.tf("e_schedule", s.schedule))
					}
				}
				if !s.agentless && !fs.Changed("scan-now") {
					scanNow = p.yes(a.t("q_scan_now"), true)
				}
			}
			// the kubeconfig for scans from another computer: asked here,
			// written after the apply (not for an EKS sign-in, whose way is
			// the group and an access entry, unless its flags are given)
			var acc *accessPlan
			if s.agentless {
				src, err := k.adminContext()
				if err != nil {
					return err
				}
				if !src.eks || af.any() != "" {
					prev, _, _ := k.readerAnnotations()
					var q *prompter
					if ask {
						q = p
					}
					pl, ok, err := a.planAccess(q, src, &af, prev)
					if err != nil {
						return err
					}
					if !ok {
						fmt.Fprintln(a.stdout, a.t("cancelled"))
						return nil
					}
					acc = pl
				}
			}
			perms := installPermissions(s)
			if acc != nil {
				perms = append(perms, permission{verb: "create", resource: "serviceaccounts", sub: "token", namespaced: true})
			}
			miss, err := k.missing(perms)
			if err != nil {
				return err
			}
			if len(miss) > 0 {
				return withHints(runtimeErr(errors.New(a.tf("e_permissions", strings.Join(miss, ", ")))), adminHint)
			}
			y, err := renderManifests(s)
			if err != nil {
				return runtimeErr(err)
			}
			var existing, storage string
			if s.agentless {
				existing, _ = k.out("get", "clusterrolebinding", readGroupBinding, "--ignore-not-found", "-o", "name")
			} else {
				existing, _ = k.out("get", "cronjob", scanCronJob, "-n", installNamespace, "--ignore-not-found", "-o", "name")
				storage = k.storageNote(s)
			}
			a.installPlan(s, y, strings.TrimSpace(existing) != "", storage, scanNow)
			if acc != nil {
				for _, l := range a.planLines(acc) {
					fmt.Fprintln(a.stdout, l)
				}
				fmt.Fprintln(a.stdout)
			}
			if ask && !p.yes(a.t("q_continue"), false) {
				fmt.Fprintln(a.stdout, a.t("cancelled"))
				return nil
			}
			err = k.stream(strings.NewReader(y), "apply", "--server-side", "--field-manager=kubeseek", "--force-conflicts", "-f", "-")
			if err != nil {
				return withHints(err, dryHint)
			}
			if s.dashboard {
				if err := a.waitDashboard(k); err != nil {
					return err
				}
			}
			if !s.agentless {
				if fp := k.fargatePods(); len(fp) > 0 {
					fmt.Fprintln(a.stdout)
					fmt.Fprintln(a.stdout, a.c(cYellow, a.tf("warn_fargate_ebs", strings.Join(fp, ", "))))
				}
			}
			if acc != nil {
				fmt.Fprintln(a.stdout)
				fmt.Fprintln(a.stdout, a.c(cGreen, a.t("inst_done")))
				if err := a.issueAccess(k, acc); err != nil {
					return withHints(err, a.hint("h_access_again"))
				}
				fmt.Fprintln(a.stdout)
				a.accessNext(k, acc)
				return nil
			}
			a.installNext(k, s, scanNow)
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "agentless", "", "f_agentless", &s.agentless)
	af.bind(a, c)
	a.own(fs, basic, "image", "", "f_image", &s.image)
	a.own(fs, basic, "yes", "y", "f_yes_install", &yes)
	a.own(fs, basic, "dry-run", "", "f_dry_run", &dryRun)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	a.own(fs, basic, "dashboard", "", "f_dashboard", &s.dashboard)
	a.own(fs, basic, "no-dashboard", "", "f_no_dashboard", &noDashboard)
	a.own(fs, basic, "scan-now", "", "f_scan_now", &scanNow)
	a.own(fs, advanced, "group", "", "f_group", &s.group)
	a.own(fs, advanced, "schedule", "", "f_schedule", &s.schedule)
	a.own(fs, basic, "secrets", "", "f_secrets", &secrets)
	a.own(fs, basic, "no-secrets", "", "f_no_secrets", &noSecrets)
	a.own(fs, advanced, "exclude-self", "", "f_install_exclude_self", &s.excludeSelf)
	a.own(fs, advanced, "storage-class", "", "f_storage_class", &s.storageClass)
	a.own(fs, advanced, "node-selector", "", "f_node_selector", &nodeSelectors)
	a.own(fs, advanced, "network-policy", "", "f_network_policy", &s.networkPolicy)
	return c
}

// storageNote warns, before anything is written, when the volumes may stay
// Pending: no StorageClass is chosen and the cluster has no default one
// (clusters with local volumes only), the chosen one does not exist, or the
// active StorageClass uses AWS EBS without the ebs.csi.aws.com CSIDriver.
// It says nothing when kubectl cannot tell.
func (k *kube) storageNote(s installSpec) string {
	if s.storageClass != "" {
		out, err := k.out("get", "storageclass", s.storageClass, "--ignore-not-found", "-o", `jsonpath={.metadata.name}{" "}{.provisioner}`)
		if err != nil {
			return ""
		}
		fields := strings.Fields(out)
		if len(fields) == 0 {
			return k.a.tf("warn_storage_class_missing", s.storageClass)
		}
		if len(fields) >= 2 && isEBSProvisioner(fields[1]) {
			return k.ebsCSINote()
		}
		return ""
	}
	out, err := k.out("get", "storageclass", "-o", `jsonpath={range .items[*]}{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}{","}{.metadata.annotations.storageclass\.beta\.kubernetes\.io/is-default-class}{" "}{.provisioner}{"\n"}{end}`)
	if err != nil {
		return ""
	}
	hasDefault := false
	ebsDefault := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 1 && isDefaultClassAnnotation(f[0]) {
			hasDefault = true
			if len(f) >= 2 && isEBSProvisioner(f[1]) {
				ebsDefault = true
			}
		}
	}
	if !hasDefault {
		return k.a.t("warn_no_default_storage")
	}
	if ebsDefault {
		return k.ebsCSINote()
	}
	return ""
}

func isDefaultClassAnnotation(v string) bool {
	return v == "true" || strings.HasPrefix(v, "true,") || strings.HasSuffix(v, ",true")
}

func isEBSProvisioner(p string) bool {
	return p == "ebs.csi.aws.com" || p == "kubernetes.io/aws-ebs"
}

func (k *kube) ebsCSINote() string {
	out, err := k.out("get", "csidriver", "ebs.csi.aws.com", "--ignore-not-found", "-o", "name")
	if err == nil && strings.TrimSpace(out) == "" {
		return k.a.t("warn_ebs_csi_missing")
	}
	return ""
}

// fargatePods returns KubeSeek Pods scheduled on EKS Fargate nodes
// (label eks.amazonaws.com/compute-type=fargate), which cannot mount EBS PVCs.
func (k *kube) fargatePods() []string {
	podsOut, err := k.out("-n", installNamespace, "get", "pods", "-l", "app.kubernetes.io/name=kubeseek", "-o", `jsonpath={range .items[*]}{.metadata.name}{" "}{.spec.nodeName}{"\n"}{end}`)
	if err != nil {
		return nil
	}
	type podNode struct{ pod, node string }
	var scheduled []podNode
	for _, l := range strings.Split(podsOut, "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			scheduled = append(scheduled, podNode{pod: f[0], node: f[1]})
		}
	}
	if len(scheduled) == 0 {
		return nil
	}
	nodesOut, err := k.out("get", "nodes", "-l", "eks.amazonaws.com/compute-type=fargate", "-o", `jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}`)
	if err != nil {
		return nil
	}
	fargate := map[string]bool{}
	for _, l := range strings.Split(nodesOut, "\n") {
		if n := strings.TrimSpace(l); n != "" {
			fargate[n] = true
		}
	}
	var hit []string
	for _, p := range scheduled {
		if fargate[p.node] {
			hit = append(hit, p.pod)
		}
	}
	return hit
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
	if fp := k.fargatePods(); len(fp) > 0 {
		hints = append(hints, a.hint("h_fargate_ebs", strings.Join(fp, ", ")))
	}
	hints = append(hints, a.hint("h_dashboard_pods", k.line("-n", installNamespace, "get", "pods", "-l", "app.kubernetes.io/component=dashboard")))
	return withHints(runtimeErr(errors.New(a.t("e_dashboard_not_ready"))), hints...)
}

// installPlan shows what install will create or update and the
// permissions it grants.
func (a *app) installPlan(s installSpec, y string, existing bool, storage string, scanNow bool) {
	w := a.stdout
	if s.agentless {
		fmt.Fprintln(w, a.t("inst_mode_agentless"))
		fmt.Fprintln(w, a.tf("inst_group", s.group))
	} else {
		fmt.Fprintln(w, a.tf("inst_image", s.image))
		fmt.Fprintln(w, a.tf("inst_schedule", s.schedule))
		fmt.Fprintln(w, a.t(map[bool]string{true: "inst_scan_now", false: "inst_scan_later"}[scanNow]))
		fmt.Fprintln(w, a.t(map[bool]string{true: "inst_dashboard_on", false: "inst_dashboard_off"}[s.dashboard]))
		if s.excludeSelf {
			fmt.Fprintln(w, a.t("inst_exclude_self"))
		}
		if s.storageClass != "" {
			fmt.Fprintln(w, a.tf("inst_storage_class", s.storageClass))
		}
		if len(s.nodeSelector) > 0 {
			fmt.Fprintln(w, a.tf("inst_node_selector", formatNodeSelectorPairs(s.nodeSelector)))
		}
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
	if s.agentless {
		fmt.Fprintln(w, a.tf("inst_grants_group", s.group))
	} else {
		fmt.Fprintln(w, a.t("inst_grants"))
	}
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

// installNext starts the first scan when asked to (a Job from the CronJob;
// it does not wait for it), or tells how to, and where the results are. A
// Job that cannot be created leaves the install in place: it warns and
// shows the command instead.
func (a *app) installNext(k *kube, s installSpec, scanNow bool) {
	if s.agentless {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, a.c(cGreen, a.t("inst_done")))
		fmt.Fprintln(a.stdout, a.t("next_steps"))
		t := &table{}
		t.add(a.t("next_eks_auth_mode"), a.c(cCyan, "aws eks describe-cluster --name <CLUSTER> --query cluster.accessConfig.authenticationMode"))
		t.add(a.t("next_eks_access_entry"), a.c(cCyan, fmt.Sprintf("aws eks create-access-entry --cluster-name <CLUSTER> --principal-arn <ROLE_ARN> --kubernetes-groups %s", s.group)))
		t.add(a.t("next_eks_kubeconfig"), a.c(cCyan, "aws eks update-kubeconfig --name <CLUSTER> --region <REGION> --role-arn <ROLE_ARN>"))
		t.add(a.t("next_eks_scan"), a.c(cCyan, "kubeseek scan"))
		t.add(a.t("next_remove"), a.c(cCyan, "kubeseek uninstall --agentless"))
		t.print(a.stdout, "  ")
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, a.tf("next_eks_configmap_note", s.group))
		return
	}
	job := "kubeseek-scan-" + a.now().UTC().Format("200601021504")
	create := []string{"-n", installNamespace, "create", "job", "--from=cronjob/" + scanCronJob, job}
	started := false
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, a.c(cGreen, a.t("inst_done")))
	if scanNow {
		if _, err := k.out(create...); err != nil {
			fmt.Fprintln(a.stdout, a.c(cYellow, a.tf("warn_scan_now", err)))
		} else {
			started = true
			fmt.Fprintln(a.stdout, a.tf("inst_scan_started", installNamespace+"/"+job))
		}
	}
	fmt.Fprintln(a.stdout, a.t("next_steps"))
	t := &table{}
	if !started {
		t.add(a.t("next_first"), a.c(cCyan, k.line(create...)))
	}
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

func (k *kube) clusterRoleBindingExists(name string) (bool, error) {
	out, err := k.out("get", "clusterrolebinding", name, "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, withHints(runtimeErr(errors.New(k.a.tf("e_cluster", err))), k.a.hint("h_context"))
	}
	return strings.TrimSpace(out) != "", nil
}

func (a *app) uninstallCmd() *cobra.Command {
	var kubeconfig, context string
	var yes, results, agentless, all bool
	c := &cobra.Command{
		Use:     "uninstall",
		Short:   a.t("uninstall_short"),
		Long:    a.t("uninstall_long"),
		Example: a.t("ex_uninstall"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if agentless && results {
				return usageErr(errors.New(a.tf("e_agentless_flag", "--delete-results")))
			}
			if all && (agentless || results) {
				return usageErr(errors.New(a.t("uninst_all_flag")))
			}
			ask := a.interactive() && !yes
			if !ask && !yes {
				cmd := "kubeseek uninstall"
				switch {
				case agentless:
					cmd = "kubeseek uninstall --agentless"
				case all:
					cmd = "kubeseek uninstall --all"
				}
				return withHints(usageErr(errors.New(a.t("e_confirm"))), a.hint("h_yes", cmd))
			}
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			target, err := k.target()
			if err != nil {
				return err
			}
			// at a terminal with no choice in the flags: ask part by part
			if ask && !agentless && !results && !all {
				return a.uninstallAsk(k, target)
			}
			var targets []string
			var keptRoles []string
			var nsKept []string // why the namespace stays (short part names)
			switch {
			case all:
				targets = allTargets()
			case agentless:
				targets = []string{
					"clusterrolebinding/" + secretsGroupBinding,
					"clusterrolebinding/" + readGroupBinding,
					"serviceaccount/" + readerSA,
				}
				saSec, err := k.clusterRoleBindingExists("kubeseek-secrets-list")
				if err != nil {
					return err
				}
				if saSec {
					keptRoles = append(keptRoles, "clusterrole/kubeseek-secrets-list")
				} else {
					targets = append(targets, "clusterrole/kubeseek-secrets-list")
				}
				saRead, err := k.clusterRoleBindingExists("kubeseek-read")
				if err != nil {
					return err
				}
				if saRead {
					keptRoles = append(keptRoles, "clusterrole/kubeseek-read")
				} else {
					targets = append(targets, "clusterrole/kubeseek-read")
				}
				// the namespace install --agentless made goes too when
				// nothing else of KubeSeek is in it
				have, err := k.inventory()
				if err != nil {
					return err
				}
				for _, p := range uninstallParts {
					if p.key != "agentless" && p.namespaced(have) {
						nsKept = append(nsKept, a.t("part_"+p.key+"_short"))
					}
				}
				if have[namespaceItem] && len(nsKept) == 0 {
					targets = append(targets, namespaceItem)
				}
			default:
				grpSec, err := k.clusterRoleBindingExists(secretsGroupBinding)
				if err != nil {
					return err
				}
				grpRead, err := k.clusterRoleBindingExists(readGroupBinding)
				if err != nil {
					return err
				}
				for _, t := range uninstallTargets {
					if t == "clusterrole/kubeseek-secrets-list" && grpSec {
						keptRoles = append(keptRoles, t)
						continue
					}
					if t == "clusterrole/kubeseek-read" && grpRead {
						keptRoles = append(keptRoles, t)
						continue
					}
					targets = append(targets, t)
				}
				if results {
					// the read access for other computers lives in the
					// namespace too: then only the volumes go
					have, err := k.inventory()
					if err != nil {
						return err
					}
					if len(partNamed("agentless").present(have)) > 0 {
						targets = append(targets, "persistentvolumeclaim/"+resultsVolume, "persistentvolumeclaim/"+serverDataVolume)
						nsKept = append(nsKept, a.t("part_agentless_short"))
					} else {
						targets = append(targets, namespaceItem)
					}
				}
			}
			fmt.Fprintln(a.stdout, a.tf("inst_target", target))
			fmt.Fprintln(a.stdout, a.t("uninst_delete"))
			for _, t := range targets {
				fmt.Fprintln(a.stdout, "  "+t)
			}
			if len(keptRoles) > 0 {
				if agentless {
					fmt.Fprintln(a.stdout, a.tf("uninst_roles_kept_incluster", strings.Join(keptRoles, ", ")))
				} else {
					fmt.Fprintln(a.stdout, a.tf("uninst_roles_kept_agentless", strings.Join(keptRoles, ", ")))
				}
			}
			if len(nsKept) > 0 {
				fmt.Fprintln(a.stdout, a.tf("uninst_ns_kept", strings.Join(nsKept, ", ")))
			}
			if all {
				fmt.Fprintln(a.stdout, a.c(cYellow, a.t("uninst_results_gone")))
			} else if !agentless {
				if results && len(nsKept) > 0 {
					fmt.Fprintln(a.stdout, a.c(cYellow, a.t("uninst_volumes_gone")))
				} else if results {
					fmt.Fprintln(a.stdout, a.c(cYellow, a.t("uninst_results_gone")))
				} else {
					fmt.Fprintln(a.stdout, a.t("uninst_results_kept"))
				}
			}
			fmt.Fprintln(a.stdout)
			var q *prompter // one reader of stdin for every question
			if ask {
				q = a.prompter()
				if !q.yes(a.t("q_continue"), false) {
					fmt.Fprintln(a.stdout, a.t("cancelled"))
					return nil
				}
			}
			args := append([]string{"-n", installNamespace, "delete", "--ignore-not-found"}, targets...)
			if err := k.stream(nil, args...); err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, a.c(cGreen, a.t("uninst_done")))
			// the read access is gone: what this computer still has of
			// the cluster (uninstlocal.go)
			if agentless || all {
				a.cleanLocal(k, q)
			}
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "agentless", "", "f_agentless_uninstall", &agentless)
	a.own(fs, basic, "yes", "y", "f_yes_uninstall", &yes)
	a.own(fs, basic, "delete-results", "", "f_delete_results", &results)
	a.own(fs, basic, "all", "", "f_uninstall_all", &all)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	return c
}
