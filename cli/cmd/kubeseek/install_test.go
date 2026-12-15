package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The tests stand in for kubectl with this test binary too: it answers as
// kubectl does in mode fakeKubectlEnv and records every call in the file
// fakeKubectlLogEnv names.
const (
	fakeKubectlEnv    = "KUBESEEK_TEST_FAKE_KUBECTL" // ok | deny | nosecret | down | nocontext | existing | applyfail | missing | nostorage | rolloutfail | nodash | fwdfail | loopback | eks | insecure | noreader | readerprev | tokenfail | tokenshort
	fakeKubectlLogEnv = "KUBESEEK_TEST_FAKE_KUBECTL_LOG"
)

type kubectlCall struct {
	Args  []string `json:"args"`
	Stdin string   `json:"stdin,omitempty"`
}

// verb is the kubectl command of the call, after the global flags.
func (c kubectlCall) verb() string {
	for i := 0; i < len(c.Args); i++ {
		switch c.Args[i] {
		case "--kubeconfig", "--context", "-n":
			i++
		default:
			return c.Args[i]
		}
	}
	return ""
}

func fakeKubectl(mode string, args []string, log string) int {
	// the same binary is kubeseek-collector there too (doctor, the first screen)
	if len(args) > 0 && (args[0] == "check" || args[0] == "target") {
		mode := os.Getenv(fakeCollectorEnv)
		if mode == "" {
			mode = collectorOK
		}
		return fakeCollector(mode, args, "")
	}
	call := kubectlCall{Args: args}
	if call.verb() == "apply" {
		b, _ := io.ReadAll(os.Stdin)
		call.Stdin = string(b)
	}
	if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		b, _ := json.Marshal(call)
		f.Write(append(b, '\n'))
		f.Close()
	}
	rest := strings.Join(args, " ")
	switch call.verb() {
	case "version": // kubectl version --client -o json
		fmt.Print(`{"clientVersion":{"gitVersion":"v1.28.4"}}`)
	case "config":
		if mode == "nocontext" {
			fmt.Fprintln(os.Stderr, "error: current-context is not set")
			return 1
		}
		switch {
		case slices.Contains(args, "current-context"):
			fmt.Println("test-ctx")
		case slices.Contains(args, "--raw"): // the context the access kubeconfig copies
			fmt.Print(fakeRawContext(mode))
		case slices.Contains(args, "view") && slices.Contains(args, "json") && slices.Contains(args, "--kubeconfig"): // a kubeconfig file of kubeseek access
			fmt.Print(`{"current-context":"kubeseek-reader@prod","contexts":[{"name":"kubeseek-reader@prod","context":{"cluster":"prod"}}],` +
				`"clusters":[{"name":"prod","cluster":{"server":"https://10.0.0.1:6443"}}]}`)
		case slices.Contains(args, "view") && slices.Contains(args, "json"): // the first screen's contexts
			fmt.Print(`{"current-context":"test-ctx","contexts":[{"name":"test-ctx","context":{"cluster":"c1"}},{"name":"other-ctx","context":{"cluster":"c2"}}],` +
				`"clusters":[{"name":"c1","cluster":{"server":"https://127.0.0.1:6443"}},{"name":"c2","cluster":{"server":"https://10.9.9.9:6443"}}]}`)
		default:
			fmt.Print("https://127.0.0.1:6443")
		}
	case "auth":
		switch {
		case mode == "down":
			fmt.Fprintln(os.Stderr, "Unable to connect to the server: dial tcp 127.0.0.1:6443: connect: connection refused")
			return 1
		case mode == "deny" && strings.Contains(rest, "clusterrolebindings"), mode == "nosecret" && strings.Contains(rest, "secrets"):
			fmt.Println("no")
			return 1
		}
		fmt.Println("yes")
	case "get":
		switch {
		case slices.Contains(args, "namespace/"+installNamespace): // uninstall: what is there
			fmt.Print(fakeInventory(mode))
		case slices.Contains(args, "serviceaccount"):
			switch mode {
			case "noreader":
			case "readerprev":
				fmt.Print(`{"metadata":{"name":"kubeseek-reader","annotations":{"kubeseek/access-server":"https://127.0.0.1:16443","kubeseek/access-tls-server-name":"kubernetes"}}}`)
			default:
				fmt.Print(`{"metadata":{"name":"kubeseek-reader"}}`)
			}
		case slices.Contains(args, "cronjob/"+scanCronJob) && slices.Contains(args, "name"): // the first screen's install check
			switch mode {
			case "existing":
				fmt.Println("cronjob.batch/kubeseek-scan")
				fmt.Println("deployment.apps/kubeseek-dashboard")
			case "home-agentless", "reader":
				fmt.Println("serviceaccount/kubeseek-reader")
			case "down":
				fmt.Fprintln(os.Stderr, "Unable to connect to the server: dial tcp 127.0.0.1:6443: connect: connection refused")
				return 1
			}
		case slices.Contains(args, "json"):
			fmt.Print(fakeInstallJSON(mode))
		case slices.Contains(args, "cronjob"):
			if mode == "existing" {
				fmt.Println("cronjob.batch/kubeseek-scan")
			}
		case slices.Contains(args, "storageclass") && strings.Contains(strings.Join(args, " "), `{.provisioner}{" "}{.metadata.annotations`):
			// the settings screen's list: name, provisioner, default
			fmt.Println("local-path rancher.io/local-path true")
			fmt.Println("gp3 ebs.csi.aws.com")
		case slices.Contains(args, "storageclass"):
			switch {
			case mode == "nostorage":
				fmt.Println(",") // one class, not the default
			case mode == "ebsnocsi", mode == "ebswithcsi":
				fmt.Println("true, ebs.csi.aws.com")
			case mode == "ebsbetanocsi":
				fmt.Println(",true kubernetes.io/aws-ebs")
			case mode == "ebsgp3nocsi" && slices.Contains(args, "gp3"):
				fmt.Println("gp3 kubernetes.io/aws-ebs")
			case slices.Contains(args, "local-path"):
				fmt.Println("storageclass.storage.k8s.io/local-path")
			case !slices.Contains(args, "missing-class"):
				fmt.Println("true,")
			}
		case slices.Contains(args, "csidriver"):
			if mode == "ebswithcsi" {
				fmt.Println("csidriver.storage.k8s.io/ebs.csi.aws.com")
			}
		case slices.Contains(args, "pods"):
			if mode == "fargate" || mode == "fargaterolloutfail" {
				fmt.Println("kubeseek-dashboard-abc fargate-ip-10-0-0-5")
			}
		case slices.Contains(args, "nodes"):
			if mode == "fargate" || mode == "fargaterolloutfail" {
				fmt.Println("fargate-ip-10-0-0-5")
			}
		case slices.Contains(args, "pvc"):
			fmt.Println("kubeseek-results Bound")
			fmt.Println("kubeseek-server-data Pending")
		case slices.Contains(args, "deployment"):
			if mode != "nodash" {
				fmt.Println("deployment.apps/kubeseek-dashboard")
			}
		case slices.Contains(args, "clusterrolebinding"):
			if mode == "getcrbfail" {
				fmt.Fprintln(os.Stderr, `Error from server (Forbidden): clusterrolebindings.rbac.authorization.k8s.io is forbidden`)
				return 1
			}
			switch {
			case mode == "existing" && slices.Contains(args, readGroupBinding):
				fmt.Println("clusterrolebinding.rbac.authorization.k8s.io/" + readGroupBinding)
			case mode == "coexist-incluster" && (slices.Contains(args, "kubeseek-read") || slices.Contains(args, "kubeseek-secrets-list")):
				for _, n := range []string{"kubeseek-read", "kubeseek-secrets-list"} {
					if slices.Contains(args, n) {
						fmt.Println("clusterrolebinding.rbac.authorization.k8s.io/" + n)
					}
				}
			case mode == "set-agentless-coexist" && slices.Contains(args, "kubeseek-secrets-list"):
				fmt.Println("clusterrolebinding.rbac.authorization.k8s.io/kubeseek-secrets-list")
			case mode == "coexist-incluster-nosecrets" && slices.Contains(args, "kubeseek-read"):
				fmt.Println("clusterrolebinding.rbac.authorization.k8s.io/kubeseek-read")
			case mode == "coexist-agentless" && (slices.Contains(args, readGroupBinding) || slices.Contains(args, secretsGroupBinding)):
				for _, n := range []string{readGroupBinding, secretsGroupBinding} {
					if slices.Contains(args, n) {
						fmt.Println("clusterrolebinding.rbac.authorization.k8s.io/" + n)
					}
				}
			}
		}
	case "rollout":
		if mode == "rolloutfail" || mode == "fargaterolloutfail" {
			fmt.Fprintln(os.Stderr, `error: deployment "kubeseek-dashboard" exceeded its progress deadline`)
			return 1
		}
		fmt.Println(`deployment "kubeseek-dashboard" successfully rolled out`)
	case "port-forward":
		if mode == "fwdhold" { // listens on the local port until killed
			local, _, _ := strings.Cut(args[len(args)-1], ":")
			l, err := net.Listen("tcp", "127.0.0.1:"+local)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Println("Forwarding from 127.0.0.1:" + local + " -> 8080")
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
			time.Sleep(time.Minute)
			return 0
		}
		if mode == "fwdfail" {
			fmt.Fprintln(os.Stderr, "Unable to listen on port 8080: address already in use")
			return 1
		}
		fmt.Println("Forwarding from 127.0.0.1:8080 -> 8080")
	case "apply":
		if mode == "applyfail" {
			fmt.Fprintln(os.Stderr, `Error from server (Forbidden): clusterroles.rbac.authorization.k8s.io "kubeseek-read" is forbidden`)
			return 1
		}
		fmt.Println("namespace/kubeseek serverside-applied")
	case "annotate":
		fmt.Println("serviceaccount/kubeseek-reader annotated")
	case "create":
		if slices.Contains(args, "token") {
			if mode == "tokenfail" {
				fmt.Fprintln(os.Stderr, `error: failed to create token: serviceaccounts "kubeseek-reader" is forbidden`)
				return 1
			}
			life := 30 * 24 * time.Hour
			for _, x := range args {
				if v, ok := strings.CutPrefix(x, "--duration="); ok {
					life, _ = time.ParseDuration(v)
				}
			}
			if mode == "tokenshort" {
				life = 24 * time.Hour
			}
			exp := time.Now().Add(life).UTC().Format(time.RFC3339)
			fmt.Print(`{"kind":"TokenRequest","status":{"token":"fake.reader.token","expirationTimestamp":"` + exp + `"}}`)
			return 0
		}
		if mode == "createfail" {
			fmt.Fprintln(os.Stderr, `error: failed to create job: jobs.batch "kubeseek-scan-202612010000" already exists`)
			return 1
		}
		fmt.Println("job.batch/" + args[len(args)-1] + " created")
	case "delete":
		if mode == "set-busy" && slices.Contains(args, "--wait=true") {
			fmt.Fprintln(os.Stderr, "error: timed out waiting for the condition on persistentvolumeclaims/kubeseek-results")
			return 1
		}
		fmt.Println(`cronjob.batch "kubeseek-scan" deleted`)
	case "wait":
		if mode == "waitfail" {
			fmt.Fprintln(os.Stderr, "error: timed out waiting for the condition on pods/kubeseek-results-reader")
			return 1
		}
		fmt.Println("pod/kubeseek-results-reader condition met")
	case "exec":
		return fakeReaderExec(mode, args)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n", call.verb())
		return 1
	}
	return 0
}

// fakeInventory is kubectl get -o name of everything KubeSeek makes: the
// in-cluster install with the dashboard (the default), inv-agentless (the
// read access only), inv-results (the read access and a results volume an
// earlier uninstall kept), inv-both (both installs) or inv-none.
func fakeInventory(mode string) string {
	incluster := []string{"cronjob.batch/kubeseek-scan", "serviceaccount/kubeseek",
		"clusterrolebinding.rbac.authorization.k8s.io/kubeseek-secrets-list", "clusterrolebinding.rbac.authorization.k8s.io/kubeseek-read",
		"deployment.apps/kubeseek-dashboard", "service/kubeseek-dashboard",
		"persistentvolumeclaim/kubeseek-results", "persistentvolumeclaim/kubeseek-server-data"}
	agentless := []string{"clusterrolebinding.rbac.authorization.k8s.io/" + secretsGroupBinding,
		"clusterrolebinding.rbac.authorization.k8s.io/" + readGroupBinding, "serviceaccount/" + readerSA}
	common := []string{"clusterrole.rbac.authorization.k8s.io/kubeseek-secrets-list", "clusterrole.rbac.authorization.k8s.io/kubeseek-read", "namespace/kubeseek"}
	var out []string
	switch mode {
	case "inv-none":
		return ""
	case "inv-agentless":
		out = agentless
	case "inv-results":
		out = append(append([]string{}, agentless...), "persistentvolumeclaim/kubeseek-results")
	case "inv-both":
		out = append(append([]string{}, incluster...), agentless...)
	default:
		out = incluster
	}
	return strings.Join(append(out, common...), "\n") + "\n"
}

// fakeRawContext is kubectl config view --raw --minify --flatten -o json:
// an API server another computer reaches with a CA, unless the mode says
// loopback, eks (an aws eks get-token sign-in) or insecure.
func fakeRawContext(mode string) string {
	server, extra, user := "https://10.0.0.1:6443", `,"certificate-authority-data":"`+base64.StdEncoding.EncodeToString([]byte("FAKE CA"))+`"`, `{"token":"admin"}`
	switch mode {
	case "loopback":
		server = "https://127.0.0.1:6443"
	case "eks":
		user = `{"exec":{"command":"aws","args":["--region","ap-northeast-2","eks","get-token","--cluster-name","c"]}}`
	case "insecure":
		extra = `,"insecure-skip-tls-verify":true`
	}
	return `{"current-context":"test-ctx","contexts":[{"name":"test-ctx","context":{"cluster":"c1","user":"u1"}}],` +
		`"clusters":[{"name":"c1","cluster":{"server":"` + server + `"` + extra + `}}],"users":[{"name":"u1","user":` + user + `}]}`
}

// fakeInstallJSON is kubectl get -o json of the install objects in the
// settings modes: set-basic (scan, results volume, Secret list), set-full
// (and the dashboard, NetworkPolicy, --exclude-self, a node selector),
// set-agentless (group bindings); others have none.
func fakeInstallJSON(mode string) string {
	type obj = map[string]any
	meta := func(name string) obj { return obj{"name": name} }
	cronjob := func(args []any, ns obj) obj {
		pod := obj{"containers": []any{obj{"name": "kubeseek", "image": "k:1", "args": args}}}
		if ns != nil {
			pod["nodeSelector"] = ns
		}
		return obj{"kind": "CronJob", "metadata": meta(scanCronJob), "spec": obj{"schedule": "0 3 * * *",
			"jobTemplate": obj{"spec": obj{"template": obj{"spec": pod}}}}}
	}
	pvc := func(name string) obj {
		return obj{"kind": "PersistentVolumeClaim", "metadata": meta(name), "spec": obj{"storageClassName": "local-path"}}
	}
	crb := func(name, group string) obj {
		o := obj{"kind": "ClusterRoleBinding", "metadata": meta(name)}
		if group != "" {
			o["subjects"] = []any{obj{"kind": "Group", "name": group}}
		}
		return o
	}
	var items []any
	switch mode {
	case "set-basic", "set-busy":
		items = []any{cronjob([]any{"scan", "--html"}, nil), pvc(resultsVolume), crb(secretsListName, "")}
	case "set-nosecrets":
		items = []any{cronjob([]any{"scan", "--html"}, nil), pvc(resultsVolume)}
	case "set-agentless-nosecrets":
		items = []any{crb(readGroupBinding, "sec-readers")}
	case "set-full":
		items = []any{cronjob([]any{"scan", "--html", "--exclude-self"}, obj{"workload": "security"}),
			obj{"kind": "Deployment", "metadata": meta(dashboardDeployment)}, obj{"kind": "NetworkPolicy", "metadata": meta(networkPolicyName)},
			pvc(resultsVolume), pvc(serverDataVolume), crb(secretsListName, "")}
	case "set-agentless", "set-agentless-coexist":
		items = []any{crb(readGroupBinding, "sec-readers"), crb(secretsGroupBinding, "sec-readers")}
	}
	b, _ := json.Marshal(obj{"apiVersion": "v1", "kind": "List", "items": items})
	return string(b)
}

// runKubectl runs kubeseek with the fake kubectl in mode, input on stdin
// and, with tty, stdin and stderr taken for terminals. It returns the
// kubectl calls made.
func runKubectl(t *testing.T, mode, input string, tty bool, args ...string) (result, []kubectlCall) {
	t.Helper()
	return runKubectlIn(t, t.TempDir(), mode, input, tty, args...)
}

// runKubectlIn is runKubectl with relative files written in dir.
func runKubectlIn(t *testing.T, dir, mode, input string, tty bool, args ...string) (result, []kubectlCall) {
	t.Helper()
	return runKubectlWith(t, dir, mode, input, tty, nil, args...)
}

// runKubectlWith is runKubectlIn with more set up of the app.
func runKubectlWith(t *testing.T, dir, mode, input string, tty bool, more func(*app), args ...string) (result, []kubectlCall) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "kubectl.log")
	r := runAppWith(t, "", "", func(a *app) {
		get := a.getenv
		a.getenv = func(k string) string {
			if k != toolEnv[kubectlTool] {
				return get(k)
			}
			if mode == "missing" {
				return filepath.Join(t.TempDir(), "missing", kubectlTool)
			}
			return self
		}
		a.toolEnv = append(a.toolEnv, fakeKubectlEnv+"="+mode, fakeKubectlLogEnv+"="+log)
		a.stdin = strings.NewReader(input)
		a.in, a.tty = tty, tty
		a.dir = dir
		if more != nil {
			more(a)
		}
	}, args...)
	var calls []kubectlCall
	if f, err := os.Open(log); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<22)
		for sc.Scan() {
			var c kubectlCall
			if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
				t.Fatal(err)
			}
			calls = append(calls, c)
		}
	}
	return r, calls
}

func callsOf(calls []kubectlCall, verb string) []kubectlCall {
	var out []kubectlCall
	for _, c := range calls {
		if c.verb() == verb {
			out = append(out, c)
		}
	}
	return out
}

func mustRender(t *testing.T, s installSpec) string {
	t.Helper()
	y, err := renderManifests(s)
	if err != nil {
		t.Fatal(err)
	}
	return y
}

// TestManifestCopies: the embedded manifests are deploy/'s.
// KUBESEEK_UPDATE_MANIFESTS=1 copies deploy/ over them.
func TestManifestCopies(t *testing.T) {
	update := os.Getenv("KUBESEEK_UPDATE_MANIFESTS") == "1"
	for _, f := range copiedFiles() {
		want, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", filepath.FromSlash(f.deploy)))
		if err != nil {
			t.Skipf("deploy/ not found (cli outside the monorepo?): %v", err)
		}
		if update {
			if err := os.WriteFile(filepath.Join("manifests", f.name), want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := manifest(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("manifests/%s differs from deploy/%s: KUBESEEK_UPDATE_MANIFESTS=1 go test -run TestManifestCopies", f.name, f.deploy)
		}
	}
}

func TestRenderManifests(t *testing.T) {
	y := mustRender(t, installSpec{image: "reg.example/kubeseek:1", schedule: "30 1 * * 0", secrets: true})
	for _, s := range []string{"image: reg.example/kubeseek:1\n", `schedule: "30 1 * * 0"`, "name: kubeseek-secrets-list"} {
		if !strings.Contains(y, s) {
			t.Errorf("render lacks %q", s)
		}
	}
	for _, s := range []string{manifestImage, defaultSchedule, "kubeseek-api-only"} {
		if strings.Contains(y, s) {
			t.Errorf("render still has %q", s)
		}
	}
	var got []string
	for _, r := range resources(y) {
		got = append(got, r.kind+" "+r.namespace+"/"+r.name)
	}
	want := []string{"Namespace /kubeseek", "ServiceAccount kubeseek/kubeseek", "ClusterRole /kubeseek-read",
		"ClusterRoleBinding /kubeseek-read", "ClusterRole /kubeseek-secrets-list", "ClusterRoleBinding /kubeseek-secrets-list",
		"PersistentVolumeClaim kubeseek/kubeseek-results", "CronJob kubeseek/kubeseek-scan"}
	if !slices.Equal(got, want) {
		t.Errorf("resources:\n got %q\nwant %q", got, want)
	}

	y = mustRender(t, installSpec{image: "k:1", schedule: "@daily", networkPolicy: true})
	if strings.Contains(y, "kubeseek-secrets-list") || !strings.Contains(y, "name: kubeseek-api-only") {
		t.Error("--no-secrets --network-policy: wrong objects")
	}
	if n := len(resources(y)); n != 7 {
		t.Errorf("--no-secrets --network-policy: %d objects, want 7", n)
	}

	y = mustRender(t, installSpec{image: "k:1", schedule: "@daily", dashboard: true, excludeSelf: true, storageClass: "local-path"})
	got = nil
	for _, r := range resources(y) {
		got = append(got, r.kind+" "+r.namespace+"/"+r.name)
	}
	want = []string{"Namespace /kubeseek", "ServiceAccount kubeseek/kubeseek", "ClusterRole /kubeseek-read",
		"ClusterRoleBinding /kubeseek-read", "PersistentVolumeClaim kubeseek/kubeseek-results", "CronJob kubeseek/kubeseek-scan",
		"PersistentVolumeClaim kubeseek/kubeseek-server-data", "Deployment kubeseek/kubeseek-dashboard", "Service kubeseek/kubeseek-dashboard"}
	if !slices.Equal(got, want) {
		t.Errorf("--dashboard resources:\n got %q\nwant %q", got, want)
	}
	for s, n := range map[string]int{"image: k:1\n": 2, manifestImage: 0, "storageClassName: local-path\n": 2,
		`args: ["scan", "--html", "--exclude-self"]`: 1, "- --collect-arg=--exclude-self\n": 1} {
		if c := strings.Count(y, s); c != n {
			t.Errorf("--dashboard --exclude-self --storage-class: %q %d times, want %d", s, c, n)
		}
	}
	if y := mustRender(t, installSpec{image: "k:1", schedule: "@daily"}); strings.Contains(y, "kubeseek-dashboard") ||
		strings.Contains(y, `"--exclude-self"]`) || strings.Contains(y, "  storageClassName:") {
		t.Error("the defaults render the dashboard, --exclude-self or a StorageClass")
	}
	for s, ok := range map[string]bool{"local-path": true, "gp3.csi": true, "": false, "Local": false, "a b": false,
		"-a": false, "a\nkind: Pod": false} {
		if validStorageClass(s) != ok {
			t.Errorf("validStorageClass(%q) = %v", s, !ok)
		}
	}

	for s, ok := range map[string]bool{"0 3 * * *": true, "*/15 * * * 1-5": true, "@daily": true, "@every 1h": false,
		"0 3 * *": false, "0 3 * * * *": false, "x": false, "0 3 * * *\nkind: Pod": false, `0 3 * * *"`: false} {
		if validSchedule(s) != ok {
			t.Errorf("validSchedule(%q) = %v", s, !ok)
		}
	}
	for s, ok := range map[string]bool{"kubeseek:dev": true, "reg.example:5000/a/b@sha256:abc": true, "": false,
		"a b": false, "a\nkind: Pod": false, "-x": false, `a"`: false} {
		if validImage(s) != ok {
			t.Errorf("validImage(%q) = %v", s, !ok)
		}
	}
}

func TestInstallDryRun(t *testing.T) {
	r, calls := runKubectl(t, "missing", "", false, "install", "--image", "reg.example/kubeseek:1", "--dry-run")
	if r.code != exitOK || len(calls) != 0 {
		t.Fatalf("exit %d, %d kubectl calls: %s", r.code, len(calls), r.stderr)
	}
	if want := mustRender(t, installSpec{image: "reg.example/kubeseek:1", schedule: defaultSchedule, secrets: true}); r.stdout != want {
		t.Errorf("stdout is not the rendered YAML:\n%s", r.stdout)
	}
	// nothing is asked: the YAML keeps the Secret file and says so
	if !strings.Contains(r.stderr, "this YAML grants the Secret list") {
		t.Errorf("no Secret note: %s", r.stderr)
	}
	r, _ = runKubectl(t, "missing", "", false, "install", "--image", "k:1", "--dry-run", "--no-secrets", "--network-policy", "--schedule", "@weekly")
	if r.code != exitOK || strings.Contains(r.stdout, "kubeseek-secrets-list") || !strings.Contains(r.stdout, "kubeseek-api-only") ||
		!strings.Contains(r.stdout, `schedule: "@weekly"`) || strings.Contains(r.stderr, "Secret") {
		t.Errorf("flags not applied (exit %d):\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r, _ = runKubectl(t, "missing", "", false, "install", "--image", "k:1", "--dry-run", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "kubeseek-secrets-list") || strings.Contains(r.stderr, "Secret") {
		t.Errorf("--secrets dry-run (exit %d): %s", r.code, r.stderr)
	}
}

func TestInstallUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"install"}, "docker build"},
		{[]string{"install", "--image", "a b"}, "not an image name"},
		{[]string{"install", "--image", "k:1", "--schedule", "daily"}, "not a cron schedule"},
		{[]string{"install", "--image", "k:1"}, "--yes"}, // not a terminal
		// the Secret list has no default and cannot be asked here
		{[]string{"install", "--image", "k:1", "--yes"}, "give --secrets or --no-secrets"},
		{[]string{"install", "--agentless", "--yes"}, "kubeseek install --agentless --yes --no-secrets"},
		{[]string{"install", "--image", "k:1", "--yes", "--secrets", "--no-secrets"}, "--secrets and --no-secrets cannot be combined"},
		{[]string{"uninstall"}, "--yes"},
		{[]string{"install", "--image", "k:1", "--yes", "--secrets", "--dashboard", "--no-dashboard"}, "cannot be combined"},
		{[]string{"install", "--image", "k:1", "--yes", "--secrets", "--storage-class", "Fast SSD"}, "not a StorageClass name"},
		{[]string{"dashboard", "--port", "0"}, "not a port"},
	} {
		r, calls := runKubectl(t, "ok", "", false, c.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.want) || len(calls) != 0 {
			t.Errorf("%v: exit %d, %d kubectl calls, stderr %q (want %q)", c.args, r.code, len(calls), r.stderr, c.want)
		}
	}
}

func TestInstallYes(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--context", "prod", "--kubeconfig", "kc.yaml")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, c := range calls {
		if !slices.Equal(c.Args[:4], []string{"--kubeconfig", "kc.yaml", "--context", "prod"}) {
			t.Errorf("call without the user's kubeconfig and context: %q", c.Args)
		}
	}
	var canI []string
	for _, c := range callsOf(calls, "auth") {
		canI = append(canI, strings.Join(c.Args[6:], " "))
	}
	for _, want := range []string{"create clusterrolebindings.rbac.authorization.k8s.io", "create cronjobs.batch -n kubeseek", "list secrets --all-namespaces"} {
		if !slices.Contains(canI, want) {
			t.Errorf("no can-i %q in %q", want, canI)
		}
	}
	apply := callsOf(calls, "apply")
	if len(apply) != 1 {
		t.Fatalf("%d apply calls", len(apply))
	}
	if !slices.Contains(apply[0].Args, "--server-side") || apply[0].Stdin != mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, secrets: true}) {
		t.Errorf("apply: %q\n%s", apply[0].Args, apply[0].Stdin)
	}
	for _, s := range []string{"Cluster: prod (https://127.0.0.1:6443)", "CronJob", "kubeseek/kubeseek-scan", "kubeseek-secrets-list:",
		"serverside-applied", "Installed.", "kubectl --kubeconfig kc.yaml --context prod -n kubeseek create job --from=cronjob/kubeseek-scan kubeseek-scan-2026120",
		"kubeseek uninstall"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stderr, "?") {
		t.Errorf("--yes asked: %s", r.stderr)
	}
	if len(callsOf(calls, "create")) != 0 || !strings.Contains(r.stdout, "First scan: at the next scheduled time") {
		t.Errorf("--yes without --scan-now started a scan:\n%s", r.stdout)
	}
}

func TestInstallScanNow(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--scan-now", "--context", "prod")
	create := callsOf(calls, "create")
	if r.code != exitOK || len(create) != 1 {
		t.Fatalf("exit %d, %d create calls: %s", r.code, len(create), r.stderr)
	}
	if got := strings.Join(create[0].Args, " "); !strings.HasPrefix(got, "--context prod -n kubeseek create job --from=cronjob/kubeseek-scan kubeseek-scan-") {
		t.Errorf("create: %s", got)
	}
	for _, s := range []string{"First scan: right after installing", "Started the first scan: Job kubeseek/kubeseek-scan-", "logs -f job/kubeseek-scan-", "kubeseek results pull"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "First scan now") {
		t.Errorf("still tells how to start the scan it started:\n%s", r.stdout)
	}
	// the scan comes after the apply
	if i, j := slices.IndexFunc(calls, func(c kubectlCall) bool { return c.verb() == "apply" }), slices.IndexFunc(calls, func(c kubectlCall) bool { return c.verb() == "create" }); i > j {
		t.Errorf("scan started before apply: %d > %d", i, j)
	}

	// a Job that cannot be created: still installed, the command is shown
	r, _ = runKubectl(t, "createfail", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--scan-now")
	if r.code != exitOK || !strings.Contains(r.stdout, "could not start the first scan") || !strings.Contains(r.stdout, "already exists") ||
		!strings.Contains(r.stdout, "First scan now") {
		t.Errorf("create failure (exit %d):\n%s", r.code, r.stdout)
	}

	// asked: Enter is yes; n is no
	r, calls = runKubectl(t, "ok", "\ny\n\n\ny\n", true, "install", "--image", "k:1")
	if r.code != exitOK || len(callsOf(calls, "create")) != 1 || !strings.Contains(r.stderr, "Run the first scan right after installing? [Y/n]") {
		t.Errorf("Enter did not start the scan (exit %d): %s", r.code, r.stderr)
	}
	r, calls = runKubectl(t, "ok", "\ny\n\nn\ny\n", true, "install", "--image", "k:1")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 1 || len(callsOf(calls, "create")) != 0 {
		t.Errorf("n started the scan (exit %d): %s", r.code, r.stderr)
	}
	// the flag is not asked
	r, _ = runKubectl(t, "ok", "\ny\n\ny\n", true, "install", "--image", "k:1", "--scan-now")
	if r.code != exitOK || strings.Contains(r.stderr, "first scan") {
		t.Errorf("--scan-now asked (exit %d): %s", r.code, r.stderr)
	}
	// cancelled: no scan
	r, calls = runKubectl(t, "ok", "\ny\n\n\n\n", true, "install", "--image", "k:1")
	if len(callsOf(calls, "create")) != 0 {
		t.Errorf("cancelled install started a scan: %s", r.stdout)
	}
	// agentless has no scan
	if r, _ := runKubectl(t, "ok", "", false, "install", "--agentless", "--scan-now", "--yes", "--secrets"); r.code != exitUsage {
		t.Errorf("--agentless --scan-now: exit %d", r.code)
	}
}

// TestInstallAskHow: at a terminal without --image or --agentless,
// install asks how to install and the image, then the usual questions.
func TestInstallAskHow(t *testing.T) {
	// 1 (Enter), a bad image then a good one, no dashboard, no Secret
	// list, default schedule, no first scan, yes
	r, calls := runKubectl(t, "ok", "\nnot an image!\nk:1\n\nn\n\nn\ny\n", true, "install")
	apply := callsOf(calls, "apply")
	if r.code != exitOK || len(apply) != 1 {
		t.Fatalf("exit %d, %d apply calls: %s", r.code, len(apply), r.stderr)
	}
	if apply[0].Stdin != mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule}) {
		t.Errorf("answers not applied:\n%s", apply[0].Stdin)
	}
	for _, s := range []string{"How to install?", "1) In-cluster", "2) Agentless", "KubeSeek publishes no image", "docker push", "Scanner image", `"not an image!"`, "Also run the dashboard"} {
		if !strings.Contains(r.stderr, s) {
			t.Errorf("stderr lacks %q: %s", s, r.stderr)
		}
	}

	// 2: agentless, no image asked; the kubeconfig questions take their
	// defaults (address, lifetime, file)
	r, calls = runKubectl(t, "ok", "3\n2\nn\n\n\n\ny\n", true, "install")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, readGroupBinding) || strings.Contains(apply[0].Stdin, "kind: CronJob") {
		t.Fatalf("agentless (exit %d): %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "Scanner image") || !strings.Contains(r.stderr, "Answer 1 or 2.") {
		t.Errorf("agentless: stderr %s", r.stderr)
	}

	// a flag of the in-cluster install: only the image is asked
	r, _ = runKubectl(t, "ok", "k:1\nn\n\nn\ny\n", true, "install", "--no-dashboard")
	if r.code != exitOK || strings.Contains(r.stderr, "How to install?") || !strings.Contains(r.stderr, "Scanner image") {
		t.Errorf("--no-dashboard (exit %d): %s", r.code, r.stderr)
	}

	// no kubectl: said before anything is asked, with the YAML of both ways
	r, _ = runKubectl(t, "missing", "1\nk:1\n", true, "install")
	if r.code != exitRuntime || strings.Contains(r.stderr, "How to install?") ||
		!strings.Contains(r.stderr, "kubeseek install --image IMAGE --dry-run") || !strings.Contains(r.stderr, "kubeseek install --agentless --dry-run") {
		t.Errorf("no kubectl, asking: exit %d %s", r.code, r.stderr)
	}
	// and agentless gets its own YAML command
	r, _ = runKubectl(t, "missing", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek install --agentless --dry-run") || strings.Contains(r.stderr, "--image IMAGE") {
		t.Errorf("no kubectl, agentless: exit %d %s", r.code, r.stderr)
	}

	// the end of input: cancelled before kubectl
	r, calls = runKubectl(t, "ok", "", true, "install")
	if r.code != exitOK || len(calls) != 0 || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("no answer (exit %d, %d calls): %s%s", r.code, len(calls), r.stdout, r.stderr)
	}
	// not a terminal, --yes or --dry-run: --image is still required
	for _, args := range [][]string{{"install", "--yes", "--secrets"}, {"install", "--dry-run"}} {
		if r, _ := runKubectl(t, "ok", "", true, args...); r.code != exitUsage || !strings.Contains(r.stderr, "--image is required") {
			t.Errorf("%v: exit %d %s", args, r.code, r.stderr)
		}
	}
	if r, _ := runKubectl(t, "ok", "1\nk:1\n", false, "install"); r.code != exitUsage || !strings.Contains(r.stderr, "--image is required") {
		t.Errorf("not a terminal: exit %d %s", r.code, r.stderr)
	}
}

func TestInstallAsk(t *testing.T) {
	// no dashboard, no Secret list, default schedule, no first scan, yes
	r, calls := runKubectl(t, "ok", "\nn\n\nn\ny\n", true, "install", "--image", "k:1")
	apply := callsOf(calls, "apply")
	if r.code != exitOK || len(apply) != 1 {
		t.Fatalf("exit %d, %d apply calls: %s", r.code, len(apply), r.stderr)
	}
	if apply[0].Stdin != mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule}) {
		t.Errorf("answers not applied:\n%s", apply[0].Stdin)
	}
	for _, s := range []string{"Also run the dashboard in the cluster?", "Let KubeSeek list Secrets?", "[Y/n]", "Scan schedule", "Continue? [y/N]"} {
		if !strings.Contains(r.stderr, s) {
			t.Errorf("stderr lacks %q: %s", s, r.stderr)
		}
	}
	if w, q := strings.Index(r.stderr, "Warning: if you answer no, most attack paths stay undetermined"), strings.Index(r.stderr, "Let KubeSeek list Secrets?"); w < 0 || w > q {
		t.Errorf("no warning before the Secret question: %s", r.stderr)
	}
	if !strings.Contains(r.stdout, "No Secret list: most attack paths stay undetermined") {
		t.Errorf("plan does not say there is no Secret list:\n%s", r.stdout)
	}
	if slices.ContainsFunc(callsOf(calls, "auth"), func(c kubectlCall) bool { return slices.Contains(c.Args, "secrets") }) {
		t.Error("checked the Secret permission that is not granted")
	}

	// a bad schedule is asked again; a flag is not asked
	r, calls = runKubectl(t, "ok", "daily\n30 1 * * *\nn\nyes\n", true, "install", "--image", "k:1", "--no-secrets", "--no-dashboard")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, `schedule: "30 1 * * *"`) {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "list Secrets?") || strings.Contains(r.stderr, "Warning: if you answer no") || strings.Contains(r.stderr, "dashboard") || !strings.Contains(r.stderr, `"daily" is not a cron schedule`) {
		t.Errorf("stderr: %s", r.stderr)
	}

	// a dashboard answered yes is applied and waited for
	r, calls = runKubectl(t, "ok", "y\ny\n\nn\ny\n", true, "install", "--image", "k:1")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, "kind: Deployment") ||
		len(callsOf(calls, "rollout")) != 1 {
		t.Errorf("dashboard answer not applied (exit %d): %s", r.code, r.stderr)
	}

	// Enter at the confirmation: nothing applied
	r, calls = runKubectl(t, "ok", "\ny\n\n\n\n", true, "install", "--image", "k:1")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 0 || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("exit %d, applied %d: %s", r.code, len(callsOf(calls, "apply")), r.stdout)
	}
	// end of input: no
	r, calls = runKubectl(t, "ok", "", true, "install", "--image", "k:1")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 0 {
		t.Errorf("end of input applied (exit %d)", r.code)
	}
}

func TestInstallSecretsAsked(t *testing.T) {
	// no default: Enter asks again, then y grants it
	r, calls := runKubectl(t, "ok", "\n\n\ny\n\nn\ny\n", true, "install", "--image", "k:1")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, "kubeseek-secrets-list") {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Count(r.stderr, "Let KubeSeek list Secrets? (no default: answer y or n) [y/n]") != 3 {
		t.Errorf("Enter did not ask again: %s", r.stderr)
	}

	// --yes on a terminal: only the Secret question, with its warning
	r, calls = runKubectl(t, "ok", "n\n", true, "install", "--image", "k:1", "--yes")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || strings.Contains(apply[0].Stdin, "kubeseek-secrets-list") {
		t.Fatalf("--yes, n: exit %d: %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "Warning: if you answer no") || strings.Contains(r.stderr, "dashboard") || strings.Contains(r.stderr, "Continue?") {
		t.Errorf("--yes asked: %s", r.stderr)
	}
	r, calls = runKubectl(t, "ok", "y\n", true, "install", "--agentless", "--yes")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, "kubeseek-secrets-list") {
		t.Errorf("agentless --yes, y: exit %d: %s", r.code, r.stderr)
	}

	// end of input before an answer: cancelled, nothing checked or applied
	r, calls = runKubectl(t, "ok", "\n", true, "install", "--image", "k:1", "--yes")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 0 || len(callsOf(calls, "auth")) != 0 || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("no answer (exit %d): %s", r.code, r.stdout)
	}

	// a flag is not asked, --yes or not
	for _, flag := range []string{"--secrets", "--no-secrets"} {
		r, _ = runKubectl(t, "ok", "", true, "install", "--image", "k:1", "--yes", flag)
		if r.code != exitOK || strings.Contains(r.stderr, "list Secrets?") || strings.Contains(r.stderr, "Warning: if you answer no") {
			t.Errorf("%s asked (exit %d): %s", flag, r.code, r.stderr)
		}
	}
}

func TestInstallFails(t *testing.T) {
	for _, c := range []struct {
		mode string
		args []string
		code int
		want []string
	}{
		{"missing", nil, exitRuntime, []string{"kubectl not found", "KUBESEEK_KUBECTL", "--dry-run"}},
		{"nocontext", nil, exitRuntime, []string{"kubectl has no cluster to use", "current-context is not set", "get-contexts"}},
		{"down", nil, exitRuntime, []string{"cannot check permissions", "connection refused"}},
		{"deny", nil, exitRuntime, []string{"you lack permissions", "create clusterrolebindings", "cluster admin"}},
		{"nosecret", nil, exitRuntime, []string{"list secrets (needed to grant it to KubeSeek; or --no-secrets)"}},
		{"nosecret", []string{"--no-secrets"}, exitOK, nil},
		{"applyfail", nil, exitRuntime, []string{"Forbidden", "kubectl failed (exit 1)"}},
	} {
		args := []string{"install", "--image", "k:1", "--yes"}
		if !slices.Contains(c.args, "--no-secrets") {
			args = append(args, "--secrets")
		}
		r, calls := runKubectl(t, c.mode, "", false, append(args, c.args...)...)
		if r.code != c.code {
			t.Errorf("%s %v: exit %d, want %d: %s", c.mode, c.args, r.code, c.code, r.stderr)
		}
		for _, s := range c.want {
			if !strings.Contains(r.stderr, s) {
				t.Errorf("%s: stderr lacks %q: %s", c.mode, s, r.stderr)
			}
		}
		if c.code != exitOK && c.mode != "applyfail" && len(callsOf(calls, "apply")) != 0 {
			t.Errorf("%s: applied", c.mode)
		}
	}
	r, _ := runKubectl(t, "existing", "", false, "install", "--image", "k:1", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "already installed") {
		t.Errorf("existing install not said (exit %d):\n%s", r.code, r.stdout)
	}
}

func TestInstallDashboard(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--dashboard", "--exclude-self",
		"--storage-class", "local-path", "--context", "prod")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	apply := callsOf(calls, "apply")
	want := mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, secrets: true, dashboard: true, excludeSelf: true, storageClass: "local-path"})
	if len(apply) != 1 || apply[0].Stdin != want {
		t.Fatalf("%d apply calls, or not the dashboard render", len(apply))
	}
	var canI []string
	for _, c := range callsOf(calls, "auth") {
		canI = append(canI, strings.Join(c.Args[4:], " "))
	}
	for _, s := range []string{"create deployments.apps -n kubeseek", "create services -n kubeseek"} {
		if !slices.Contains(canI, s) {
			t.Errorf("no can-i %q in %q", s, canI)
		}
	}
	ro := callsOf(calls, "rollout")
	if len(ro) != 1 || !slices.Contains(ro[0].Args, "deployment/kubeseek-dashboard") {
		t.Errorf("rollout: %v", ro)
	}
	for _, s := range []string{"Dashboard: yes", "left out of the results", "StorageClass local-path", "kubeseek dashboard --context prod"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "StorageClass:") || strings.Contains(r.stdout, "Pending") {
		t.Errorf("warned about an existing StorageClass:\n%s", r.stdout)
	}

	// no default StorageClass: said before applying
	r, _ = runKubectl(t, "nostorage", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--dashboard")
	if r.code != exitOK || !strings.Contains(r.stdout, "no default StorageClass") {
		t.Errorf("no warning without a default StorageClass (exit %d):\n%s", r.code, r.stdout)
	}
	r, _ = runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--storage-class", "missing-class")
	if r.code != exitOK || !strings.Contains(r.stdout, "StorageClass missing-class does not exist") {
		t.Errorf("no warning for a missing StorageClass (exit %d):\n%s", r.code, r.stdout)
	}

	// the server does not come up: the Pending volume is named
	r, _ = runKubectl(t, "rolloutfail", "", false, "install", "--image", "k:1", "--yes", "--secrets", "--dashboard")
	for _, s := range []string{"dashboard server is not ready", "kubeseek-server-data is Pending", "describe pvc kubeseek-server-data", "--storage-class NAME"} {
		if r.code != exitRuntime || !strings.Contains(r.stderr, s) {
			t.Errorf("exit %d, stderr lacks %q: %s", r.code, s, r.stderr)
		}
	}
	if strings.Contains(r.stderr, "kubeseek-results is Pending") {
		t.Error("a Bound volume named Pending")
	}

	// without --dashboard, nothing of it
	_, calls = runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--yes", "--secrets")
	if len(callsOf(calls, "rollout")) != 0 || strings.Contains(callsOf(calls, "apply")[0].Stdin, "kubeseek-dashboard") {
		t.Error("the dashboard without --dashboard")
	}
}

func TestDashboardCmd(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "dashboard", "--port", "18080", "--context", "prod")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	pf := callsOf(calls, "port-forward")
	want := []string{"--context", "prod", "-n", "kubeseek", "port-forward", "--address", "127.0.0.1", "svc/kubeseek-dashboard", "18080:8080"}
	if len(pf) != 1 || !slices.Equal(pf[0].Args, want) {
		t.Errorf("port-forward: %v", pf)
	}
	if !strings.Contains(r.stdout, "http://127.0.0.1:18080") {
		t.Errorf("no address:\n%s", r.stdout)
	}

	r, calls = runKubectl(t, "nodash", "", false, "dashboard")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "no dashboard in this cluster") || !strings.Contains(r.stderr, "--dashboard") ||
		len(callsOf(calls, "port-forward")) != 0 {
		t.Errorf("no dashboard: exit %d: %s", r.code, r.stderr)
	}
	r, _ = runKubectl(t, "fwdfail", "", false, "dashboard")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "address already in use") || !strings.Contains(r.stderr, "--port 18080") {
		t.Errorf("failed forward: exit %d: %s", r.code, r.stderr)
	}
	r, _ = runKubectl(t, "missing", "", false, "dashboard")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubectl not found") {
		t.Errorf("no kubectl: exit %d: %s", r.code, r.stderr)
	}
}

func TestUninstall(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "uninstall", "--yes", "--context", "prod")
	del := callsOf(calls, "delete")
	if r.code != exitOK || len(del) != 1 {
		t.Fatalf("exit %d, %d delete calls: %s", r.code, len(del), r.stderr)
	}
	want := append([]string{"--context", "prod", "-n", "kubeseek", "delete", "--ignore-not-found"}, uninstallTargets...)
	if !slices.Equal(del[0].Args, want) {
		t.Errorf("delete:\n got %q\nwant %q", del[0].Args, want)
	}
	if !slices.Contains(del[0].Args, "deployment/kubeseek-dashboard") || !slices.Contains(del[0].Args, "service/kubeseek-dashboard") ||
		slices.Contains(del[0].Args, "pvc/kubeseek-server-data") {
		t.Errorf("uninstall does not remove the dashboard, or removes its data: %q", del[0].Args)
	}
	if !strings.Contains(r.stdout, "kubeseek-server-data") || !strings.Contains(r.stdout, "stay (--delete-results") || !strings.Contains(r.stdout, "Removed.") {
		t.Errorf("stdout:\n%s", r.stdout)
	}

	r, calls = runKubectl(t, "ok", "", false, "uninstall", "--yes", "--delete-results")
	if del := callsOf(calls, "delete"); r.code != exitOK || len(del) != 1 || !slices.Contains(del[0].Args, "namespace/kubeseek") {
		t.Errorf("--delete-results does not delete the namespace (exit %d)", r.code)
	}
	if !strings.Contains(r.stdout, "every scan result") {
		t.Errorf("no warning about the results:\n%s", r.stdout)
	}

	r, calls = runKubectl(t, "ok", "n\n", true, "uninstall")
	if r.code != exitOK || len(callsOf(calls, "delete")) != 0 || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("declined uninstall deleted (exit %d)", r.code)
	}
}

func TestRenderAgentlessManifests(t *testing.T) {
	y := mustRender(t, installSpec{agentless: true, group: defaultGroup, secrets: true})
	var got []string
	for _, r := range resources(y) {
		got = append(got, r.kind+" "+r.namespace+"/"+r.name)
	}
	want := []string{
		"Namespace /kubeseek",
		"ServiceAccount kubeseek/kubeseek-reader",
		"ClusterRole /kubeseek-read",
		"ClusterRoleBinding /kubeseek-read-group",
		"ClusterRole /kubeseek-secrets-list",
		"ClusterRoleBinding /kubeseek-secrets-list-group",
	}
	if !slices.Equal(got, want) {
		t.Errorf("agentless resources:\n got %q\nwant %q", got, want)
	}
	for _, forbidden := range []string{"kind: CronJob", "kind: PersistentVolumeClaim", "kind: Deployment", "name: kubeseek\n  namespace"} {
		if strings.Contains(y, forbidden) {
			t.Errorf("agentless render must not contain %q", forbidden)
		}
	}
	if strings.Count(y, "kind: Group") != 2 || strings.Count(y, "name: kubeseek-readers\n") != 2 {
		t.Errorf("agentless group subjects missing:\n%s", y)
	}
	// both bindings also bind the reader service account
	if strings.Count(y, "  - kind: ServiceAccount\n    name: kubeseek-reader\n    namespace: kubeseek\n") != 2 {
		t.Errorf("agentless service account subjects missing:\n%s", y)
	}

	// custom group and --no-secrets
	y = mustRender(t, installSpec{agentless: true, group: "security-auditors", secrets: false})
	got = nil
	for _, r := range resources(y) {
		got = append(got, r.kind+" "+r.namespace+"/"+r.name)
	}
	want = []string{"Namespace /kubeseek", "ServiceAccount kubeseek/kubeseek-reader", "ClusterRole /kubeseek-read", "ClusterRoleBinding /kubeseek-read-group"}
	if !slices.Equal(got, want) {
		t.Errorf("agentless --no-secrets resources:\n got %q\nwant %q", got, want)
	}
	if strings.Contains(y, "kubeseek-secrets-list") || strings.Contains(y, defaultGroup) || strings.Count(y, "name: security-auditors\n") != 1 {
		t.Errorf("custom group / --no-secrets mismatch:\n%s", y)
	}

	// validGroup checks: valid names, malformed names, and EKS reserved prefixes
	for _, tc := range []struct {
		g      string
		ok     bool
		prefix string
	}{
		{"kubeseek-readers", true, ""},
		{"sec/auditors:ro", true, ""},
		{"", false, ""},
		{"bad group", false, ""},
		{"bad\nkind: Pod", false, ""},
		{"-leading-dash", false, ""},
		{"system:masters", false, "system:"},
		{"SYSTEM:readers", false, "system:"},
		{"eks:my-group", false, "eks:"},
		{"aws:readers", false, "aws:"},
		{"amazon:readers", false, "amazon:"},
		{"iam:readers", false, "iam:"},
	} {
		ok, prefix := validGroup(tc.g)
		if ok != tc.ok || prefix != tc.prefix {
			t.Errorf("validGroup(%q) = (%v, %q), want (%v, %q)", tc.g, ok, prefix, tc.ok, tc.prefix)
		}
	}
}

func TestInstallAgentless(t *testing.T) {
	// --dry-run does not need kubectl or --image
	r, calls := runKubectl(t, "missing", "", false, "install", "--agentless", "--dry-run", "--group", "sec-team", "--no-secrets")
	if r.code != exitOK || len(calls) != 0 {
		t.Fatalf("agentless dry-run: exit %d, %d calls: %s", r.code, len(calls), r.stderr)
	}
	if want := mustRender(t, installSpec{agentless: true, group: "sec-team", secrets: false}); r.stdout != want {
		t.Errorf("agentless dry-run stdout mismatch:\n%s", r.stdout)
	}

	// incompatible flags and invalid groups are rejected (exit 2) without calling kubectl
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"install", "--agentless", "--image", "k:1"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--dashboard"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--no-dashboard"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--schedule", "@daily"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--storage-class", "gp3"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--network-policy"}, "cannot be combined with --agentless"},
		{[]string{"install", "--agentless", "--exclude-self"}, "cannot be combined with --agentless"},
		{[]string{"install", "--image", "k:1", "--group", "sec-team"}, "--group requires --agentless"},
		{[]string{"install", "--agentless", "--group", "system:masters"}, "reserved prefix"},
		{[]string{"install", "--agentless", "--group", "eks:readers"}, "reserved prefix"},
		{[]string{"install", "--agentless", "--group", "bad group"}, "not a valid group name"},
		{[]string{"install", "--agentless"}, "--yes"},
		{[]string{"uninstall", "--agentless", "--delete-results", "--yes"}, "cannot be combined with --agentless"},
	} {
		r, calls := runKubectl(t, "ok", "", false, tc.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) || len(calls) != 0 {
			t.Errorf("%v: exit %d, %d calls, stderr %q (want %q)", tc.args, r.code, len(calls), r.stderr, tc.want)
		}
	}

	// --yes on an EKS sign-in applies the ClusterRoles and bindings and
	// prints AWS next steps with the group filled in (no token)
	r, calls = runKubectl(t, "eks", "", false, "install", "--agentless", "--group", "sec-readers", "--yes", "--secrets")
	if r.code != exitOK {
		t.Fatalf("agentless --yes: exit %d: %s", r.code, r.stderr)
	}
	var canI []string
	for _, c := range callsOf(calls, "auth") {
		canI = append(canI, strings.Join(c.Args[2:], " "))
	}
	wantCanI := []string{
		"create namespaces",
		"create serviceaccounts -n kubeseek",
		"create clusterroles.rbac.authorization.k8s.io",
		"create clusterrolebindings.rbac.authorization.k8s.io",
		"list secrets --all-namespaces",
	}
	if !slices.Equal(canI, wantCanI) {
		t.Errorf("agentless can-i = %q, want %q", canI, wantCanI)
	}
	apply := callsOf(calls, "apply")
	if len(apply) != 1 || apply[0].Stdin != mustRender(t, installSpec{agentless: true, group: "sec-readers", secrets: true}) {
		t.Fatalf("agentless apply mismatch: %d calls", len(apply))
	}
	for _, s := range []string{
		"Mode: agentless",
		"Group: sec-readers",
		"ClusterRoleBinding",
		"kubeseek-read-group",
		"kubeseek-secrets-list:",
		"--kubernetes-groups sec-readers",
		"aws eks update-kubeconfig",
		"kubeseek uninstall --agentless",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("agentless stdout lacks %q:\n%s", s, r.stdout)
		}
	}

	if len(callsOf(calls, "create")) != 0 || strings.Contains(r.stdout, "kubeconfig for scans") {
		t.Errorf("EKS sign-in: a token was issued:\n%s", r.stdout)
	}

	// interactive ask only asks about Secrets and the kubeconfig (not dashboard or schedule)
	r, calls = runKubectl(t, "ok", "n\n\n\n\ny\n", true, "install", "--agentless")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 1 {
		t.Fatalf("agentless interactive: exit %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "dashboard") || strings.Contains(r.stderr, "schedule") || !strings.Contains(r.stderr, "list Secrets?") {
		t.Errorf("agentless interactive stderr unexpected: %s", r.stderr)
	}
	if strings.Contains(callsOf(calls, "apply")[0].Stdin, "kubeseek-secrets-list") {
		t.Error("agentless interactive declined secrets still applied secrets binding")
	}

	// existing agentless install reports update
	r, _ = runKubectl(t, "existing", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "already installed") {
		t.Errorf("existing agentless not reported:\n%s", r.stdout)
	}

	// agentless hints must suggest --agentless --dry-run (never --image IMAGE)
	r, _ = runKubectl(t, "ok", "", false, "install", "--agentless")
	if r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek install --agentless --dry-run") || strings.Contains(r.stderr, "--image IMAGE") {
		t.Errorf("agentless confirm hint wrong: %s", r.stderr)
	}
	r, _ = runKubectl(t, "deny", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek install --agentless --dry-run") || strings.Contains(r.stderr, "--image IMAGE") {
		t.Errorf("agentless deny hint wrong: %s", r.stderr)
	}
}

func TestUninstallAgentless(t *testing.T) {
	// no in-cluster install: deletes group bindings AND ClusterRoles
	r, calls := runKubectl(t, "ok", "", false, "uninstall", "--agentless", "--yes", "--context", "eks-prod")
	del := callsOf(calls, "delete")
	if r.code != exitOK || len(del) != 1 {
		t.Fatalf("uninstall --agentless: exit %d, %d delete calls: %s", r.code, len(del), r.stderr)
	}
	want := []string{
		"--context", "eks-prod", "-n", "kubeseek", "delete", "--ignore-not-found",
		"clusterrolebinding/kubeseek-secrets-list-group",
		"clusterrolebinding/kubeseek-read-group",
		"serviceaccount/kubeseek-reader",
		"clusterrole/kubeseek-secrets-list",
		"clusterrole/kubeseek-read",
	}
	if !slices.Equal(del[0].Args, want) {
		t.Errorf("delete:\n got %q\nwant %q", del[0].Args, want)
	}
	if strings.Contains(r.stdout, "kubeseek-results") {
		t.Errorf("agentless uninstall mentioned in-cluster results volume:\n%s", r.stdout)
	}

	// in-cluster SA bindings exist: deletes ONLY group bindings, keeps both ClusterRoles
	r, calls = runKubectl(t, "coexist-incluster", "", false, "uninstall", "--agentless", "--yes")
	del = callsOf(calls, "delete")
	if r.code != exitOK || len(del) != 1 {
		t.Fatalf("coexist-incluster: exit %d: %s", r.code, r.stderr)
	}
	wantOnlyBindings := []string{
		"-n", "kubeseek", "delete", "--ignore-not-found",
		"clusterrolebinding/kubeseek-secrets-list-group",
		"clusterrolebinding/kubeseek-read-group",
		"serviceaccount/kubeseek-reader",
	}
	if !slices.Equal(del[0].Args, wantOnlyBindings) {
		t.Errorf("coexist-incluster delete:\n got %q\nwant %q", del[0].Args, wantOnlyBindings)
	}
	if !strings.Contains(r.stdout, "in-cluster install still uses them") {
		t.Errorf("coexist-incluster stdout lacks kept notice:\n%s", r.stdout)
	}

	// in-cluster install without secrets: keeps kubeseek-read ClusterRole, deletes kubeseek-secrets-list ClusterRole
	r, calls = runKubectl(t, "coexist-incluster-nosecrets", "", false, "uninstall", "--agentless", "--yes")
	del = callsOf(calls, "delete")
	if r.code != exitOK || len(del) != 1 {
		t.Fatalf("coexist-incluster-nosecrets: exit %d: %s", r.code, r.stderr)
	}
	if !slices.Contains(del[0].Args, "clusterrole/kubeseek-secrets-list") || slices.Contains(del[0].Args, "clusterrole/kubeseek-read") {
		t.Errorf("coexist-incluster-nosecrets wrong roles deleted: %q", del[0].Args)
	}

	// in-cluster uninstall when agentless bindings exist: keeps both ClusterRoles
	r, calls = runKubectl(t, "coexist-agentless", "", false, "uninstall", "--yes")
	del = callsOf(calls, "delete")
	if r.code != exitOK || len(del) != 1 {
		t.Fatalf("coexist-agentless: exit %d: %s", r.code, r.stderr)
	}
	if slices.Contains(del[0].Args, "clusterrole/kubeseek-read") || slices.Contains(del[0].Args, "clusterrole/kubeseek-secrets-list") {
		t.Errorf("in-cluster uninstall deleted shared ClusterRoles while agentless bindings exist: %q", del[0].Args)
	}
	if !strings.Contains(r.stdout, "agentless group bindings still use them") {
		t.Errorf("coexist-agentless stdout lacks kept notice:\n%s", r.stdout)
	}

	// lookup failure while checking group bindings must abort rather than risk deleting shared ClusterRoles
	r, calls = runKubectl(t, "getcrbfail", "", false, "uninstall", "--yes")
	if r.code != exitRuntime || len(callsOf(calls, "delete")) != 0 || !strings.Contains(r.stderr, "Forbidden") {
		t.Errorf("in-cluster uninstall ignored clusterrolebinding lookup error: exit %d, deletes %d, stderr %q", r.code, len(callsOf(calls, "delete")), r.stderr)
	}
}

func TestRenderNodeSelector(t *testing.T) {
	y := mustRender(t, installSpec{
		image:        "123456789012.dkr.ecr.ap-northeast-2.amazonaws.com/kubeseek:1",
		schedule:     defaultSchedule,
		dashboard:    true,
		nodeSelector: map[string]string{"role": "scanner", "eks.amazonaws.com/compute-type": "ec2"},
	})
	wantCron := "          serviceAccountName: kubeseek\n          nodeSelector:\n            eks.amazonaws.com/compute-type: \"ec2\"\n            role: \"scanner\"\n"
	wantDash := "      serviceAccountName: kubeseek\n      nodeSelector:\n        eks.amazonaws.com/compute-type: \"ec2\"\n        role: \"scanner\"\n"
	if !strings.Contains(y, wantCron) {
		t.Errorf("cronjob missing nodeSelector:\n%s", y)
	}
	if !strings.Contains(y, wantDash) {
		t.Errorf("dashboard missing nodeSelector:\n%s", y)
	}

	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"eks.amazonaws.com/compute-type=ec2", true},
		{"disktype=ssd", true},
		{"empty-val=", true},
		{"noequals", false},
		{"=val", false},
		{"bad key=val", false},
		{"k=bad val", false},
		{"a/b/c=val", false},
		{"k=v\nkind: Pod", false},
	} {
		_, _, ok := parseNodeSelectors([]string{tc.in})
		if ok != tc.ok {
			t.Errorf("parseNodeSelectors(%q) ok = %v, want %v", tc.in, ok, tc.ok)
		}
	}
}

func TestInstallNodeSelectorAndEKSWarnings(t *testing.T) {
	// --node-selector usage checks
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"install", "--agentless", "--node-selector", "k=v"}, "cannot be combined with --agentless"},
		{[]string{"install", "--image", "k:1", "--node-selector", "badselector"}, "not a valid KEY=VALUE node selector"},
	} {
		r, calls := runKubectl(t, "ok", "", false, tc.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) || len(calls) != 0 {
			t.Errorf("%v: exit %d, %d calls, stderr %q (want %q)", tc.args, r.code, len(calls), r.stderr, tc.want)
		}
	}

	// --node-selector rendered and displayed in plan
	r, calls := runKubectl(t, "ok", "", false, "install", "--image", "k:1", "--dashboard", "--yes", "--secrets",
		"--node-selector", "eks.amazonaws.com/compute-type=ec2", "--node-selector", "workload=security")
	if r.code != exitOK {
		t.Fatalf("node-selector install failed (exit %d): %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "Node selector: eks.amazonaws.com/compute-type=ec2, workload=security") {
		t.Errorf("plan lacks node selector line:\n%s", r.stdout)
	}
	apply := callsOf(calls, "apply")
	if len(apply) != 1 || strings.Count(apply[0].Stdin, "nodeSelector:") != 2 {
		t.Errorf("expected nodeSelector in CronJob and Deployment, got:\n%s", apply[0].Stdin)
	}

	// default EBS StorageClass without CSIDriver warns before applying
	r, _ = runKubectl(t, "ebsnocsi", "", false, "install", "--image", "k:1", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "CSIDriver ebs.csi.aws.com is missing") {
		t.Errorf("missing EBS CSI warning:\n%s", r.stdout)
	}
	// default EBS StorageClass WITH CSIDriver does not warn
	r, _ = runKubectl(t, "ebswithcsi", "", false, "install", "--image", "k:1", "--yes", "--secrets")
	if r.code != exitOK || strings.Contains(r.stdout, "ebs.csi.aws.com is missing") {
		t.Errorf("unexpected EBS CSI warning when driver exists:\n%s", r.stdout)
	}
	// default EBS StorageClass using legacy beta annotation without CSIDriver also warns
	r, _ = runKubectl(t, "ebsbetanocsi", "", false, "install", "--image", "k:1", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "CSIDriver ebs.csi.aws.com is missing") {
		t.Errorf("missing EBS CSI warning for beta default StorageClass:\n%s", r.stdout)
	}
	// chosen --storage-class using legacy kubernetes.io/aws-ebs without CSIDriver warns
	r, _ = runKubectl(t, "ebsgp3nocsi", "", false, "install", "--image", "k:1", "--storage-class", "gp3", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "CSIDriver ebs.csi.aws.com is missing") {
		t.Errorf("missing EBS CSI warning for explicit --storage-class:\n%s", r.stdout)
	}

	// Pod scheduled on Fargate node after apply emits EBS warning
	r, _ = runKubectl(t, "fargate", "", false, "install", "--image", "k:1", "--dashboard", "--yes", "--secrets")
	if r.code != exitOK || !strings.Contains(r.stdout, "kubeseek-dashboard-abc") || !strings.Contains(r.stdout, "EKS Fargate") || !strings.Contains(r.stdout, "--node-selector") {
		t.Errorf("missing Fargate EBS warning:\n%s", r.stdout)
	}

	// Dashboard rollout failure on Fargate includes Fargate hint
	r, _ = runKubectl(t, "fargaterolloutfail", "", false, "install", "--image", "k:1", "--dashboard", "--yes", "--secrets")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "Fargate node (kubeseek-dashboard-abc)") || !strings.Contains(r.stderr, "--node-selector") {
		t.Errorf("rolloutfail on Fargate lacks Fargate hint (exit %d):\n%s", r.code, r.stderr)
	}
}

// TestKubectlHints: no kubectl, the command of this computer's OS comes
// first, then the version note and the other ways.
func TestKubectlHints(t *testing.T) {
	a := &app{lang: "en"}
	for _, tc := range []struct {
		goos, goarch, first, skew string
	}{
		{"windows", "amd64", "winget install -e --id Kubernetes.kubectl", "this command installs the latest"},
		{"darwin", "arm64", "brew install kubectl", "this command installs the latest"},
		{"linux", "arm64", "/bin/linux/arm64/kubectl", "in place of $(curl ...)"},
	} {
		h := a.kubectlHints(tc.goos, tc.goarch)
		if len(h) != 3 || !strings.Contains(h[0][1], tc.first) || !strings.Contains(h[1][1], tc.skew) || !strings.Contains(h[2][1], "KUBESEEK_KUBECTL") {
			t.Errorf("%s: %q", tc.goos, h)
		}
	}
	if h := a.kubectlHints("freebsd", "amd64"); len(h) != 1 || !strings.Contains(h[0][1], "kubernetes.io/docs/tasks/tools") {
		t.Errorf("freebsd: %q", h)
	}
}
