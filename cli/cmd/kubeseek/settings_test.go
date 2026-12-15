package main

import (
	"slices"
	"strings"
	"testing"
)

// deleteArgs are the arguments of the delete calls, one string each.
func deleteArgs(calls []kubectlCall) []string {
	var out []string
	for _, c := range callsOf(calls, "delete") {
		out = append(out, strings.Join(c.Args, " "))
	}
	return out
}

// verbOrder is the order of the kubectl verbs of calls, without get, auth
// and config.
func verbOrder(calls []kubectlCall) []string {
	var out []string
	for _, c := range calls {
		if v := c.verb(); v != "get" && v != "auth" && v != "config" {
			out = append(out, v)
		}
	}
	return out
}

func TestSettingsShow(t *testing.T) {
	r, calls := runKubectl(t, "set-full", "", false, "settings", "--context", "prod")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, s := range []string{"Settings now:", "Image", "k:1", "Scan time (UTC)", "0 3 * * *", "Dashboard", "on",
		"Node selector", "workload=security", "StorageClass", "local-path", "kubeseek settings --no-secrets"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if len(verbOrder(calls)) != 0 {
		t.Errorf("showing changed something: %v", verbOrder(calls))
	}
	get := callsOf(calls, "get")
	if len(get) != 1 || !slices.Contains(get[0].Args, "cronjob/kubeseek-scan") || !slices.Contains(get[0].Args, "clusterrolebinding/kubeseek-secrets-list") {
		t.Errorf("get: %v", get)
	}

	r, _ = runKubectl(t, "set-agentless", "", false, "settings", "--agentless")
	if r.code != exitOK || !strings.Contains(r.stdout, "sec-readers") || !strings.Contains(r.stdout, "Secret list permission") {
		t.Errorf("agentless show (exit %d):\n%s", r.code, r.stdout)
	}

	// nothing installed
	r, calls = runKubectl(t, "ok", "", false, "settings")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "not installed") || !strings.Contains(r.stderr, "kubeseek install --image IMAGE") {
		t.Errorf("not installed (exit %d): %s", r.code, r.stderr)
	}
	r, _ = runKubectl(t, "ok", "", false, "settings", "--agentless")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek install --agentless") {
		t.Errorf("agentless not installed (exit %d): %s", r.code, r.stderr)
	}
}

func TestSettingsUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"settings", "--secrets", "--no-secrets", "--yes"}, "--secrets and --no-secrets cannot be combined"},
		{[]string{"settings", "--node-selector", "a=b", "--no-node-selector", "--yes"}, "cannot be combined"},
		{[]string{"settings", "--agentless", "--image", "k:2", "--yes"}, "cannot be combined with --agentless"},
		{[]string{"settings", "--group", "team", "--yes"}, "--group requires --agentless"},
		{[]string{"settings", "--recreate-volumes", "--yes"}, "--recreate-volumes goes with --storage-class"},
		{[]string{"settings", "--schedule", "daily", "--yes"}, "not a cron schedule"},
		{[]string{"settings", "--image", "a b", "--yes"}, "not an image name"},
		{[]string{"settings", "--node-selector", "bad", "--yes"}, "node selector"},
		{[]string{"settings", "--no-secrets"}, "--yes"}, // a change, not a terminal
	} {
		r, calls := runKubectl(t, "set-basic", "", false, c.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.want) || len(calls) != 0 {
			t.Errorf("%v: exit %d, %d calls, stderr %q (want %q)", c.args, r.code, len(calls), r.stderr, c.want)
		}
	}
}

func TestSettingsSecretsOff(t *testing.T) {
	r, calls := runKubectl(t, "set-basic", "", false, "settings", "--no-secrets", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	apply := callsOf(calls, "apply")
	if len(apply) != 1 || apply[0].Stdin != mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, storageClass: "local-path", group: defaultGroup}) {
		t.Fatalf("apply is not the render of the new settings: %d calls", len(apply))
	}
	if got := deleteArgs(calls); len(got) != 1 || got[0] != "-n kubeseek delete --ignore-not-found clusterrolebinding/kubeseek-secrets-list clusterrole/kubeseek-secrets-list" {
		t.Errorf("delete: %q", got)
	}
	if !slices.Equal(verbOrder(calls), []string{"apply", "delete"}) {
		t.Errorf("order: %v", verbOrder(calls))
	}
	for _, s := range []string{"Settings to change:", "Secret list permission", "on", "→", "off", "Objects to delete:",
		"No Secret list: most attack paths stay undetermined", "Settings changed.", "from its next run"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "Image") {
		t.Errorf("an unchanged setting is listed:\n%s", r.stdout)
	}
	var canI []string
	for _, c := range callsOf(calls, "auth") {
		canI = append(canI, strings.Join(c.Args[2:], " "))
	}
	for _, s := range []string{"delete clusterrolebindings.rbac.authorization.k8s.io", "delete clusterroles.rbac.authorization.k8s.io"} {
		if !slices.Contains(canI, s) {
			t.Errorf("no can-i %q in %q", s, canI)
		}
	}
	if slices.Contains(canI, "list secrets --all-namespaces") {
		t.Error("checked the Secret list it takes away")
	}

	// asked on a terminal: n changes nothing, y does
	r, calls = runKubectl(t, "set-basic", "n\n", true, "settings", "--no-secrets")
	if r.code != exitOK || len(callsOf(calls, "apply")) != 0 || len(callsOf(calls, "delete")) != 0 || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("n (exit %d): %s", r.code, r.stdout)
	}
	r, calls = runKubectl(t, "set-basic", "y\n", true, "settings", "--no-secrets")
	if r.code != exitOK || len(callsOf(calls, "delete")) != 1 {
		t.Errorf("y (exit %d): %s", r.code, r.stderr)
	}

	// already so: nothing done
	r, calls = runKubectl(t, "set-basic", "", false, "settings", "--secrets", "--yes")
	if r.code != exitOK || !strings.Contains(r.stdout, "Nothing to change") || len(verbOrder(calls)) != 0 {
		t.Errorf("no change (exit %d): %s %v", r.code, r.stdout, verbOrder(calls))
	}
}

func TestSettingsSecretsOn(t *testing.T) {
	r, calls := runKubectl(t, "set-nosecrets", "", false, "settings", "--secrets", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	want := mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, secrets: true, storageClass: "local-path", group: defaultGroup})
	if apply := callsOf(calls, "apply"); len(apply) != 1 || apply[0].Stdin != want || !strings.Contains(want, "name: kubeseek-secrets-list\n") {
		t.Error("apply is not the render with the Secret list")
	}
	if len(callsOf(calls, "delete")) != 0 {
		t.Errorf("deleted: %q", deleteArgs(calls))
	}
	var canI []string
	for _, c := range callsOf(calls, "auth") {
		canI = append(canI, strings.Join(c.Args[2:], " "))
	}
	if !slices.Contains(canI, "list secrets --all-namespaces") {
		t.Errorf("Secret list not checked: %q", canI)
	}
	for _, s := range []string{"off", "→", "on", "this permission can read their values", "Settings changed."} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}

	r, calls = runKubectl(t, "set-agentless-nosecrets", "", false, "settings", "--agentless", "--secrets", "--yes")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 ||
		apply[0].Stdin != mustRender(t, installSpec{agentless: true, group: "sec-readers", secrets: true}) || len(callsOf(calls, "delete")) != 0 {
		t.Errorf("agentless on (exit %d): %s", r.code, r.stderr)
	}
}

func TestSettingsInCluster(t *testing.T) {
	// off: the dashboard and the NetworkPolicy go, the rest stays
	r, calls := runKubectl(t, "set-full", "", false, "settings", "--no-dashboard", "--no-network-policy", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	want := mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, secrets: true, excludeSelf: true,
		nodeSelector: map[string]string{"workload": "security"}, storageClass: "local-path", group: defaultGroup})
	if apply := callsOf(calls, "apply"); len(apply) != 1 || apply[0].Stdin != want {
		t.Fatalf("apply is not the render of the new settings")
	}
	if got := deleteArgs(calls); len(got) != 1 || got[0] != "-n kubeseek delete --ignore-not-found deployment/kubeseek-dashboard service/kubeseek-dashboard networkpolicy/kubeseek-api-only" {
		t.Errorf("delete: %q", got)
	}
	if len(callsOf(calls, "rollout")) != 0 || !strings.Contains(r.stdout, "kubeseek-server-data stays") {
		t.Errorf("dashboard off:\n%s", r.stdout)
	}

	// on, and other values: applied, nothing deleted, the dashboard waited for
	r, calls = runKubectl(t, "set-basic", "", false, "settings", "--dashboard", "--image", "k:2", "--schedule", "0 2 * * *",
		"--exclude-self", "--node-selector", "pool=sec", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	want = mustRender(t, installSpec{image: "k:2", schedule: "0 2 * * *", secrets: true, dashboard: true, excludeSelf: true,
		nodeSelector: map[string]string{"pool": "sec"}, storageClass: "local-path", group: defaultGroup})
	if apply := callsOf(calls, "apply"); len(apply) != 1 || apply[0].Stdin != want {
		t.Errorf("apply is not the render of the new settings")
	}
	if len(callsOf(calls, "delete")) != 0 || len(callsOf(calls, "rollout")) != 1 {
		t.Errorf("calls: %v", verbOrder(calls))
	}
	for _, s := range []string{"k:1", "k:2", "0 2 * * *", "pool=sec"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}

	// the node selector and --exclude-self removed
	r, calls = runKubectl(t, "set-full", "", false, "settings", "--no-node-selector", "--no-exclude-self", "--yes")
	want = mustRender(t, installSpec{image: "k:1", schedule: defaultSchedule, secrets: true, dashboard: true, networkPolicy: true,
		storageClass: "local-path", group: defaultGroup})
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || apply[0].Stdin != want {
		t.Errorf("removal not applied (exit %d): %s", r.code, r.stderr)
	}
}

func TestSettingsStorageClass(t *testing.T) {
	// an existing volume: only with --recreate-volumes
	r, calls := runKubectl(t, "set-basic", "", false, "settings", "--storage-class", "fast", "--yes")
	if r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek-results") || !strings.Contains(r.stderr, "--storage-class fast --recreate-volumes") ||
		len(verbOrder(calls)) != 0 {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}

	r, calls = runKubectl(t, "set-full", "", false, "settings", "--storage-class", "fast", "--recreate-volumes", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if got := deleteArgs(calls); len(got) != 1 || got[0] != "-n kubeseek delete --ignore-not-found --wait=true --timeout=2m deployment/kubeseek-dashboard persistentvolumeclaim/kubeseek-results persistentvolumeclaim/kubeseek-server-data" {
		t.Errorf("delete: %q", got)
	}
	if !slices.Equal(verbOrder(calls), []string{"delete", "apply", "rollout"}) {
		t.Errorf("order: %v", verbOrder(calls))
	}
	if apply := callsOf(calls, "apply"); len(apply) != 1 || strings.Count(apply[0].Stdin, "storageClassName: fast\n") != 2 {
		t.Error("the volumes are not made with the new StorageClass")
	}
	if !strings.Contains(r.stdout, "their scan results and server data are lost") {
		t.Errorf("no warning:\n%s", r.stdout)
	}

	// a volume still in use: the command fails before applying
	r, calls = runKubectl(t, "set-busy", "", false, "settings", "--storage-class", "fast", "--recreate-volumes", "--yes")
	if r.code != exitRuntime || len(callsOf(calls, "apply")) != 0 || !strings.Contains(r.stderr, "scan Job may still use the volume") {
		t.Errorf("busy (exit %d): %s", r.code, r.stderr)
	}
}

func TestSettingsAgentless(t *testing.T) {
	r, calls := runKubectl(t, "set-agentless", "", false, "settings", "--agentless", "--no-secrets", "--yes")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if apply := callsOf(calls, "apply"); len(apply) != 1 || apply[0].Stdin != mustRender(t, installSpec{agentless: true, group: "sec-readers"}) {
		t.Error("apply is not the render of the new settings")
	}
	if got := deleteArgs(calls); len(got) != 1 || got[0] != "delete --ignore-not-found clusterrolebinding/kubeseek-secrets-list-group clusterrole/kubeseek-secrets-list" {
		t.Errorf("delete: %q", got)
	}

	// the in-cluster install still uses the ClusterRole: it stays
	r, calls = runKubectl(t, "set-agentless-coexist", "", false, "settings", "--agentless", "--no-secrets", "--yes")
	if got := deleteArgs(calls); r.code != exitOK || len(got) != 1 || got[0] != "delete --ignore-not-found clusterrolebinding/kubeseek-secrets-list-group" {
		t.Errorf("coexist delete (exit %d): %q", r.code, got)
	}
	if !strings.Contains(r.stdout, "clusterrole/kubeseek-secrets-list") {
		t.Errorf("kept role not said:\n%s", r.stdout)
	}

	// another group
	r, calls = runKubectl(t, "set-agentless", "", false, "settings", "--agentless", "--group", "new-team", "--yes")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || apply[0].Stdin != mustRender(t, installSpec{agentless: true, group: "new-team", secrets: true}) {
		t.Errorf("group (exit %d): %s", r.code, r.stderr)
	}
	if len(callsOf(calls, "delete")) != 0 || !strings.Contains(r.stdout, "sec-readers") || !strings.Contains(r.stdout, "new-team") {
		t.Errorf("group change:\n%s", r.stdout)
	}
}
