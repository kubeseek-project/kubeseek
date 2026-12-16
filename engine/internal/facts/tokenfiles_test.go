package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// A running Pod's token volumes give host file rows with the kubelet path
// and the mode and owner the kubelet gives them; a stopped Pod gives none,
// a Pod of unknown run state an existence left unobserved.
func TestTokenFileRows(t *testing.T) {
	kubeAPI := map[string]any{"name": "kube-api-access-x", "projected": map[string]any{"defaultMode": wire.NewInt(420),
		"sources": []any{map[string]any{"serviceAccountToken": map[string]any{"path": "token"}}}}}
	mount := func(vol string) []any {
		return []any{map[string]any{"name": "c", "volumeMounts": []any{map[string]any{"name": vol, "mountPath": "/t"}}}}
	}
	pod := func(name string, spec map[string]any, status map[string]any) map[string]any {
		spec["nodeName"] = "n1"
		props := map[string]any{"spec": spec}
		if status != nil {
			props["status"] = status
		}
		return obj("Pod", "app", name, props)
	}
	node := obj("Node", "", "n1", map[string]any{})
	node["labels"] = map[string]any{"kubernetes.io/os": "linux"}
	sec := obj("Secret", "app", "web-token", map[string]any{"type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "web",
			"kubernetes.io/service-account.uid": "uid-web"}}})
	oc := clusterContext(t, map[string]any{}, node, obj("ServiceAccount", "app", "web", map[string]any{}), sec,
		pod("plain", map[string]any{"serviceAccountName": "web", "volumes": []any{kubeAPI}, "containers": mount("kube-api-access-x")}, running()),
		pod("user", map[string]any{"serviceAccountName": "web", "volumes": []any{kubeAPI}, "containers": mount("kube-api-access-x"),
			"securityContext": map[string]any{"runAsUser": wire.NewInt(1000), "fsGroup": wire.NewInt(2000)}}, running()),
		pod("legacy", map[string]any{"volumes": []any{map[string]any{"name": "t", "secret": map[string]any{"secretName": "web-token"}}},
			"containers": mount("t")}, running()),
		pod("done", map[string]any{"volumes": []any{kubeAPI}, "containers": mount("kube-api-access-x")}, map[string]any{"phase": "Succeeded"}),
		pod("nostatus", map[string]any{"volumes": []any{kubeAPI}, "containers": mount("kube-api-access-x")}, nil),
		pod("unmounted", map[string]any{"volumes": []any{kubeAPI}, "containers": mount("other")}, running()))
	rows := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.host_files").Rows
	byPod := map[string]map[string]any{}
	for _, r := range rows {
		if r["basis"] == TokenFileBasis {
			byPod[strOf(get(r, "pod_ref", "name"))] = r
		}
	}
	// legacy and plain read alike (same node, ServiceAccount, mode, owner
	// and existence): one row, named after the first Pod by UID
	if len(byPod) != 3 || byPod["plain"] != nil || byPod["done"] != nil || byPod["unmounted"] != nil {
		t.Fatalf("token rows: %v", byPod)
	}
	plainPath := "/var/lib/kubelet/pods/uid-plain/volumes/kubernetes.io~projected/kube-api-access-x/token"
	if got := TokenFilePaths(byPod["legacy"]); len(got) != 2 || got[1] != plainPath || len(byPod["legacy"]["pod_refs"].([]any)) != 2 {
		t.Fatalf("grouped members: %v", byPod["legacy"])
	}
	want := map[string][4]any{ // path, mode, uid, gid
		"user":   {"/var/lib/kubelet/pods/uid-user/volumes/kubernetes.io~projected/kube-api-access-x/token", "0640", int64(1000), int64(2000)},
		"legacy": {"/var/lib/kubelet/pods/uid-legacy/volumes/kubernetes.io~secret/t/token", "0644", int64(0), int64(0)},
	}
	for name, w := range want {
		r := byPod[name]
		tf, _ := r["token_file"].(map[string]any)
		if r["host_path"] != w[0] || tf["mode"] != w[1] || get(tf, "owner", "uid") != w[2] || get(tf, "owner", "gid") != w[3] ||
			r["exists"] != true || get(r, "service_account", "name") != "web" || r["purpose"] != TokenFilePurpose {
			t.Errorf("%s: %v", name, r)
		}
		uid, plugin, vol, ok := TokenFileOf(strOf(r["host_path"]))
		if !ok || uid != "uid-"+name || vol == "" || (plugin == "secret") != (name == "legacy") {
			t.Errorf("%s: parse %q %q %q %v", name, uid, plugin, vol, ok)
		}
	}
	if _, ok := byPod["nostatus"]["exists"]; ok {
		t.Errorf("an undecided run state leaves the existence unobserved: %v", byPod["nostatus"])
	}
	// token rows do not make a node count as covered by the host.files dataset
	marker := false
	for _, r := range rows {
		marker = marker || r["coverage"] == "node_not_covered_by_host_files"
	}
	if !marker {
		t.Error("n1 keeps its not-collected marker")
	}
}
