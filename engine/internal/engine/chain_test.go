package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Synthetic end-to-end fixtures for built-in scenario chains: a small
// cluster written as a collector snapshot, evaluated through the real YAML
// call flow (candidates, steps, links, states) of a built-in definition.

func synObj(api, kind, ns, name string, props map[string]any, labels map[string]any, owners ...any) map[string]any {
	if labels == nil {
		labels = map[string]any{}
	}
	if owners == nil {
		owners = []any{}
	}
	return map[string]any{"api_version": api, "kind": kind, "namespace": ns, "name": name, "uid": "uid-" + strings.ToLower(kind) + "-" + name,
		"resource_version": "1", "id": "id-" + strings.ToLower(kind) + "-" + ns + "-" + name, "type": "K8S::" + kind, "properties": props,
		"source_refs": []any{"x"}, "snapshot_id": "syn", "execution_verified": false, "labels": labels, "owner_references": owners,
		"observation_status": "KNOWN"}
}

func owner(kind, name string) map[string]any {
	return map[string]any{"kind": kind, "name": name, "uid": "uid-" + strings.ToLower(kind) + "-" + name, "controller": true}
}

func runningStatus(ip string) map[string]any {
	return map[string]any{"phase": "Running", "podIP": ip, "conditions": []any{
		map[string]any{"type": "PodScheduled", "status": "True"}, map[string]any{"type": "Initialized", "status": "True"},
		map[string]any{"type": "ContainersReady", "status": "True"}, map[string]any{"type": "Ready", "status": "True"}}}
}

func synPod(ns, name, node, sa, ip string, owners ...any) map[string]any {
	spec := map[string]any{"nodeName": node, "serviceAccountName": sa, "automountServiceAccountToken": true,
		"volumes": []any{map[string]any{"name": "kube-api-access", "projected": map[string]any{"sources": []any{
			map[string]any{"serviceAccountToken": map[string]any{"path": "token", "expirationSeconds": wire.NewInt(3607)}},
			map[string]any{"configMap": map[string]any{"name": "kube-root-ca.crt"}}}}}},
		"containers": []any{map[string]any{"name": "main", "image": "registry.example/app:1",
			"volumeMounts":    []any{map[string]any{"name": "kube-api-access", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true}},
			"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": wire.NewInt(1000), "allowPrivilegeEscalation": false}}}}
	return synObj("v1", "Pod", ns, name, map[string]any{"spec": spec, "status": runningStatus(ip)}, map[string]any{"app": name}, owners...)
}

// synSnapshot seals a collector snapshot with the given inventory rows and
// marks every listed kind as a complete collection.
func synSnapshot(t *testing.T, kinds []string, rows ...any) *observation.Context {
	t.Helper()
	return synSnapshotWith(t, kinds, map[string]any{}, rows...)
}

// synSnapshotWith also carries collector datasets.
func synSnapshotWith(t *testing.T, kinds []string, datasets map[string]any, rows ...any) *observation.Context {
	t.Helper()
	cols := map[string]any{}
	for _, k := range kinds {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	// the API server's observed --authorization-mode (Node,RBAC): without it an
	// RBAC denial is not decisive
	ds := map[string]any{"components.process_arguments": map[string]any{"items": []any{map[string]any{
		"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"},
		"values": map[string]any{"authorization-mode": "Node,RBAC"}}}}}
	for k, v := range datasets {
		if v == nil {
			delete(ds, k) // a fixture without that observation
			continue
		}
		ds[k] = v
	}
	datasets = ds
	// the fixtures' Pods state no resources: make that explicit so their
	// resource accounting is observed, as a collector's quota charge
	// would show
	for _, r := range rows {
		rm, _ := r.(map[string]any)
		if rm["kind"] != "Pod" {
			continue
		}
		props, _ := rm["properties"].(map[string]any)
		spec, _ := props["spec"].(map[string]any)
		for _, k := range []string{"containers", "initContainers"} {
			cs, _ := spec[k].([]any)
			for _, c := range cs {
				if cm, ok := c.(map[string]any); ok {
					if _, has := cm["resources"]; !has {
						cm["resources"] = map[string]any{}
					}
				}
			}
		}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "syn", "cluster_id": "syn-cluster", "collected_at": "2026-01-01T00:00:00Z",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": datasets,
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// runBuiltin evaluates one built-in path under both configuration models
// and keeps every candidate trace.
func runBuiltin(t *testing.T, oc *observation.Context, def, path string) *PathRun {
	t.Helper()
	return runBuiltinOpt(t, oc, def, path, Options{})
}

// runBuiltinOpt is runBuiltin with extra options (models, plan, budget and
// trace retention are set here).
func runBuiltinOpt(t *testing.T, oc *observation.Context, def, path string, opt Options) *PathRun {
	t.Helper()
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sp := filepath.Join(dir, "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:`+def+`","path_id":"`+path+`"}]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	opt.Models, opt.Started, opt.ModelPlan, opt.RetainAll = models, time.Now(), plan, true
	if opt.MaxCandidates == 0 {
		opt.MaxCandidates = 256
	}
	r, err := Execute(context.Background(), oc, cat, sel, opt)
	if err != nil {
		t.Fatal(err)
	}
	return r.Definitions[0].Paths[0]
}

// stepOutcomes summarizes, per model, how far each candidate got: the
// first step that is not T with its reason, or "T" when all steps hold.
func stepOutcomes(pr *PathRun) map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, mr := range pr.Models {
		m := map[string]int{}
		for _, c := range mr.Candidates {
			key := "T"
			for _, s := range c.Steps {
				if s.Result.Value != evaluate.True {
					key = s.Step + ":" + s.Action + "=" + s.Result.Value.Letter() + ":" + leafReason(s.Result)
					break
				}
			}
			if key == "T" && c.Result.Value != evaluate.True {
				key = "path=" + c.Result.Value.Letter() + ":" + leafReason(c.Result)
			}
			m[key]++
		}
		out[mr.Profile.ID] = m
	}
	return out
}

// leafReason follows non-true operands to the first deciding leaf.
func leafReason(r *evaluate.Result) string {
	for depth := 0; depth < 40 && r != nil; depth++ {
		var next *evaluate.Result
		for _, op := range r.Operands {
			if op != nil && op.Value != evaluate.True {
				next = op
				break
			}
		}
		if next == nil {
			return r.Reason
		}
		r = next
	}
	return r.Reason
}

var synKinds = []string{"K8S::core::Pod", "K8S::core::Node", "K8S::core::Namespace", "K8S::core::ServiceAccount", "K8S::core::Secret",
	"K8S::core::Service", "K8S::core::Endpoints", "K8S::core::ConfigMap", "K8S::core::ResourceQuota", "K8S::core::LimitRange", "K8S::core::Event",
	"K8S::rbac.authorization.k8s.io::Role", "K8S::rbac.authorization.k8s.io::RoleBinding",
	"K8S::rbac.authorization.k8s.io::ClusterRole", "K8S::rbac.authorization.k8s.io::ClusterRoleBinding",
	"K8S::networking.k8s.io::NetworkPolicy", "K8S::apps::Deployment", "K8S::apps::ReplicaSet", "K8S::apps::DaemonSet",
	"K8S::apps::StatefulSet", "K8S::batch::Job", "K8S::batch::CronJob", "K8S::core::ReplicationController",
	"K8S::admissionregistration.k8s.io::ValidatingWebhookConfiguration", "K8S::admissionregistration.k8s.io::MutatingWebhookConfiguration",
	"K8S::admissionregistration.k8s.io::ValidatingAdmissionPolicy", "K8S::admissionregistration.k8s.io::ValidatingAdmissionPolicyBinding",
	"K8S::admissionregistration.k8s.io::MutatingAdmissionPolicy", "K8S::admissionregistration.k8s.io::MutatingAdmissionPolicyBinding",
	"K8S::scheduling.k8s.io::PriorityClass", "K8S::apiextensions.k8s.io::CustomResourceDefinition"}

// daemonsetCluster: an observed foothold whose ServiceAccount may create
// DaemonSets in its namespace, two worker nodes, and a victim Deployment.
func daemonsetCluster(t *testing.T, victimNodes ...string) *observation.Context {
	ns := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	n2 := synObj("v1", "Node", "", "n2", synNodeProps("10.0.0.12"), map[string]any{"kubernetes.io/hostname": "n2"})
	sa := synObj("v1", "ServiceAccount", "app", "deployer", map[string]any{}, nil)
	foot := synPod("app", "foothold", "n1", "deployer", "10.244.1.10")
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "app", "ds-create", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"daemonsets"}, "verbs": []any{"create"}}}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "ds-create", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "ds-create"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "deployer", "namespace": "app"}}}, nil)
	dep := synObj("apps/v1", "Deployment", "app", "shop", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(int64(len(victimNodes)))}}, nil)
	rs := synObj("apps/v1", "ReplicaSet", "app", "shop-1", map[string]any{}, nil, owner("Deployment", "shop"))
	rows := []any{ns, n1, n2, sa, foot, role, rb, dep, rs}
	for i, n := range victimNodes {
		rows = append(rows, synPod("app", "shop-1-"+n, n, "default", "10.244.2."+string(rune('1'+i)), owner("ReplicaSet", "shop-1")))
	}
	rows = append(rows, synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil))
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, synKinds, rows...)
}

// apiServerObjects: the default/kubernetes Service and its Endpoints (the
// API server endpoint as every cluster publishes it).
func apiServerObjects() []any {
	dns := synObj("v1", "Namespace", "", "default", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "default"})
	svc := synObj("v1", "Service", "default", "kubernetes", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.1",
		"ports": []any{map[string]any{"name": "https", "port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(6443)}}}}, nil)
	ep := synObj("v1", "Endpoints", "default", "kubernetes", map[string]any{"subsets": []any{map[string]any{
		"addresses": []any{map[string]any{"ip": "10.0.0.10"}},
		"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(6443), "protocol": "TCP"}}}}}, nil)
	return []any{dns, svc, ep}
}
func synNodeProps(ip string) map[string]any {
	return map[string]any{"spec": map[string]any{}, "status": map[string]any{
		"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
		"addresses":   []any{map[string]any{"type": "InternalIP", "address": ip}},
		"allocatable": map[string]any{"cpu": "4", "memory": "8Gi", "pods": "110"},
		"nodeInfo":    map[string]any{"kubeletVersion": "v1.36.6", "containerRuntimeVersion": "containerd://2.1.0"}}}
}
func synOutcome(pr *PathRun, model string) map[string]int {
	return stepOutcomes(pr)[model]
}

// KubeSeek-053/p003 through the built-in YAML: foothold token → API →
// DaemonSet on a two-node set (select: ALL executions, emit per node) →
// resource consumption. Without explicit consumption criteria the last
// step stays U; a single-node set is refuted by sets.distinct_nodes.
func TestKubeSeek053ResourceChain(t *testing.T) {
	pr := runBuiltin(t, daemonsetCluster(t, "n1", "n2"), "KubeSeek-053", "p003")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("path must stay U without consumption criteria, got %s %s", pr.Result.Value.Letter(), pr.Result.Reason)
	}
	for _, m := range []string{"general-v1", "vulnerable-v1"} {
		o := synOutcome(pr, m)
		if o["s04:consume_node_resources=U:resource_consumption_criteria_not_provided"] == 0 {
			t.Fatalf("%s: the chain must reach consume_node_resources: %v", m, o)
		}
		if o["s03:deploy_daemonset=F:node_set_too_small"] == 0 {
			t.Fatalf("%s: single-node sets must be refuted: %v", m, o)
		}
		for k := range o {
			if k == "T" {
				t.Fatalf("%s: no candidate may be T without criteria", m)
			}
		}
	}
	// the consumption step received the whole execution set
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			for _, s := range c.Steps {
				if s.Action != "consume_node_resources" {
					continue
				}
				members, complete, _, ok := setMembers(s.ResolvedInputs["executions"])
				if !ok || !complete || len(members) != 2 {
					t.Fatalf("executions must be the complete two-node result set, got %v", s.ResolvedInputs["executions"])
				}
			}
		}
	}
}

// Without the DaemonSet permission the deploy step refutes every candidate.
func TestKubeSeek053WithoutPermissionIsFalse(t *testing.T) {
	oc := daemonsetCluster(t, "n1", "n2")
	var rows []any
	for _, r := range oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any) {
		if m := r.(map[string]any); m["kind"] == "RoleBinding" {
			continue
		}
		rows = append(rows, r)
	}
	pr := runBuiltin(t, synSnapshot(t, synKinds, rows...), "KubeSeek-053", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("no DaemonSet permission must give F, got %s %s %v", pr.Result.Value.Letter(), pr.Result.Reason, stepOutcomes(pr))
	}
}

// templateCluster: an operator (foothold editor) may update the Deployment
// whose template runs as `deployer`, which may create DaemonSets.
func templateCluster(t *testing.T) *observation.Context {
	oc := daemonsetCluster(t, "n1", "n2")
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	var kept []any
	for _, r := range rows {
		if m := r.(map[string]any); m["kind"] == "Deployment" {
			continue
		}
		kept = append(kept, r)
	}
	tmplSpec := map[string]any{"serviceAccountName": "deployer", "automountServiceAccountToken": true,
		"containers": []any{map[string]any{"name": "main", "image": "registry.example/app:1"}}}
	dep := synObj("apps/v1", "Deployment", "app", "shop", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(2),
		"selector": map[string]any{"matchLabels": map[string]any{"app": "shop"}},
		"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "shop"}}, "spec": tmplSpec}}}, nil)
	editor := synObj("v1", "ServiceAccount", "app", "editor", map[string]any{}, nil)
	edPod := synPod("app", "editor-pod", "n2", "editor", "10.244.1.20")
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "app", "dep-edit", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"deployments"}, "verbs": []any{"get", "update", "patch"}}}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "dep-edit", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "dep-edit"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "editor", "namespace": "app"}}}, nil)
	kept = append(kept, dep, editor, edPod, role, rb)
	return synSnapshot(t, synKinds, kept...)
}

// KubeSeek-060/p001 shares the DaemonSet → consumption tail with KubeSeek-053: a
// template injection runs as `deployer`, whose token deploys the DaemonSet.
func TestKubeSeek060SharesResourceChain(t *testing.T) {
	pr := runBuiltin(t, templateCluster(t), "KubeSeek-060", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("path must stay U without consumption criteria, got %s %s", pr.Result.Value.Letter(), pr.Result.Reason)
	}
	for _, m := range []string{"general-v1", "vulnerable-v1"} {
		o := synOutcome(pr, m)
		if o["s05:consume_node_resources=U:resource_consumption_criteria_not_provided"] == 0 || o["T"] != 0 {
			t.Fatalf("%s: the template chain must reach the shared consumption step: %v", m, o)
		}
	}
}

// staticCluster: a foothold on n1 mounts the node's static Pod directory
// (writable unless readOnly), whose manifest file host.files observes;
// n1's kubelet staticPodPath is observed when kubeletPath is non-nil.
func staticCluster(t *testing.T, readOnly bool, kubeletPath *string, fileMode string, fileUID int64) *observation.Context {
	ns := synObj("v1", "Namespace", "", "ops", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "ops"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	sa := synObj("v1", "ServiceAccount", "ops", "default", map[string]any{}, nil)
	pod := synPod("ops", "agent", "n1", "default", "10.244.1.30")
	spec := pod["properties"].(map[string]any)["spec"].(map[string]any)
	spec["volumes"] = append(spec["volumes"].([]any), map[string]any{"name": "manifests",
		"hostPath": map[string]any{"path": "/etc/kubernetes/manifests", "type": "Directory"}})
	ctr := spec["containers"].([]any)[0].(map[string]any)
	ctr["volumeMounts"] = append(ctr["volumeMounts"].([]any), map[string]any{"name": "manifests", "mountPath": "/host/manifests", "readOnly": readOnly})
	oc := synSnapshotWith(t, synKinds, map[string]any{"host.files": map[string]any{
		"collection": map[string]any{"status": "complete", "coverage": "complete", "fields_complete": true},
		"items": []any{map[string]any{"metadata": map[string]any{"name": "scheduler-manifest", "uid": "hf-1"}, "node_uid": "uid-node-n1",
			"path": "/etc/kubernetes/manifests/kube-scheduler.yaml", "exists": true, "mode": fileMode, "owner": map[string]any{"uid": wire.NewInt(fileUID), "gid": wire.NewInt(fileUID)},
			"labels":     map[string]any{"purpose": "scheduler_manifest", "node_role": "control-plane"},
			"resolution": map[string]any{"status": "resolved"}}}}},
		ns, n1, sa, pod)
	if kubeletPath != nil {
		for _, r := range oc.Snapshot.Resources {
			if r.Ref.Kind == "Node" {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": map[string]any{
					"state": "PRESENT", "value": map[string]any{"field_states": map[string]any{"staticPodPath": "PRESENT"},
						"settings": map[string]any{"staticPodPath": *kubeletPath}}}}}
			}
		}
	}
	return oc
}

// KubeSeek-044/p001 through the built-in YAML: host write → static manifest →
// kubelet static Pod. General: the write needs observed DAC and stays U
// while LSM/ACL are unobserved. Vulnerable: the path's HOST_WRITE_ACCESS
// assumption bridges only that gap, never a read-only mount or a DAC
// denial. The static Pod step is decided by the node's own staticPodPath.
func TestKubeSeek044StaticPodChain(t *testing.T) {
	dir := "/etc/kubernetes/manifests"
	other := "/etc/kubelet.d"
	steps := func(oc *observation.Context) (*PathRun, map[string]map[string]int) {
		pr := runBuiltin(t, oc, "KubeSeek-044", "p001")
		return pr, allSteps(pr)
	}
	want := func(name string, pr *PathRun, s map[string]map[string]int, path evaluate.Value, general, vulnerable string) {
		t.Helper()
		if pr.Result.Value != path || s["general-v1"][general] != 1 || s["vulnerable-v1"][vulnerable] != 1 {
			t.Fatalf("%s: path %s, steps %v", name, pr.Result.Value.Letter(), s)
		}
	}
	pr, s := steps(staticCluster(t, false, &dir, "0644", 1000))
	want("DAC permits", pr, s, evaluate.True,
		"s01=U:lsm_and_acl_not_observed | s02=U:lsm_and_acl_not_observed | s03=T:complete_all",
		"s01=T:complete_all | s02=T:complete_all | s03=T:complete_all")
	for _, mr := range pr.Models {
		if mr.Profile.ID == "vulnerable-v1" && !has(mr.Result.Assumptions, "HOST_WRITE_ACCESS") {
			t.Fatalf("the vulnerable write must record HOST_WRITE_ACCESS: %v", mr.Result.Assumptions)
		}
		if mr.Profile.ID == "general-v1" && len(mr.Result.Assumptions) > 0 {
			t.Fatalf("general uses no assumption: %v", mr.Result.Assumptions)
		}
	}
	// staticPodPath unobserved: the path's general STATIC_POD_CONFIG (kubeadm
	// /etc/kubernetes/manifests) bridges it for a manifest in that directory
	pr, s = steps(staticCluster(t, false, nil, "0644", 1000))
	want("staticPodPath unobserved", pr, s, evaluate.True,
		"s01=U:lsm_and_acl_not_observed | s02=U:lsm_and_acl_not_observed | s03=T:complete_all",
		"s01=T:complete_all | s02=T:complete_all | s03=T:complete_all")
	for _, mr := range pr.Models {
		if mr.Profile.ID == "vulnerable-v1" && (!has(mr.Result.Assumptions, "STATIC_POD_CONFIG") || !has(mr.Result.Assumptions, "HOST_WRITE_ACCESS")) {
			t.Fatalf("both path assumptions must be recorded: %v", mr.Result.Assumptions)
		}
	}
	// the manifest write creates its file in the node's static Pod directory:
	// the hostPath mount covers another directory, so the
	// write itself is refuted
	pr, s = steps(staticCluster(t, false, &other, "0644", 1000))
	want("outside staticPodPath", pr, s, evaluate.False,
		"s01=U:lsm_and_acl_not_observed | s02=F:no_hostpath_mount_covers_file",
		"s01=T:complete_all | s02=F:no_hostpath_mount_covers_file")
	pr, s = steps(staticCluster(t, false, &dir, "0600", 0))
	want("DAC denial", pr, s, evaluate.False, "s01=F:dac_denies_write", "s01=F:dac_denies_write")
	pr, s = steps(staticCluster(t, true, &dir, "0644", 1000))
	want("read-only mount", pr, s, evaluate.False, "s01=F:covering_hostpath_mounts_read_only", "s01=F:covering_hostpath_mounts_read_only")
}

// allSteps lists, per model, every step result of each candidate.
func allSteps(pr *PathRun) map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, mr := range pr.Models {
		m := map[string]int{}
		for _, c := range mr.Candidates {
			var parts []string
			for _, s := range c.Steps {
				parts = append(parts, s.Step+"="+s.Result.Value.Letter()+":"+leafReason(s.Result))
			}
			m[strings.Join(parts, " | ")]++
		}
		out[mr.Profile.ID] = m
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// privilegedCluster: an operator foothold whose ServiceAccount may create
// Pods in a namespace without Pod Security enforcement (labels from ns).
func privilegedCluster(t *testing.T, nsLabels map[string]any) *observation.Context {
	labels := map[string]any{"kubernetes.io/metadata.name": "lab"}
	for k, v := range nsLabels {
		labels[k] = v
	}
	ns := synObj("v1", "Namespace", "", "lab", map[string]any{}, labels)
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	sa := synObj("v1", "ServiceAccount", "lab", "builder", map[string]any{}, nil)
	foot := synPod("lab", "builder-pod", "n1", "builder", "10.244.1.40")
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "lab", "pod-create", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"}}}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "lab", "pod-create", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-create"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil)
	rows := append([]any{ns, n1, sa, foot, role, rb}, apiServerObjects()...)
	return observePSAConfig(synSnapshot(t, synKinds, rows...))
}

// observePSAConfig marks the API server options as captured with no
// --admission-control-config-file, so the namespace labels decide Pod
// Security without exemptions, and with --allow-privileged=true
// (privileged containers pass object validation). The options ride on
// the foothold Pod's supplement to keep the fixture's Pod set unchanged.
func observePSAConfig(oc *observation.Context) *observation.Context {
	return observeAPIServerOptions(oc, map[string]any{"admission-control-config-file": "ABSENT_IN_API", "allow-privileged": "PRESENT"},
		map[string]any{"allow-privileged": true})
}

func observeAPIServerOptions(oc *observation.Context, states, options map[string]any) *observation.Context {
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "Pod" && r.Ref.Name == "builder-pod" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver", "option_states": states, "options": options}}}}
		}
	}
	return oc
}

// KubeSeek-019 through the built-in YAML: create a privileged workload, then
// obtain host control from it. The workload step is decided by RBAC and the
// namespace's Pod Security level. The fixture's node OS is not observed, so
// The privileged-root rule does not decide host root: the path's approved HOST_ROOT_CAPABILITY
// (p001 vulnerable) or PTRACE_* (p005 vulnerable) bridges it.
func TestKubeSeek019HostControlChain(t *testing.T) {
	for _, c := range []struct {
		name, path string
		labels     map[string]any
		want       evaluate.Value
		general    string
		vulnerable string
	}{
		{"p001 open", "p001", nil, evaluate.True,
			"s01=T:complete_all | s02=U:host_isolation_not_observed", "s01=T:complete_all | s02=T:complete_all"},
		// p005 approves PTRACE_POLICY and PTRACE_HOST_TARGET under the
		// vulnerable model; with host PID and CAP_SYS_PTRACE in the root
		// container they bridge host root (general keeps it undecided)
		{"p005 open", "p005", nil, evaluate.True,
			"s01=T:complete_all | s02=U:host_isolation_not_observed", "s01=T:complete_all | s02=T:complete_all"},
		{"p001 restricted", "p001", map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}, evaluate.False,
			"s01=F:psa_restricted_denied", "s01=F:psa_restricted_denied"},
	} {
		pr := runBuiltin(t, privilegedCluster(t, c.labels), "KubeSeek-019", c.path)
		s := allSteps(pr)
		if pr.Result.Value != c.want || s["general-v1"][c.general] == 0 || s["vulnerable-v1"][c.vulnerable] == 0 {
			t.Fatalf("%s: path %s, steps %v", c.name, pr.Result.Value.Letter(), s)
		}
		for _, mr := range pr.Models {
			want := "HOST_ROOT_CAPABILITY"
			if c.path == "p005" {
				want = "PTRACE_HOST_TARGET"
			}
			if mr.Profile.ID == "vulnerable-v1" && c.want == evaluate.True && !has(mr.Result.Assumptions, want) {
				t.Fatalf("%s: vulnerable T must record %s: %v", c.name, want, mr.Result.Assumptions)
			}
		}
	}
	// the PodSecurity configuration not collected (managed control plane):
	// general assumes the Kubernetes default (no exemption, F recorded);
	// vulnerable assumes an exemption — p001 approves one core assumption
	// (HOST_ROOT_CAPABILITY), so PSA_EXEMPTION stays within the limit of two
	// (the captured options name --allow-privileged only)
	oc := observeAPIServerOptions(privilegedCluster(t, map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}),
		map[string]any{"allow-privileged": "PRESENT"}, map[string]any{"allow-privileged": true})
	pr := runBuiltin(t, oc, "KubeSeek-019", "p001")
	s := allSteps(pr)
	if s["general-v1"]["s01=F:psa_restricted_denied_assumed_no_exemption"] == 0 {
		t.Fatalf("uncollected PSA configuration, general: %v", s)
	}
	for _, mr := range pr.Models {
		if mr.Profile.ID != "vulnerable-v1" {
			continue
		}
		if mr.Result.Value != evaluate.True || !has(mr.Result.Assumptions, "PSA_EXEMPTION") || !has(mr.Result.Assumptions, "HOST_ROOT_CAPABILITY") {
			t.Fatalf("uncollected PSA configuration, vulnerable: %s %v", mr.Result.Value.Letter(), mr.Result.Assumptions)
		}
	}
}

// restrictedCluster: privilegedCluster with Pod Security `restricted` on
// lab, and an operator that may also patch/update the namespace.
func restrictedCluster(t *testing.T) *observation.Context {
	oc := privilegedCluster(t, map[string]any{"pod-security.kubernetes.io/enforce": "restricted"})
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	cr := synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "ns-edit", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{""}, "resources": []any{"namespaces"}, "verbs": []any{"get", "patch", "update"}}}}, nil)
	crb := synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "ns-edit", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "ns-edit"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil)
	return observePSAConfig(synSnapshot(t, synKinds, append(rows, cr, crb)...))
}

// KubeSeek-045/p001 through the built-in YAML: relax the namespace's Pod
// Security label, create the privileged workload the change was made for,
// obtain host control. The declared request link holds only for the
// workload request the scope change named; others are F declared_link_broken.
// Without namespace patch/update permission the path is F.
func TestKubeSeek045AdmissionScopeChain(t *testing.T) {
	pr := runBuiltin(t, restrictedCluster(t), "KubeSeek-045", "p001")
	o := stepOutcomes(pr)
	s := allSteps(pr)
	if pr.Result.Value != evaluate.True || o["vulnerable-v1"]["T"] == 0 ||
		s["vulnerable-v1"]["s01=T:complete_all | s02=T:complete_all | s03=T:complete_all"] == 0 ||
		s["general-v1"]["s01=T:complete_all | s02=T:complete_all | s03=U:host_isolation_not_observed"] == 0 {
		t.Fatalf("path %s, outcomes %v, steps %v", pr.Result.Value.Letter(), o, s)
	}
	broken := 0
	for k, n := range o["vulnerable-v1"] {
		if strings.HasPrefix(k, "path=F:declared_link_broken:$s01.requests.followup->s02.requests.selected:") {
			broken += n
		}
	}
	if broken == 0 {
		t.Fatalf("requests other than the follow-up must break the declared link: %v", o["vulnerable-v1"])
	}
	for _, mr := range pr.Models {
		if mr.Profile.ID == "general-v1" && mr.Result.Value != evaluate.Unknown {
			t.Fatalf("general must stay U on host isolation: %s", mr.Result.Value.Letter())
		}
	}
	pr = runBuiltin(t, privilegedCluster(t, map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}), "KubeSeek-045", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("without namespace edit permission: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

var webhookKinds = synKinds // the admission kinds, MutatingAdmissionPolicy included

// webhookCluster: an operator foothold (lab/builder-pod) next to a
// mutating webhook for Pod creation whose Service selects the foothold
// (backend) and, with configRBAC, a ClusterRole that lets the foothold's
// ServiceAccount patch the webhook configuration. A victim ReplicaSet in
// app recreates its Pods from an observed template.
func webhookCluster(t *testing.T, backend, configRBAC bool, rules []any) *observation.Context {
	lab := synObj("v1", "Namespace", "", "lab", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "lab"})
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	sa := synObj("v1", "ServiceAccount", "lab", "builder", map[string]any{}, nil)
	appSA := synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil)
	foot := synPod("lab", "builder-pod", "n1", "builder", "10.244.1.40")
	sel := "builder-pod"
	if !backend {
		sel = "webhook-server"
	}
	svc := synObj("v1", "Service", "lab", "webhook-svc", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.50",
		"selector": map[string]any{"app": sel},
		"ports":    []any{map[string]any{"port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(8443)}}}}, nil)
	if rules == nil {
		rules = []any{map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"},
			"resources": []any{"pods"}, "scope": "*"}}
	}
	mwc := synObj("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "", "inject", map[string]any{"webhooks": []any{
		map[string]any{"name": "inject.lab.example", "clientConfig": map[string]any{"service": map[string]any{"namespace": "lab",
			"name": "webhook-svc", "path": "/mutate", "port": wire.NewInt(443)}},
			"rules": rules, "namespaceSelector": map[string]any{}, "objectSelector": map[string]any{},
			"sideEffects": "None", "admissionReviewVersions": []any{"v1"}, "failurePolicy": "Ignore"}}}, nil)
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{
		"containers": []any{map[string]any{"name": "web", "image": "registry.example/web:1"}}}}
	dep := synObj("apps/v1", "Deployment", "app", "web", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1), "template": tmpl}}, nil)
	rs := synObj("apps/v1", "ReplicaSet", "app", "web-1", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1), "template": tmpl}},
		nil, owner("Deployment", "web"))
	victim := synPod("app", "web-1-abcde", "n1", "default", "10.244.1.60", owner("ReplicaSet", "web-1"))
	rows := []any{lab, app, n1, sa, appSA, foot, svc, mwc, dep, rs, victim}
	if configRBAC {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "webhook-edit", map[string]any{"rules": []any{
				map[string]any{"apiGroups": []any{"admissionregistration.k8s.io"}, "resources": []any{"mutatingwebhookconfigurations"},
					"verbs": []any{"get", "patch"}}}}, nil),
			synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "webhook-edit", map[string]any{
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "webhook-edit"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil))
	}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, webhookKinds, rows...)
}

// KubeSeek-036 through the built-in YAML: control a mutating webhook, then have
// it inject a container into a Pod a workload controller creates later.
// BACKEND (the foothold is the webhook's Service backend) needs no
// assumption; CONFIG (patch the configuration to an attacker endpoint) is
// bridged only by the path's vulnerable CONFIG_BRANCH_BACKEND_SUPPLY.
// Future requests are an open domain: the intercepted step never proves F.
func TestKubeSeek036WebhookChain(t *testing.T) {
	full := "s01=T:complete_all | s02=T:complete_all"
	for _, c := range []struct {
		name                string
		backend, config     bool
		want                evaluate.Value
		general, vulnerable string
	}{
		{"backend", true, false, evaluate.True, full, full},
		{"config", false, true, evaluate.True, "s01=U:attacker_webhook_backend_not_observed | s02=T:complete_all", full},
		{"no control", false, false, evaluate.False, "s01=F:request_rbac_denied", "s01=F:actor_not_webhook_backend"},
	} {
		pr := runBuiltin(t, webhookCluster(t, c.backend, c.config, nil), "KubeSeek-036", "p001")
		s := allSteps(pr)
		if pr.Result.Value != c.want || s["general-v1"][c.general] == 0 || s["vulnerable-v1"][c.vulnerable] == 0 {
			t.Fatalf("%s: path %s, steps %v", c.name, pr.Result.Value.Letter(), s)
		}
		for _, mr := range pr.Models {
			uses := has(mr.Result.Assumptions, "CONFIG_BRANCH_BACKEND_SUPPLY")
			if uses != (c.name == "config" && mr.Profile.ID == "vulnerable-v1" && mr.Result.Value == evaluate.True) {
				t.Fatalf("%s/%s: assumptions %v", c.name, mr.Profile.ID, mr.Result.Assumptions)
			}
		}
	}
	// rules that do not cover Pod creation: the controller's request is not
	// intercepted, other future requests may be — U, never F
	deps := []any{map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{"apps"}, "apiVersions": []any{"v1"},
		"resources": []any{"deployments"}, "scope": "*"}}
	pr := runBuiltin(t, webhookCluster(t, true, false, deps), "KubeSeek-036", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s02:mutate_admission_request=F:request_outside_webhook_scope:no_rule_matches"] == 0 {
		t.Fatalf("outside scope: path %s, %v", pr.Result.Value.Letter(), o)
	}
	// another mutating webhook for Pods the attacker does not control: its
	// response is opaque and may undo the injection
	oc := webhookCluster(t, true, false, nil)
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	rows = append(rows, synObj("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "", "sidecar", map[string]any{"webhooks": []any{
		map[string]any{"name": "sidecar.example", "clientConfig": map[string]any{"url": "https://sidecar.example/mutate"},
			"rules":             []any{map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}},
			"namespaceSelector": map[string]any{}, "objectSelector": map[string]any{}, "sideEffects": "None", "admissionReviewVersions": []any{"v1"}}}}, nil))
	pr = runBuiltin(t, synSnapshot(t, webhookKinds, rows...), "KubeSeek-036", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s02:mutate_admission_request=U:other_mutating_webhook_may_modify:sidecar/sidecar.example"] == 0 {
		t.Fatalf("other mutator: path %s, %v", pr.Result.Value.Letter(), o)
	}
}

// KubeSeek-061/062/063 share 036's head (control_webhook → mutate_admission_
// request); the injected container's token then drives each tail. 063 ends
// in the resource consumption step shared with KubeSeek-053/060.
func TestKubeSeek06xShareWebhookHead(t *testing.T) {
	oc := victimPowerCluster(t)
	for _, c := range []struct {
		def  string
		want evaluate.Value
		tail string
	}{{"KubeSeek-061", evaluate.True, "T"}, {"KubeSeek-062", evaluate.True, "T"},
		{"KubeSeek-063", evaluate.Unknown, "s06:consume_node_resources=U:resource_consumption_criteria_not_provided"}} {
		// per-candidate traces under the enumeration; the graph search must
		// agree on the value (it reports one representative per state and
		// stops expanding U lineages once one finished U)
		pr := runBuiltinOpt(t, oc, c.def, "p001", Options{Search: SearchEnumerate})
		o := stepOutcomes(pr)
		for _, m := range []string{"general-v1", "vulnerable-v1"} {
			if pr.Result.Value != c.want || o[m][c.tail] == 0 {
				t.Fatalf("%s: path %s, %v", c.def, pr.Result.Value.Letter(), o)
			}
		}
		if g := runBuiltin(t, oc, c.def, "p001"); g.Result.Value != c.want {
			t.Fatalf("%s graph search: path %s", c.def, g.Result.Value.Letter())
		}
	}
}

// victimPowerCluster: webhookCluster (backend branch) whose victim Pods'
// ServiceAccount app/default may read Secrets and create CronJobs and
// DaemonSets — the tails of KubeSeek-061/062/063.
func victimPowerCluster(t *testing.T) *observation.Context {
	oc := webhookCluster(t, true, false, nil)
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	cr := synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "victim-power", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get", "list"}},
		map[string]any{"apiGroups": []any{"batch"}, "resources": []any{"cronjobs"}, "verbs": []any{"create"}},
		map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"daemonsets"}, "verbs": []any{"create"}}}}, nil)
	crb := synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "victim-power", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "victim-power"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "default", "namespace": "app"}}}, nil)
	sec := synObj("v1", "Secret", "app", "db-credentials", map[string]any{"type": "Opaque"}, nil)
	return synSnapshot(t, webhookKinds, append(rows, cr, crb, sec)...)
}

// pvCluster: a foothold (lab/builder-pod) in a namespace enforcing Pod
// Security restricted, whose ServiceAccount may create PVCs and Pods there
// and, with pvRBAC, PersistentVolumes. n1's admin kubeconfig is an observed
// host file; kube-controller-manager runs the default controller set.
func pvCluster(t *testing.T, pvRBAC bool) *observation.Context {
	lab := synObj("v1", "Namespace", "", "lab", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "lab",
		"pod-security.kubernetes.io/enforce": "restricted"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	sa := synObj("v1", "ServiceAccount", "lab", "builder", map[string]any{}, nil)
	def := synObj("v1", "ServiceAccount", "lab", "default", map[string]any{}, nil)
	foot := synPod("lab", "builder-pod", "n1", "builder", "10.244.1.40")
	kcm := synPod("kube-system", "kube-controller-manager-n1", "n1", "default", "10.0.0.11")
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "lab", "pvc-pod", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{""}, "resources": []any{"persistentvolumeclaims", "pods"}, "verbs": []any{"create"}}}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "lab", "pvc-pod", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pvc-pod"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil)
	rows := []any{lab, ks, n1, sa, def, foot, kcm, role, rb}
	if pvRBAC {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "pv-create", map[string]any{"rules": []any{
				map[string]any{"apiGroups": []any{""}, "resources": []any{"persistentvolumes"}, "verbs": []any{"create"}}}}, nil),
			synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "pv-create", map[string]any{
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "pv-create"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil))
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshotWith(t, synKinds, map[string]any{"host.files": map[string]any{
		"collection": map[string]any{"status": "complete", "coverage": "complete", "fields_complete": true},
		"items": []any{map[string]any{"metadata": map[string]any{"name": "admin-kubeconfig", "uid": "hf-admin"}, "node_uid": "uid-node-n1",
			"path": "/etc/kubernetes/admin.conf", "exists": true, "mode": "0600", "owner": map[string]any{"uid": wire.NewInt(0), "gid": wire.NewInt(0)},
			"labels":     map[string]any{"purpose": "admin_kubeconfig", "node_role": "control-plane"},
			"resolution": map[string]any{"status": "resolved"}}}}}, rows...)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "Pod" && r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager",
					"option_states": map[string]any{"controllers": "ABSENT_IN_API"}, "options": map[string]any{}}}}}
		}
	}
	return oc
}

// KubeSeek-014/p006 through the built-in YAML: a hostPath PV with
// node affinity, a PVC bound to it and a Pod mounting the PVC deliver the
// node's host files even under Pod Security restricted (a PVC volume is
// allowed at every level), then the Pod reads the file. Reading is decided
// by the path's HOST_FILE_ACCESS only (permissions are not observed).
func TestKubeSeek014PVHostPathChain(t *testing.T) {
	full := "s01=T:complete_all | s02=T:complete_all"
	// per-candidate traces under the enumeration; the graph search stops at
	// the first witness and must agree on the value
	pr := runBuiltinOpt(t, pvCluster(t, true), "KubeSeek-014", "p006", Options{Search: SearchEnumerate})
	if g := runBuiltin(t, pvCluster(t, true), "KubeSeek-014", "p006"); g.Result.Value != pr.Result.Value {
		t.Fatalf("graph search: %s", g.Result.Value.Letter())
	}
	s := allSteps(pr)
	if pr.Result.Value != evaluate.True || s["vulnerable-v1"][full] == 0 ||
		s["general-v1"]["s01=T:complete_all | s02=U:host_file_permissions_not_observed"] == 0 {
		t.Fatalf("path %s, steps %v", pr.Result.Value.Letter(), s)
	}
	for _, mr := range pr.Models {
		if mr.Profile.ID == "vulnerable-v1" && !has(mr.Result.Assumptions, "HOST_FILE_ACCESS") {
			t.Fatalf("vulnerable T must record HOST_FILE_ACCESS: %v", mr.Result.Assumptions)
		}
	}
	if pr = runBuiltin(t, pvCluster(t, false), "KubeSeek-014", "p006"); pr.Result.Value != evaluate.False {
		t.Fatalf("without PV create permission: path %s", pr.Result.Value.Letter())
	}
	// the PV binder disabled in kube-controller-manager: nothing binds the PVC
	oc := pvCluster(t, true)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement.Fields["scenarioCapturedComponentOptions"].(map[string]any)["value"] = map[string]any{
				"component": "kube-controller-manager", "option_states": map[string]any{"controllers": "PRESENT"},
				"options": map[string]any{"controllers": []any{"*", "-persistentvolume-binder-controller"}}}
		}
	}
	pr = runBuiltin(t, oc, "KubeSeek-014", "p006")
	if s := allSteps(pr); s["general-v1"]["s01=F:pv_binder_controller_disabled"] == 0 {
		t.Fatalf("binder disabled: path %s, steps %v", pr.Result.Value.Letter(), s)
	}
}

// tokenSecretCluster: a foothold (lab/builder-pod) whose ServiceAccount may
// create and get Secrets and create Pods in lab; lab/admin-sa may read the
// target Secret lab/db. kube-controller-manager runs the default controllers
// with a signing key (keyOpt: the --service-account-private-key-file state).
func tokenSecretCluster(t *testing.T, keyOpt string) *observation.Context {
	lab := synObj("v1", "Namespace", "", "lab", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "lab"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	rows := []any{lab, ks, n1,
		synObj("v1", "ServiceAccount", "lab", "builder", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "lab", "admin-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "lab", "default", map[string]any{}, nil),
		synObj("v1", "Secret", "lab", "db", map[string]any{"type": "Opaque"}, nil),
		synPod("lab", "builder-pod", "n1", "builder", "10.244.1.40"),
		synPod("kube-system", "kube-controller-manager-n1", "n1", "default", "10.0.0.11"),
		synObj("rbac.authorization.k8s.io/v1", "Role", "lab", "secret-maker", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"create", "get"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "lab", "secret-maker", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "secret-maker"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "Role", "lab", "db-reader", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "resourceNames": []any{"db"}, "verbs": []any{"get"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "lab", "db-reader", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "db-reader"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "admin-sa", "namespace": "lab"}}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, synKinds, rows...)
	opts := map[string]any{}
	if keyOpt == "PRESENT" {
		opts["service-account-private-key-file"] = "/etc/kubernetes/pki/sa.key"
	}
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "Pod" && r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager",
					"option_states": map[string]any{"controllers": "ABSENT_IN_API", "service-account-private-key-file": keyOpt},
					"options":       opts}}}}
		}
	}
	return oc
}

// KubeSeek-028/p002·p003 through the built-in YAML: create a legacy
// token Secret for another ServiceAccount, receive the token the controller
// fills (read back or mounted in a Pod), use it to read the target Secret.
// The controller's signing profile is bridged by the token_secret_controller
// scope gate; an observed missing signing key refutes it.
func TestKubeSeek028TokenSecretChain(t *testing.T) {
	for _, path := range []string{"p002", "p003"} {
		pr := runBuiltin(t, tokenSecretCluster(t, "PRESENT"), "KubeSeek-028", path)
		o := stepOutcomes(pr)
		if pr.Result.Value != evaluate.True || o["general-v1"]["T"] == 0 || o["vulnerable-v1"]["T"] == 0 {
			t.Fatalf("%s: path %s, %v", path, pr.Result.Value.Letter(), o)
		}
		for _, mr := range pr.Models {
			if !has(mr.Result.Assumptions, "token_secret_controller") {
				t.Fatalf("%s: the scope gate must be recorded: %v", path, mr.Result.Assumptions)
			}
		}
		pr = runBuiltin(t, tokenSecretCluster(t, "ABSENT_IN_API"), "KubeSeek-028", path)
		if o := stepOutcomes(pr); pr.Result.Value != evaluate.False || o["general-v1"]["s01:"+map[string]string{"p002": "read_issued_token_secret", "p003": "mount_issued_token_secret"}[path]+"=F:token_controller_without_signing_key"] == 0 {
			t.Fatalf("%s without signing key: path %s, %v", path, pr.Result.Value.Letter(), o)
		}
	}
}

// mapCluster: a foothold (lab/builder-pod) whose ServiceAccount may create
// MutatingAdmissionPolicies and bindings and patch/update policies; a victim
// ReplicaSet app/web-1 whose Pods the replicaset-controller recreates with
// its own ServiceAccount credentials; an existing policy bound to every
// request (p002). apiVersion is the API server's gitVersion.
func mapCluster(t *testing.T, apiVersion string) *observation.Context {
	lab := synObj("v1", "Namespace", "", "lab", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "lab"})
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{
		"containers": []any{map[string]any{"name": "web", "image": "registry.example/web:1"}}}}
	crb := func(name, role string, subj map[string]any) map[string]any {
		return synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", name, map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
			"subjects": []any{subj}}, nil)
	}
	rows := []any{lab, app, ks, n1,
		synObj("v1", "ServiceAccount", "lab", "builder", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "kube-system", "replicaset-controller", map[string]any{}, nil),
		synPod("lab", "builder-pod", "n1", "builder", "10.244.1.40"),
		synPod("kube-system", "kube-controller-manager-n1", "n1", "default", "10.0.0.11"),
		synPod("kube-system", "kube-apiserver-n1", "n1", "default", "10.0.0.11"),
		synObj("apps/v1", "ReplicaSet", "app", "web-1", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1), "template": tmpl}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "map-writer", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{"admissionregistration.k8s.io"}, "resources": []any{"mutatingadmissionpolicies"}, "verbs": []any{"create", "patch", "update"}},
			map[string]any{"apiGroups": []any{"admissionregistration.k8s.io"}, "resources": []any{"mutatingadmissionpolicybindings"}, "verbs": []any{"create"}}}}, nil),
		crb("map-writer", "map-writer", map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "system:controller:replicaset-controller", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create", "delete", "list", "watch", "patch"}}}}, nil),
		crb("system:controller:replicaset-controller", "system:controller:replicaset-controller",
			map[string]any{"kind": "ServiceAccount", "name": "replicaset-controller", "namespace": "kube-system"}),
		synObj("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicy", "", "audit-labels", map[string]any{"spec": map[string]any{
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"apiGroups": []any{""}, "apiVersions": []any{"v1"},
				"operations": []any{"CREATE"}, "resources": []any{"configmaps"}}}},
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration", "applyConfiguration": map[string]any{"expression": "Object{}"}}}}}, nil),
		synObj("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyBinding", "", "audit-labels", map[string]any{"spec": map[string]any{
			"policyName": "audit-labels"}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, webhookKinds, rows...)
	for _, r := range oc.Snapshot.Resources {
		var f map[string]any
		switch r.Ref.Name {
		case "kube-controller-manager-n1":
			f = map[string]any{"component": "kube-controller-manager",
				"option_states": map[string]any{"controllers": "ABSENT_IN_API", "use-service-account-credentials": "PRESENT"},
				"options":       map[string]any{"use-service-account-credentials": true}}
		case "kube-apiserver-n1":
			f = map[string]any{"component": "kube-apiserver",
				"option_states": map[string]any{"feature-gates": "ABSENT_IN_API", "enable-admission-plugins": "PRESENT",
					"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API", "runtime-config": "ABSENT_IN_API"},
				"options": map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}}
		}
		if f != nil {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": f}}}
		}
	}
	oc.Supplement = &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{"kubernetes_version": map[string]any{
		"state": "PRESENT", "value": map[string]any{"gitVersion": apiVersion}}}}}
	return oc
}

// KubeSeek-013 through the built-in YAML: a new policy and binding
// (p001) or a patched policy an observed binding already names (p002)
// inject a container into the Pod the replicaset-controller creates. The
// controller's request is authorized with its observed credentials. On
// 1.35 the MutatingAdmissionPolicy gate defaults off: the refutation is
// cluster-wide, so even the open domain of future requests is F.
func TestKubeSeek013MutatingPolicyChain(t *testing.T) {
	for _, path := range []string{"p001", "p002"} {
		pr := runBuiltin(t, mapCluster(t, "v1.36.2"), "KubeSeek-013", path)
		o := stepOutcomes(pr)
		if pr.Result.Value != evaluate.True || o["general-v1"]["T"] == 0 || o["vulnerable-v1"]["T"] == 0 {
			t.Fatalf("%s 1.36: path %s, %v", path, pr.Result.Value.Letter(), o)
		}
		pr = runBuiltin(t, mapCluster(t, "v1.35.10"), "KubeSeek-013", path)
		if pr.Result.Value != evaluate.False {
			t.Fatalf("%s 1.35: path %s, %v", path, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}
}

// routingCluster: a foothold (app/ops-pod) whose ServiceAccount may patch
// and update Services, Endpoints and EndpointSlices in app; a client Pod;
// a selectorless Service "legacy" with Endpoints and an unmanaged slice;
// a selector Service "web" with a controller-managed slice.
func routingCluster(t *testing.T, withLegacy bool, extraClients ...string) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	port := []any{map[string]any{"name": "http", "port": wire.NewInt(80), "protocol": "TCP", "targetPort": wire.NewInt(8080)}}
	slice := func(name, svc, mgr string) map[string]any {
		return synObj("discovery.k8s.io/v1", "EndpointSlice", "app", name, map[string]any{"addressType": "IPv4",
			"endpoints": []any{map[string]any{"addresses": []any{"10.244.1.70"}}},
			"ports":     []any{map[string]any{"name": "http", "port": wire.NewInt(8080), "protocol": "TCP"}}},
			map[string]any{"kubernetes.io/service-name": svc, "endpointslice.kubernetes.io/managed-by": mgr})
	}
	rows := []any{app, ks, n1,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synPod("app", "ops-pod", "n1", "ops-sa", "10.244.1.40"),
		synPod("app", "web-client", "n1", "default", "10.244.1.41"),
		synPod("app", "web-1", "n1", "default", "10.244.1.70"),
		synPod("kube-system", "kube-controller-manager-n1", "n1", "default", "10.0.0.11"),
		synObj("v1", "Service", "app", "legacy", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.70", "ports": port}}, nil),
		synObj("v1", "Endpoints", "app", "legacy", map[string]any{"subsets": []any{map[string]any{
			"addresses": []any{map[string]any{"ip": "10.244.1.70"}},
			"ports":     []any{map[string]any{"name": "http", "port": wire.NewInt(8080), "protocol": "TCP"}}}}}, nil),
		slice("legacy-custom", "legacy", "staff"),
		synObj("v1", "Service", "app", "web", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.80", "ports": port,
			"selector": map[string]any{"app": "web-1"}}}, nil),
		slice("web-abcde", "web", "endpointslice-controller.k8s.io"),
		synObj("rbac.authorization.k8s.io/v1", "Role", "app", "router", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"services", "endpoints"}, "verbs": []any{"patch", "update"}},
			map[string]any{"apiGroups": []any{"discovery.k8s.io"}, "resources": []any{"endpointslices"}, "verbs": []any{"patch", "update"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "router", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "router"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "app"}}}, nil),
	}
	if !withLegacy {
		var kept []any
		for _, r := range rows {
			if n := r.(map[string]any)["name"]; n != "legacy" && n != "legacy-custom" {
				kept = append(kept, r)
			}
		}
		rows = kept
	}
	for i, name := range extraClients {
		rows = append(rows, synPod("app", name, "n1", "default", fmt.Sprintf("10.244.1.%d", 100+i)))
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, append(append([]string{}, synKinds...), "K8S::discovery.k8s.io::EndpointSlice"), rows...)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager",
					"option_states": map[string]any{"controllers": "ABSENT_IN_API"}, "options": map[string]any{}}}}}
		}
	}
	return oc
}

// KubeSeek-025/p001 through the built-in YAML: redirect a Service's traffic to
// the attacker's receiver by changing what kube-proxy programs. The
// selectorless Service's Endpoints (mirrored) and an unmanaged slice
// redirect; a controller-managed slice is reconciled back and a selector
// cannot reach an external receiver. With only the selector Service no
// candidate redirects (external starts stay U on API exposure).
func TestKubeSeek025ServiceRoutingChain(t *testing.T) {
	pr := runBuiltinOpt(t, routingCluster(t, true), "KubeSeek-025", "p001", Options{Search: SearchEnumerate})
	if g := runBuiltin(t, routingCluster(t, true), "KubeSeek-025", "p001"); g.Result.Value != pr.Result.Value {
		t.Fatalf("graph search: %s", g.Result.Value.Letter())
	}
	o := stepOutcomes(pr)
	for _, k := range []string{"T", "s01:change_service_routing=F:managed_endpointslice_reconciled",
		"s01:change_service_routing=F:selector_cannot_route_to_external_receiver"} {
		if pr.Result.Value != evaluate.True || o["general-v1"][k] == 0 {
			t.Fatalf("missing %s: path %s, %v", k, pr.Result.Value.Letter(), o)
		}
	}
	if pr = runBuiltin(t, routingCluster(t, false), "KubeSeek-025", "p001"); pr.Result.Value == evaluate.True {
		t.Fatalf("selector Service only: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

// traffic.redirected decides on the routing target and the receiver, not on
// the Service's clients: a refutation covers every client of the same target
// (on a larger cluster KubeSeek-025/p001 needs far fewer candidates). More client
// Pods leave the attempts unchanged where every candidate is refuted by the
// routing decision (the selector Service only; a redirecting target needs
// the network check per client).
func TestTrafficRedirectedCoversClients(t *testing.T) {
	one := runBuiltin(t, routingCluster(t, false), "KubeSeek-025", "p001")
	many := runBuiltin(t, routingCluster(t, false, "c1", "c2", "c3", "c4", "c5", "c6"), "KubeSeek-025", "p001")
	if one.Result.Value != many.Result.Value {
		t.Fatalf("value %s -> %s", one.Result.Value.Letter(), many.Result.Value.Letter())
	}
	for i, mr := range many.Models {
		a, b := one.Models[i], mr
		if b.Attempts != a.Attempts || b.Attempts == 0 {
			t.Errorf("%s: attempts %d -> %d, outcomes %v -> %v", b.Profile.ID, a.Attempts, b.Attempts,
				stepOutcomes(one)[a.Profile.ID], stepOutcomes(many)[b.Profile.ID])
		}
	}
}

// imageCluster: a foothold (app/ops-pod) whose ServiceAccount may patch and
// update Pods in app, a running victim app/web-1, and a kube-apiserver whose
// admission plugin options are observed (imagePolicy enables
// ImagePolicyWebhook).
func imageCluster(t *testing.T, imagePolicy bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	rows := []any{app, ks, n1,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synPod("app", "ops-pod", "n1", "ops-sa", "10.244.1.40"),
		synPod("app", "web-1", "n1", "default", "10.244.1.70"),
		synPod("app", "agent-n1", "n1", "default", "10.244.1.71", owner("Node", "n1")),
		synPod("kube-system", "kube-apiserver-n1", "n1", "default", "10.0.0.11"),
		synObj("rbac.authorization.k8s.io/v1", "Role", "app", "pod-editor", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"patch", "update"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "pod-editor", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-editor"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "app"}}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, synKinds, rows...)
	enable := []any{"NodeRestriction"}
	if imagePolicy {
		enable = append(enable, "ImagePolicyWebhook")
	}
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "kube-apiserver-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver",
					"option_states": map[string]any{"enable-admission-plugins": "PRESENT", "disable-admission-plugins": "ABSENT_IN_API",
						"admission-control": "ABSENT_IN_API"},
					"options": map[string]any{"enable-admission-plugins": enable}}}}}
		}
	}
	return oc
}

// KubeSeek-008 through the built-in YAML: patch or update the image
// of a running Pod's regular container; the kubelet restarts it with the
// attacker image in the same Pod. Pod Security does not re-check an image
// change; image delivery is bridged by STANDARD_IMAGE_DELIVERY. A mirror Pod
// (owned by its Node) is not changed by the API; an enabled
// ImagePolicyWebhook is opaque.
func TestKubeSeek008ContainerImageChain(t *testing.T) {
	pr := runBuiltinOpt(t, imageCluster(t, false), "KubeSeek-008", "p001", Options{Search: SearchEnumerate})
	if g := runBuiltin(t, imageCluster(t, false), "KubeSeek-008", "p001"); g.Result.Value != pr.Result.Value {
		t.Fatalf("graph search: %s", g.Result.Value.Letter())
	}
	o := stepOutcomes(pr)
	if pr.Result.Value != evaluate.True || o["general-v1"]["T"] == 0 ||
		o["general-v1"]["s01:change_container_image=F:mirror_pod_spec_not_applied_by_kubelet"] == 0 {
		t.Fatalf("path %s, %v", pr.Result.Value.Letter(), o)
	}
	for _, mr := range pr.Models {
		if !has(mr.Result.Assumptions, "STANDARD_IMAGE_DELIVERY") {
			t.Fatalf("the image delivery gate must be recorded: %v", mr.Result.Assumptions)
		}
	}
	pr = runBuiltin(t, imageCluster(t, true), "KubeSeek-008", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s01:change_container_image=U:opaque_image_policy_webhook"] == 0 {
		t.Fatalf("ImagePolicyWebhook: path %s, %v", pr.Result.Value.Letter(), o)
	}
}

// relocationCluster: a foothold app/ops-pod on n1 (privileged when
// privileged) whose ServiceAccount may evict and delete Pods and patch
// Nodes; a ReplicaSet victim on n2 and a DaemonSet Pod on n2.
func relocationCluster(t *testing.T, privileged bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	n2 := synObj("v1", "Node", "", "n2", synNodeProps("10.0.0.12"), map[string]any{"kubernetes.io/hostname": "n2"})
	foot := synPod("app", "ops-pod", "n1", "ops-sa", "10.244.1.40")
	if privileged {
		ctr := foot["properties"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
		ctr["securityContext"] = map[string]any{"privileged": true}
	}
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{
		"serviceAccountName": "web-sa", "containers": []any{map[string]any{"name": "web", "image": "registry.example/web:1"}}}}
	rows := []any{app, n1, n2, foot,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "web-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synObj("apps/v1", "ReplicaSet", "app", "web-1", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1), "template": tmpl}}, nil),
		synObj("apps/v1", "DaemonSet", "app", "agent", map[string]any{"spec": map[string]any{"template": tmpl}}, nil),
		synPod("app", "web-1-abcde", "n2", "web-sa", "10.244.2.10", owner("ReplicaSet", "web-1")),
		synPod("app", "agent-xyz", "n2", "web-sa", "10.244.2.11", owner("DaemonSet", "agent")),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "relocator", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"delete"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/eviction"}, "verbs": []any{"create"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"nodes"}, "verbs": []any{"patch"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "relocator", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "relocator"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "app"}}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, append(append([]string{}, synKinds...), "K8S::policy::PodDisruptionBudget"), rows...)
}

// KubeSeek-039 through the built-in YAML: evict or delete a
// ReplicaSet Pod, cordon its node and let the recreated Pod land on the
// node the foothold controls, then read its token there. Node control from
// a privileged foothold stays U: host isolation is unobserved and the path
// approves no host assumption. A DaemonSet Pod is not recreated elsewhere;
// a foothold without host-control features is F.
func TestKubeSeek039RelocationChain(t *testing.T) {
	pr := runBuiltin(t, relocationCluster(t, true), "KubeSeek-039", "p001")
	s := allSteps(pr)
	if pr.Result.Value != evaluate.Unknown || s["general-v1"]["s01=U:host_isolation_not_observed"] == 0 ||
		s["general-v1"]["s01=F:victim_not_recreated_elsewhere:DaemonSet"] == 0 {
		t.Fatalf("privileged foothold: path %s, %v", pr.Result.Value.Letter(), s)
	}
	pr = runBuiltin(t, relocationCluster(t, false), "KubeSeek-039", "p001")
	if s := allSteps(pr); pr.Result.Value != evaluate.False || s["general-v1"]["s01=F:no_host_control_feature"] == 0 {
		t.Fatalf("unprivileged foothold: path %s, %v", pr.Result.Value.Letter(), s)
	}
}

// aggregationCluster: a foothold app/metrics-agent selected by the Service
// app/metrics-svc, whose ServiceAccount may patch and update APIServices;
// an aggregated APIService (metrics.k8s.io) and an automanaged one; the
// kube-apiserver runs on n1.
func aggregationCluster(t *testing.T, apiserverObserved bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	rows := []any{app, ks, n1,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synPod("app", "metrics-agent", "n1", "ops-sa", "10.244.1.40"),
		synObj("v1", "Service", "app", "metrics-svc", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.90",
			"selector": map[string]any{"app": "metrics-agent"},
			"ports":    []any{map[string]any{"port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(8443)}}}}, nil),
		synObj("apiregistration.k8s.io/v1", "APIService", "", "v1beta1.metrics.k8s.io", map[string]any{"spec": map[string]any{
			"group": "metrics.k8s.io", "version": "v1beta1", "groupPriorityMinimum": wire.NewInt(100), "versionPriority": wire.NewInt(100),
			"service": map[string]any{"namespace": "kube-system", "name": "metrics-server", "port": wire.NewInt(443)}}}, nil),
		synObj("apiregistration.k8s.io/v1", "APIService", "", "v1.apps", map[string]any{"spec": map[string]any{
			"group": "apps", "version": "v1"}}, map[string]any{"kube-aggregator.kubernetes.io/automanaged": "onstart"}),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "apiservice-editor", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{"apiregistration.k8s.io"}, "resources": []any{"apiservices"}, "verbs": []any{"patch", "update"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "apiservice-editor", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "apiservice-editor"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "app"}}}, nil),
	}
	if apiserverObserved {
		rows = append(rows, synPod("kube-system", "kube-apiserver-n1", "n1", "default", "10.0.0.11"))
	}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, append(append([]string{}, synKinds...), "K8S::apiregistration.k8s.io::APIService"), rows...)
}

// KubeSeek-042 through the built-in YAML: point an aggregated
// APIService at the Service selecting the operator's own foothold (TLS
// verification skipped by the change); the API server on n1 reaches it.
// An automanaged=onstart registration is synced only when the API server
// starts, so the change holds until a restart (U); an API server whose
// location is not observed leaves reachability U.
func TestKubeSeek042AggregationChain(t *testing.T) {
	// per-candidate traces: the enumeration keeps every lineage (the graph
	// search reports one representative per state)
	enum := Options{Search: SearchEnumerate}
	pr := runBuiltinOpt(t, aggregationCluster(t, true), "KubeSeek-042", "p001", enum)
	o := stepOutcomes(pr)
	if pr.Result.Value != evaluate.True || o["general-v1"]["T"] == 0 ||
		o["general-v1"]["s01:control_aggregated_api=U:automanaged_onstart_reverted_on_restart"] == 0 {
		t.Fatalf("path %s, %v", pr.Result.Value.Letter(), o)
	}
	if g := runBuiltin(t, aggregationCluster(t, true), "KubeSeek-042", "p001"); g.Result.Value != evaluate.True {
		t.Fatalf("graph search: path %s", g.Result.Value.Letter())
	}
	pr = runBuiltinOpt(t, aggregationCluster(t, false), "KubeSeek-042", "p001", enum)
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s01:control_aggregated_api=U:apiserver_location_not_observed"] == 0 {
		t.Fatalf("API server unobserved: path %s, %v", pr.Result.Value.Letter(), o)
	}
	if g := runBuiltin(t, aggregationCluster(t, false), "KubeSeek-042", "p001"); g.Result.Value != evaluate.Unknown {
		t.Fatalf("graph search, API server unobserved: path %s", g.Result.Value.Letter())
	}
}

// csrCluster: a foothold (app/ops-pod) whose ServiceAccount may create and
// approve CSRs for the client signer; the User deploy-bot may create Pods in
// app. kube-controller-manager signs with ca.crt and the API server trusts
// clientCA for client certificates.
func csrCluster(t *testing.T, clientCA string) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	rows := []any{app, ks, n1,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synPod("app", "ops-pod", "n1", "ops-sa", "10.244.1.40"),
		synPod("kube-system", "kube-controller-manager-n1", "n1", "default", "10.0.0.11"),
		synPod("kube-system", "kube-apiserver-n1", "n1", "default", "10.0.0.12"),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "csr-approver", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{"certificates.k8s.io"}, "resources": []any{"certificatesigningrequests"}, "verbs": []any{"create", "get"}},
			map[string]any{"apiGroups": []any{"certificates.k8s.io"}, "resources": []any{"certificatesigningrequests/approval"}, "verbs": []any{"update"}},
			map[string]any{"apiGroups": []any{"certificates.k8s.io"}, "resources": []any{"signers"}, "resourceNames": []any{"kubernetes.io/kube-apiserver-client"},
				"verbs": []any{"approve"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "csr-approver", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "csr-approver"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "app"}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "Role", "app", "deployer", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"}}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "deployer", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "deployer"},
			"subjects": []any{map[string]any{"kind": "User", "name": "deploy-bot"}}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, synKinds, rows...)
	for _, r := range oc.Snapshot.Resources {
		var f map[string]any
		switch r.Ref.Name {
		case "kube-controller-manager-n1":
			f = map[string]any{"component": "kube-controller-manager",
				"option_states": map[string]any{"controllers": "ABSENT_IN_API", "cluster-signing-cert-file": "PRESENT",
					"cluster-signing-kube-apiserver-client-cert-file": "ABSENT_IN_API"},
				"options": map[string]any{"cluster-signing-cert-file": "/etc/kubernetes/pki/ca.crt"}}
		case "kube-apiserver-n1":
			f = map[string]any{"component": "kube-apiserver",
				"option_states": map[string]any{"client-ca-file": "PRESENT", "enable-admission-plugins": "PRESENT",
					"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"},
				"options": map[string]any{"client-ca-file": clientCA, "enable-admission-plugins": []any{"NodeRestriction"}}}
			if clientCA == "" {
				f["option_states"].(map[string]any)["client-ca-file"] = "ABSENT_IN_API"
				delete(f["options"].(map[string]any), "client-ca-file")
			}
		}
		if f != nil {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": f}}}
		}
	}
	return oc
}

// KubeSeek-035 through the built-in YAML: create and approve a CSR for the
// client signer naming the RBAC subject deploy-bot, then create a workload
// with the issued certificate. The API server trusting the signing CA is
// observed when --client-ca-file is the signing certificate, otherwise
// bridged by the general CLIENT_CA_TRUST; without --client-ca-file the
// certificate cannot authenticate (F).
func TestKubeSeek035ClientCertificateChain(t *testing.T) {
	for _, c := range []struct {
		ca     string
		want   evaluate.Value
		assume bool
	}{{"/etc/kubernetes/pki/ca.crt", evaluate.True, false}, {"/etc/kubernetes/pki/other-ca.crt", evaluate.True, true}, {"", evaluate.False, false}} {
		pr := runBuiltin(t, csrCluster(t, c.ca), "KubeSeek-035", "p001")
		s := allSteps(pr)
		if pr.Result.Value != c.want {
			t.Fatalf("ca=%q: path %s, %v", c.ca, pr.Result.Value.Letter(), s)
		}
		if c.want == evaluate.True {
			if s["general-v1"]["s01=T:complete_all | s02=T:complete_all"] == 0 {
				t.Fatalf("ca=%q: %v", c.ca, s)
			}
			for _, mr := range pr.Models {
				if has(mr.Result.Assumptions, "CLIENT_CA_TRUST") != c.assume {
					t.Fatalf("ca=%q %s: assumptions %v", c.ca, mr.Profile.ID, mr.Result.Assumptions)
				}
			}
		}
	}
	// the signed certificate appears only in the CSR's status; without
	// get/list/watch on certificatesigningrequests the actor never obtains it
	oc := csrCluster(t, "/etc/kubernetes/pki/ca.crt")
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "ClusterRole" && r.Ref.Name == "csr-approver" {
			rules := r.Properties["rules"].([]any)
			rules[0].(map[string]any)["verbs"] = []any{"create"}
		}
	}
	if pr := runBuiltin(t, oc, "KubeSeek-035", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("without reading the CSR back: path %s, %v", pr.Result.Value.Letter(), allSteps(pr))
	}
}

// runtimeCluster: a foothold app/builder-pod on n1 mounting the node's
// docker (or containerd) socket as a Socket hostPath, running as root.
func runtimeCluster(t *testing.T, runtime string, privileged bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	props := synNodeProps("10.0.0.11")
	props["status"].(map[string]any)["nodeInfo"] = map[string]any{"containerRuntimeVersion": "containerd://1.7.20"}
	n1 := synObj("v1", "Node", "", "n1", props, map[string]any{"kubernetes.io/hostname": "n1"})
	foot := synPod("app", "builder-pod", "n1", "builder", "10.244.1.40")
	spec := foot["properties"].(map[string]any)["spec"].(map[string]any)
	ctr := spec["containers"].([]any)[0].(map[string]any)
	if sock := map[string]string{"docker": "/var/run/docker.sock", "containerd": "/run/containerd/containerd.sock"}[runtime]; sock != "" {
		spec["volumes"] = append(spec["volumes"].([]any), map[string]any{"name": "rt", "hostPath": map[string]any{"path": sock, "type": "Socket"}})
		ctr["volumeMounts"] = append(ctr["volumeMounts"].([]any), map[string]any{"name": "rt", "mountPath": "/run/rt.sock"})
	}
	ctr["securityContext"] = map[string]any{"runAsUser": wire.NewInt(0), "privileged": privileged}
	rows := []any{app, n1, foot, synObj("v1", "ServiceAccount", "app", "builder", map[string]any{}, nil)}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, synKinds, rows...)
}

// KubeSeek-037 through the built-in YAML: a held root container mounting the
// node's runtime socket builds an image and runs it without the Kubernetes
// API. docker builds (T); containerd alone has no build API (U); without a
// socket mount the start capability is absent (F) unless the container has
// host control, which could reach the runtime another way (U).
func TestKubeSeek037RuntimeBuildChain(t *testing.T) {
	for _, c := range []struct {
		runtime    string
		privileged bool
		want       evaluate.Value
	}{{"docker", false, evaluate.True}, {"containerd", false, evaluate.Unknown}, {"", false, evaluate.False}, {"", true, evaluate.Unknown}} {
		pr := runBuiltin(t, runtimeCluster(t, c.runtime, c.privileged), "KubeSeek-037", "p001")
		if pr.Result.Value != c.want {
			t.Fatalf("%q privileged=%v: path %s, %v", c.runtime, c.privileged, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}
}

// captureCluster: a held hostNetwork root container (app/net-agent) on n1
// (containerd), a Service app/web selecting app/web-1 on n1, and another
// Service whose port declares appProtocol https.
func captureCluster(t *testing.T, hostNetwork bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	props := synNodeProps("10.0.0.11")
	props["status"].(map[string]any)["nodeInfo"] = map[string]any{"containerRuntimeVersion": "containerd://1.7.20"}
	n1 := synObj("v1", "Node", "", "n1", props, map[string]any{"kubernetes.io/hostname": "n1"})
	agent := synPod("app", "net-agent", "n1", "agent", "10.0.0.11")
	spec := agent["properties"].(map[string]any)["spec"].(map[string]any)
	spec["hostNetwork"] = hostNetwork
	spec["containers"].([]any)[0].(map[string]any)["securityContext"] = map[string]any{"runAsUser": wire.NewInt(0)}
	port := func(p int64, appProto string) []any {
		m := map[string]any{"name": "p", "port": wire.NewInt(p), "protocol": "TCP", "targetPort": wire.NewInt(8080)}
		if appProto != "" {
			m["appProtocol"] = appProto
		}
		return []any{m}
	}
	rows := []any{app, n1, agent,
		synObj("v1", "ServiceAccount", "app", "agent", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synPod("app", "web-1", "n1", "default", "10.244.1.70"),
		synObj("v1", "Service", "app", "web", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.80",
			"selector": map[string]any{"app": "web-1"}, "ports": port(80, "")}}, nil),
		synObj("v1", "Service", "app", "web-tls", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.81",
			"selector": map[string]any{"app": "web-1"}, "ports": port(443, "https")}}, nil),
	}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, synKinds, rows...)
}

// KubeSeek-027 through the built-in YAML: a held hostNetwork root container
// captures a flow to a Pod on its node. Visibility on the host interface and
// plaintext are bridged only by the vulnerable TRAFFIC_VISIBILITY and
// TRAFFIC_PLAINTEXT; a flow declaring TLS is F; a container outside the host
// network is F.
func TestKubeSeek027TrafficCaptureChain(t *testing.T) {
	pr := runBuiltin(t, captureCluster(t, true), "KubeSeek-027", "p001")
	o := stepOutcomes(pr)
	if pr.Result.Value != evaluate.True || o["vulnerable-v1"]["T"] == 0 || o["general-v1"]["T"] != 0 ||
		o["general-v1"]["s01:capture_visible_traffic=F:flow_declared_tls"] == 0 {
		t.Fatalf("path %s, %v", pr.Result.Value.Letter(), o)
	}
	for _, mr := range pr.Models {
		if mr.Profile.ID == "vulnerable-v1" && (!has(mr.Result.Assumptions, "TRAFFIC_VISIBILITY") || !has(mr.Result.Assumptions, "TRAFFIC_PLAINTEXT")) {
			t.Fatalf("assumptions %v", mr.Result.Assumptions)
		}
	}
	if pr = runBuiltin(t, captureCluster(t, false), "KubeSeek-027", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("no host network: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

// Without an observed --authorization-mode an RBAC denial is not
// decisive — a Webhook authorizer may allow it — so a path refuted only by
// RBAC stays U.
func TestUnobservedAuthorizationModesKeepRBACDenialOpen(t *testing.T) {
	restricted := map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}
	observed := privilegedCluster(t, restricted) // no namespace patch/update permission
	if pr := runBuiltin(t, observed, "KubeSeek-045", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("observed Node,RBAC: path %s", pr.Result.Value.Letter())
	}
	rows := append([]any{}, observed.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	unobserved := synSnapshotWith(t, synKinds, map[string]any{"components.process_arguments": nil}, rows...)
	pr := runBuiltinOpt(t, unobserved, "KubeSeek-045", "p001", Options{Search: SearchEnumerate})
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown ||
		o["general-v1"]["s01:change_admission_scope=U:authorization_modes_not_observed"] == 0 {
		t.Fatalf("unobserved modes: path %s, %v", pr.Result.Value.Letter(), o)
	}
	if g := runBuiltin(t, unobserved, "KubeSeek-045", "p001"); g.Result.Value != evaluate.Unknown {
		t.Fatalf("graph search, unobserved modes: path %s", g.Result.Value.Letter())
	}
}

// runUser evaluates one path of a user definition from testdata.
func runUser(t *testing.T, oc *observation.Context, file, def, path string) *PathRun {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Diagnostics) > 0 {
		t.Fatalf("user definition rejected: %+v", cat.Diagnostics)
	}
	sp := filepath.Join(dir, "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"user:`+def+`:user","path_id":"`+path+`"}]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, MaxCandidates: 256, Started: time.Now(),
		ModelPlan: plan, RetainAll: true})
	if err != nil {
		t.Fatal(err)
	}
	return r.Definitions[0].Paths[0]
}

// cleanupCluster: a foothold (app/ops-pod) whose ServiceAccount may patch
// ConfigMaps in app; app/victim has no finalizer; the garbage collector
// runs with its own ServiceAccount, which may delete anything.
func cleanupCluster(t *testing.T, gcRBAC bool) *observation.Context {
	app := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ks := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	crb := func(name, role, sa, ns string) map[string]any {
		return synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", name, map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": sa, "namespace": ns}}}, nil)
	}
	rows := []any{app, ks, n1,
		synObj("v1", "ServiceAccount", "app", "ops-sa", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "kube-system", "generic-garbage-collector", map[string]any{}, nil),
		synPod("app", "ops-pod", "n1", "ops-sa", "10.244.1.40"),
		synPod("kube-system", "kube-controller-manager-n1", "n1", "generic-garbage-collector", "10.0.0.11"),
		synObj("v1", "ConfigMap", "app", "victim", map[string]any{"metadata": map[string]any{"finalizers": []any{}}}, nil),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "cm-editor", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": []any{"patch"}}}}, nil),
		crb("cm-editor", "cm-editor", "ops-sa", "app"),
	}
	if gcRBAC {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "system:controller:generic-garbage-collector", map[string]any{"rules": []any{
				map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"delete", "get", "list", "watch"}}}}, nil),
			crb("system:controller:generic-garbage-collector", "system:controller:generic-garbage-collector", "generic-garbage-collector", "kube-system"))
	}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, synKinds, rows...)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager",
					"option_states": map[string]any{"controllers": "ABSENT_IN_API", "use-service-account-credentials": "PRESENT"},
					"options":       map[string]any{"use-service-account-credentials": true}}}}}
		}
	}
	return oc
}

// The controller.* operations through a user definition: patch the victim's
// ownerReferences to an absent owner so the garbage collector deletes it.
// Without the collector's delete permission the path is F.
func TestUserPathControllerCleanup(t *testing.T) {
	pr := runUser(t, cleanupCluster(t, true), "CUSTOM-910.yaml", "CUSTOM-910", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.True || o["general-v1"]["T"] == 0 {
		t.Fatalf("path %s, %v", pr.Result.Value.Letter(), o)
	}
	pr = runUser(t, cleanupCluster(t, false), "CUSTOM-910.yaml", "CUSTOM-910", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.False || o["general-v1"]["s01:cleanup_via_controller=F:cleanup_delete_rbac_denied"] == 0 {
		t.Fatalf("no collector permission: path %s, %v", pr.Result.Value.Letter(), o)
	}
}
