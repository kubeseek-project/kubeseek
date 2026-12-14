package recommend

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Fix points stage 2: WORKLOAD_SECURITY and NODE_SETTING candidates.

func settingSnapshot() *observation.Snapshot {
	node := func(name string) []any {
		return []any{map[string]any{"kind": "Node", "name": name, "uid": "node-" + name, "controller": true}}
	}
	return snapshot(
		obj{kind: "Node", name: "cp", uid: "node-cp"},
		obj{kind: "Node", name: "w1", uid: "node-w1"},
		// an operator owns the DaemonSet (as Tigera's Installation owns calico-node)
		obj{kind: "Installation", name: "default", uid: "inst-default"},
		obj{kind: "DaemonSet", ns: "sys", name: "agent", uid: "ds-agent", props: map[string]any{
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "agent"}}}},
			owners: []any{map[string]any{"kind": "Installation", "name": "default", "uid": "inst-default", "controller": true}}},
		obj{kind: "Pod", ns: "sys", name: "agent-a", uid: "pod-agent-a", labels: map[string]any{"app": "agent"},
			owners: []any{map[string]any{"kind": "DaemonSet", "name": "agent", "uid": "ds-agent", "controller": true}}},
		obj{kind: "Pod", ns: "sys", name: "agent-b", uid: "pod-agent-b", labels: map[string]any{"app": "agent"},
			owners: []any{map[string]any{"kind": "DaemonSet", "name": "agent", "uid": "ds-agent", "controller": true}}},
		obj{kind: "Service", ns: "sys", name: "agent-metrics", uid: "svc-agent", props: map[string]any{
			"spec": map[string]any{"selector": map[string]any{"app": "agent"}}}},
		obj{kind: "Job", ns: "app", name: "backup", uid: "job-backup"},
		obj{kind: "Pod", ns: "app", name: "backup-x", uid: "pod-backup",
			owners: []any{map[string]any{"kind": "Job", "name": "backup", "uid": "job-backup", "controller": true}}},
		obj{kind: "Pod", ns: "kube-system", name: "kube-apiserver-cp", uid: "pod-apiserver",
			labels: map[string]any{"component": "kube-apiserver", "tier": "control-plane"}, owners: node("cp")},
		obj{kind: "Pod", ns: "edge", name: "proxy-w1", uid: "pod-proxy-w1", labels: map[string]any{"app": "proxy"}, owners: node("w1")},
	)
}

func settingAlt(kind, fix string, object map[string]any, detail map[string]any, request string) map[string]any {
	return map[string]any{"kind": kind, "fix": fix, "objects": []any{object}, "requests": []any{request}, "detail": detail}
}

func ref(kind, ns, name, uid string) map[string]any {
	return map[string]any{"kind": kind, "namespace": ns, "name": name, "uid": uid}
}

func settingsOf(s ...string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func settingReport(t *testing.T) *adapter.Report {
	t.Helper()
	ws := func(object map[string]any, container string, extra map[string]any, settings ...string) map[string]any {
		d := map[string]any{"container": container, "settings": settingsOf(settings...)}
		for k, v := range extra {
			d[k] = v
		}
		return settingAlt("WORKLOAD_SECURITY", "remove_host_access_settings", object, d, "host control: root")
	}
	agentPriv := ws(ref("DaemonSet", "sys", "agent", "ds-agent"), "agent", nil, "privileged")
	agentAll := ws(ref("DaemonSet", "sys", "agent", "ds-agent"), "agent", nil, "privileged", "hostPID", "hostPath / (volume root)")
	backup := ws(ref("Job", "app", "backup", "job-backup"), "backup", nil, "hostPath /var/run (volume run)")
	apiserver := ws(ref("Pod", "kube-system", "kube-apiserver-cp", "pod-apiserver"), "kube-apiserver",
		map[string]any{"static_pod_of_node": "cp"}, "hostPath /etc/kubernetes/pki (volume k8s-certs, read-only)")
	nodeW1 := settingAlt("NODE_SETTING", "disable_static_pod_path", ref("Node", "", "w1", "node-w1"),
		map[string]any{"settings": settingsOf("staticPodPath=/etc/kubernetes/manifests"), "assumed": "STATIC_POD_CONFIG"},
		"kubelet runs static Pod manifests")
	nodeCP := settingAlt("NODE_SETTING", "disable_static_pod_path", ref("Node", "", "cp", "node-cp"),
		map[string]any{"settings": settingsOf("staticPodPath=/etc/kubernetes/manifests")}, "kubelet runs static Pod manifests")
	gap := map[string]any{"kind": "ADMISSION_GAP", "fix": "set_psa_enforce", "objects": []any{ref("Namespace", "", "app", "ns-app")},
		"requests": []any{"create pods in app"}}
	doc := map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{
			map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
				"paths": []any{
					tpath("p001", 10, point(6, agentPriv, agentAll), point(4, backup, apiserver)),
					tpath("p002", 8, point(8, nodeW1, nodeCP)),
					tpath("p003", 2, point(2, gap)),
				}},
		},
	}
	raw, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := adapter.Parse(v.(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	return rep
}

func buildSettings(t *testing.T) *Output {
	t.Helper()
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &observation.Context{Snapshot: settingSnapshot(), SnapshotSHA: snapSHA}
	out, err := Build(Inputs{Report: settingReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, clusterScope: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	kAgentPriv = "workload.security|WORKLOAD_SECURITY|DaemonSet/sys/agent|agent|privileged"
	kAgentAll  = "workload.security|WORKLOAD_SECURITY|DaemonSet/sys/agent|agent|privileged,hostPID,hostPath / (volume root)"
	kBackup    = "workload.security|WORKLOAD_SECURITY|Job/app/backup|backup|hostPath /var/run (volume run)"
	kAPIServer = "workload.security|WORKLOAD_SECURITY|Pod/kube-system/kube-apiserver-cp|kube-apiserver|hostPath /etc/kubernetes/pki (volume k8s-certs, read-only)"
	kNodeW1    = "node.setting|NODE_SETTING|Node//w1||staticPodPath=/etc/kubernetes/manifests"
	kNodeCP    = "node.setting|NODE_SETTING|Node//cp||staticPodPath=/etc/kubernetes/manifests"
)

func TestSettingCandidatesAndModes(t *testing.T) {
	o := buildSettings(t)
	if o.Summary.Candidates != 6 {
		keys := []string{}
		for _, c := range o.Candidates {
			keys = append(keys, c.Key)
		}
		t.Fatalf("candidates = %v", keys)
	}
	// one workload with two setting lists is two changes
	if candidateOf(o, kAgentPriv).Key == candidateOf(o, kAgentAll).Key {
		t.Fatal("setting lists merged")
	}
	modes := map[string]string{kAgentPriv: "edit_pod_template", kBackup: "recreate_workload",
		kAPIServer: "edit_static_manifest", kNodeW1: "kubelet_config", kNodeCP: "kubelet_config"}
	for k, m := range modes {
		c := candidateOf(o, k)
		if len(c.Changes) != 1 || c.Changes[0].Mode != m || !c.Changes[0].Observed {
			t.Fatalf("%s changes = %+v", k, c.Changes)
		}
	}
	api := candidateOf(o, kAPIServer)
	if api.Changes[0].Node != "cp" || !has(api.Limitations, candidate.LimitControlPlane) || !has(api.Limitations, candidate.LimitStaticManifest) {
		t.Fatalf("apiserver = %+v", api.Candidate)
	}
	w1 := candidateOf(o, kNodeW1)
	if w1.Assumed != "STATIC_POD_CONFIG" || !has(w1.Limitations, candidate.LimitSettingAssumed) ||
		!has(w1.Limitations, candidate.LimitStaticPodsStop) || has(w1.Limitations, candidate.LimitControlPlane) {
		t.Fatalf("w1 = %+v", w1.Candidate)
	}
	if !has(candidateOf(o, kNodeCP).Limitations, candidate.LimitControlPlane) {
		t.Fatal("cp node: control plane static Pods not flagged")
	}
	if !has(candidateOf(o, kAgentPriv).Limitations, candidate.LimitWorkloadFunction) {
		t.Fatal("workload function limitation missing")
	}
	if d := candidateOf(o, kAgentAll).Description; !strings.Contains(d, "DaemonSet sys/agent") || !strings.Contains(d, "privileged") {
		t.Fatalf("description = %q", d)
	}
	if o.Summary.UnsupportedFixKinds["ADMISSION_GAP"] != 1 || !reflect.DeepEqual(o.Summary.TPathsUnsupportedOnly, []string{"S1/p003"}) {
		t.Fatalf("summary = %+v", o.Summary)
	}
}

func TestSettingServiceImpact(t *testing.T) {
	c := criterion(buildSettings(t), criteria.ServiceImpact)
	m := c.CandidateMetrics[kAgentPriv]
	if m["services"] != 1 || m["workloads"] != 1 || m["pods"] != 2 || m["restarted_pods"] != 2 ||
		m["subjects"] != 0 || m["removed_settings"] != 1 {
		t.Fatalf("agent = %v", m)
	}
	if m := c.CandidateMetrics[kNodeW1]; m["workloads"] != 1 || m["restarted_pods"] != 1 ||
		!reflect.DeepEqual(m["workload_names"], []string{"Pod edge/proxy-w1"}) {
		t.Fatalf("w1 = %v", m)
	}
	unknown := map[string]string{}
	for _, u := range c.Unknown {
		unknown[u.Key] = u.Reason
	}
	if unknown[kAPIServer] != criteria.ReasonControlPlane || unknown[kNodeCP] != criteria.ReasonControlPlane || len(unknown) != 2 {
		t.Fatalf("unknown = %v", unknown)
	}
}

func TestSettingEase(t *testing.T) {
	c := criterion(buildSettings(t), criteria.Ease)
	grades := map[string]string{kAgentPriv: "MODERATE", kAgentAll: "MODERATE", kBackup: "COMPLEX",
		kAPIServer: "COMPLEX", kNodeW1: "COMPLEX"}
	for k, g := range grades {
		if got := c.CandidateMetrics[k]["grade"]; got != g {
			t.Fatalf("%s grade = %v, want %s", k, got, g)
		}
	}
	// three settings in one Pod template are one edit
	if m := c.CandidateMetrics[kAgentAll]; m["changes"] != 1 || m["steps"] != 7 || m["rollout"] != true {
		t.Fatalf("agent all = %v", m)
	}
	// both setting lists are one edit of the same template: they tie
	if !reflect.DeepEqual(c.Tiers[0], []string{kAgentPriv, kAgentAll}) {
		t.Fatalf("ease tiers = %v", c.Tiers)
	}
}

func TestSettingOutputMeetsContract(t *testing.T) {
	o := buildSettings(t)
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(raw); err != nil {
		t.Fatal(err)
	}
}

func TestSettingAlternativeNeedsSettings(t *testing.T) {
	doc := map[string]any{"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA,
		"results": []any{map[string]any{"id": "S1", "paths": []any{tpath("p001", 1, point(1,
			settingAlt("WORKLOAD_SECURITY", "remove_host_access_settings", ref("DaemonSet", "sys", "agent", "ds-agent"),
				map[string]any{"container": "agent"}, "host control: root")))}}}}
	if _, err := adapter.Parse(doc); err == nil || !strings.Contains(err.Error(), "settings missing") {
		t.Fatalf("err = %v", err)
	}
}

// imdsSnapshot is the setting snapshot plus Pods on node w1 that an IMDS
// change does or does not reach, with the Pod collection's status.
func imdsSnapshot(podStatus string) *observation.Snapshot {
	s := settingSnapshot()
	env := func(names ...string) []any {
		out := make([]any, len(names))
		for i, n := range names {
			out[i] = map[string]any{"name": n}
		}
		return out
	}
	pod := func(node string, spec map[string]any, phase string, containerEnv []any) map[string]any {
		if spec == nil {
			spec = map[string]any{}
		}
		spec["nodeName"] = node
		c := map[string]any{"name": "main"}
		if containerEnv != nil {
			c["env"] = containerEnv
		}
		spec["containers"] = []any{c}
		return map[string]any{"spec": spec, "status": map[string]any{"phase": phase}}
	}
	owner := func(kind, name, uid string) []any {
		return []any{map[string]any{"kind": kind, "name": name, "uid": uid, "controller": true}}
	}
	irsa := env("AWS_STS_REGIONAL_ENDPOINTS", "AWS_DEFAULT_REGION", "AWS_REGION", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE")
	extra := snapshot(
		obj{kind: "Deployment", ns: "app", name: "web", uid: "dep-web"},
		obj{kind: "Service", ns: "app", name: "web", uid: "svc-web", props: map[string]any{
			"spec": map[string]any{"selector": map[string]any{"app": "web"}}}},
		// an app Pod using the SDK's default chain: loses IMDS
		obj{kind: "Pod", ns: "app", name: "web-1", uid: "pod-web-1", labels: map[string]any{"app": "web"},
			props: pod("w1", nil, "Running", nil), owners: owner("Deployment", "web", "dep-web")},
		// the same workload on another node is not reached
		obj{kind: "Pod", ns: "app", name: "web-2", uid: "pod-web-2", labels: map[string]any{"app": "web"},
			props: pod("cp", nil, "Running", nil), owners: owner("Deployment", "web", "dep-web")},
		// host network (VPC CNI) keeps IMDS at one hop
		obj{kind: "DaemonSet", ns: "kube-system", name: "aws-node", uid: "ds-aws-node"},
		obj{kind: "Pod", ns: "kube-system", name: "aws-node-w1", uid: "pod-aws-node-w1",
			props: pod("w1", map[string]any{"hostNetwork": true}, "Running", nil), owners: owner("DaemonSet", "aws-node", "ds-aws-node")},
		// IRSA variables injected into every container: does not need IMDS
		obj{kind: "ServiceAccount", ns: "kube-system", name: "ebs-csi", uid: "sa-ebs-csi", props: map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/ebs-csi"}}}},
		obj{kind: "Pod", ns: "kube-system", name: "ebs-csi-controller", uid: "pod-ebs-csi",
			props: pod("w1", map[string]any{"serviceAccountName": "ebs-csi"}, "Running", irsa)},
		// the ServiceAccount is annotated but the Pod was made before (no
		// variables): it still uses the node role through IMDS
		obj{kind: "Pod", ns: "kube-system", name: "uploader", uid: "pod-uploader",
			props: pod("w1", map[string]any{"serviceAccountName": "ebs-csi"}, "Running", nil)},
		// Pod Identity credentials but no region variable: the region may
		// come from IMDS
		obj{kind: "Pod", ns: "app", name: "reporter", uid: "pod-reporter",
			props: pod("w1", nil, "Running", env("AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"))},
		// an ended Pod runs nothing
		obj{kind: "Pod", ns: "app", name: "migrate", uid: "pod-migrate", props: pod("w1", nil, "Succeeded", nil)},
	)
	for _, r := range extra.Resources {
		s.Resources = append(s.Resources, r)
		s.ByUID[r.Ref.UID] = r
	}
	s.Collections = map[string]*observation.Collection{
		"K8S::core::Pod": {Key: "K8S::core::Pod", Status: podStatus},
	}
	return s
}

func TestEC2IMDSHardeningRecommendation(t *testing.T) {
	imdsAlt := settingAlt("NODE_SETTING", "enforce_imdsv2_hop_limit_1", ref("Node", "", "w1", "node-w1"),
		// the detail the engine writes (contracts/report/fix-points-v1.json imdsDetail)
		map[string]any{"settings": settingsOf("ec2_imds_metadata_options=http_tokens:optional,hop_limit:2"), "node_name": "w1",
			"instance_id": "i-0abc1234567890def", "http_endpoint": "enabled", "http_tokens": "optional", "host_network": false,
			"role_arn": "arn:aws:iam::123456789012:role/eks-node-role", "http_put_response_hop_limit": int64(2)},
		"IMDS w1 -> arn:aws:iam::123456789012:role/eks-node-role")
	imdsAlt["key"] = "NODE_SETTING|imds|w1"
	doc := map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{
			map[string]any{"id": "KubeSeek-074", "definition_ref": "builtin:KubeSeek-074", "scenario_sha256": "h-imds",
				// current fix points shape: the adapter validates it against the contract
				"paths": []any{v1Path("p001", 3, 1, v1Point(3, 3, 1, imdsAlt))}},
		},
	}
	raw, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := adapter.Parse(v.(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	imp := loadImpact(t, `format: kubeseek.recommend.impact.v1
policy_version: test/1
status: APPROVED
classes:
  - {key: cluster_control, score: 9, severity: CRITICAL, label: "x"}
  - {key: workload_execution, score: 7, severity: HIGH, label: "y"}
  - {key: node_control, score: 9, severity: CRITICAL, label: "n"}
  - {key: credential_access, score: 7, severity: HIGH, label: "c"}
  - {key: service_control, score: 7, severity: HIGH, label: "s"}
  - {key: limited_read, score: 5, severity: MEDIUM, label: "l"}
  - {key: evidence_deletion, score: 4, severity: MEDIUM, label: "e"}
  - {key: internal_reach, score: 2, severity: LOW, label: "i"}
scenarios:
  - {id: KubeSeek-074, definition_ref: "builtin:KubeSeek-074", scenario_sha256: "h-imds", class: credential_access, score: 7, basis: "b"}
`)
	build := func(podStatus string) *Output {
		ctx := &observation.Context{Snapshot: imdsSnapshot(podStatus), SnapshotSHA: snapSHA}
		o, err := Build(Inputs{Report: rep, Context: ctx, Impact: imp, Procedures: proc, clusterScope: true})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	o := build(observation.CollectionComplete)
	if len(o.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(o.Candidates))
	}
	c := o.Candidates[0]
	if c.Family != candidate.FamilyNodeSetting || len(c.Changes) != 1 || c.Changes[0].Mode != "ec2_imds_options" {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	if !strings.Contains(c.Description, "IMDSv2") {
		t.Fatalf("unexpected description: %q", c.Description)
	}
	// classified as credential_access (7, N-02)
	if rm := c.Metrics[criteria.Risk]; rm["setting_score"] != 7 || rm["setting_class"] != "credential_access" {
		t.Fatalf("risk metrics = %v, want setting_score=7 credential_access", rm)
	}
	// nothing restarts, but the running Pods on w1 outside the host network
	// and without injected AWS credentials and region lose IMDS: the mirror
	// Pod, web-1, uploader and reporter (not aws-node, ebs-csi-controller,
	// the ended migrate, nor web-2 on cp)
	sm := c.Metrics[criteria.ServiceImpact]
	if sm["restarted_pods"] != 0 || sm["pods"] != 4 || sm["workloads"] != 4 || sm["services"] != 1 ||
		!reflect.DeepEqual(sm["service_names"], []string{"app/web"}) ||
		!reflect.DeepEqual(sm["workload_names"], []string{"Deployment app/web", "Pod app/reporter", "Pod edge/proxy-w1", "Pod kube-system/uploader"}) {
		t.Fatalf("service metrics = %v", sm)
	}
	for _, l := range []string{candidate.LimitNodePodsLoseIMDS, candidate.LimitWorkloadFunction, candidate.LimitCloudInstanceConfig} {
		if !has(c.Limitations, l) || o.Limitations[l] == "" {
			t.Fatalf("limitation %s: candidate %v, note %q", l, c.Limitations, o.Limitations[l])
		}
	}
	// the Pods on the node are not known without a complete Pod collection:
	// UNKNOWN, never zero
	partial := build(observation.CollectionPartialSelector)
	if _, ok := partial.Candidates[0].Metrics[criteria.ServiceImpact]; ok {
		t.Fatalf("partial Pod collection has service metrics %v", partial.Candidates[0].Metrics[criteria.ServiceImpact])
	}
	unknown := criterion(partial, criteria.ServiceImpact).Unknown
	if len(unknown) != 1 || unknown[0].Reason != criteria.ReasonNodePodsNotObserved || partial.Limitations[criteria.ReasonNodePodsNotObserved] == "" {
		t.Fatalf("partial unknown = %v", unknown)
	}
	// a cloud API change plus the node template is not a one-field API update
	if em := c.Metrics[criteria.Ease]; em["grade"] != "COMPLEX" {
		t.Fatalf("ease metrics = %v, want COMPLEX", em)
	}
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
	outRaw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(outRaw); err != nil {
		t.Fatalf("output schema validation failed: %v", err)
	}
}
