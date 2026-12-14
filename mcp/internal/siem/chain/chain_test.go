package chain

import (
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
)

func TestWorkloadNames(t *testing.T) {
	for in, want := range map[string]string{
		"checkout-6c9f7d8b5-x2kq4": "checkout", // Deployment -> ReplicaSet -> Pod
		"checkout":                 "checkout",
		"etl-x2kq4":                "etl",         // Job / DaemonSet pod
		"nightly-29481120-x2kq4":   "nightly",     // CronJob -> Job -> Pod
		"db-0":                     "db",          // StatefulSet ordinal
		"kube-proxy":               "kube-proxy",  // vowel: never a generated suffix
		"nginx-proxy":              "nginx-proxy", // ditto
		"ks-replay-pod":            "ks-replay-pod",
		"api-b2c4d":                "api", // a real name that looks generated
	} {
		if got := fields.Workload(in); got != want {
			t.Errorf("Workload(%q) = %q, want %q", in, got, want)
		}
	}
	if fields.SANamespace("system:serviceaccount:shop:web") != "shop" || fields.SANamespace("alice") != "" {
		t.Fatal("SANamespace")
	}
}

func sig(step, action string, res []string, subs []string, verbs []string) *ir.Signal {
	return &ir.Signal{SignalID: "sig-" + step, StepID: step, Action: action, Resources: res, Subs: subs, Verbs: verbs, DefaultLevel: "medium"}
}

func TestPlanPath(t *testing.T) {
	x := &ir.IR{
		Source:           ir.Source{ScenarioID: "KubeSeek-T", PathID: "p001"},
		StepOrder:        []string{"s00", "s01", "s02", "s03", "s04", "s05", "s06", "s07"},
		IdentitySwitches: []string{"s03"},
		Signals: []*ir.Signal{
			sig("s00", "create_pod_with_sa", []string{"pods"}, nil, []string{"create"}),
			sig("s01", "create_workload", []string{"deployments"}, nil, []string{"create", "patch"}),
			sig("s04", "read_secret", []string{"secrets"}, nil, []string{"get"}),
			sig("s05", "create_pod_with_sa", []string{"pods"}, nil, []string{"create"}),
		},
	}
	cov := []rt.StepCoverage{
		{StepID: "s00", Action: "create_pod_with_sa", Telemetry: rt.CoveredAudit},
		{StepID: "s01", Action: "create_workload", Telemetry: rt.CoveredAudit},
		{StepID: "s02", Action: "read_provided_token", Telemetry: rt.CoveredRuntime, RuleKey: "read_provided_token"},
		{StepID: "s03", Action: "use_token_for_api", Telemetry: rt.CoveredRuntime, RuleKey: "use_token_for_api"},
		{StepID: "s04", Action: "read_secret", Telemetry: rt.CoveredAudit},
		{StepID: "s05", Action: "create_pod_with_sa", Telemetry: rt.CoveredAudit},
		{StepID: "s06", Action: "read_host_file", Telemetry: rt.CoveredRuntime, RuleKey: "read_host_file"},
		{StepID: "s07", Action: "write_host_file", Telemetry: rt.CoveredRuntime, RuleKey: "write_host_file"},
	}
	in := Inputs{IR: x, Coverage: cov,
		AuditRules:   map[string]string{"sig-s00": "a0", "sig-s01": "a1", "sig-s04": "a4", "sig-s05": "a5"},
		RuntimeRules: map[string]RuntimeRule{"read_provided_token": {ID: "r2"}, "use_token_for_api": {ID: "r3"}, "read_host_file": {ID: "r6"}, "write_host_file": {ID: "r7"}},
	}
	plans, notes := PlanPath(in)
	if len(plans) != 2 {
		t.Fatalf("plans: %+v notes %v", plans, notes)
	}
	got := func(p Plan) string {
		var s []string
		for _, st := range p.Steps {
			s = append(s, st.StepID+":"+strings.TrimPrefix(st.Key, "kubeseek.workload."))
		}
		return strings.Join(s, " ")
	}
	// s00 is replaced by the later anchor s01 (no runtime step in between);
	// s05 creates a pod with the stolen token, which ends the first chain;
	// s06 and s07 run in the new pod.
	if g := got(plans[0]); g != "s01:objectref s02:runtime s03:runtime s04:token s05:token" {
		t.Fatalf("first chain %s", g)
	}
	if g := got(plans[1]); g != "s06:runtime s07:runtime" {
		t.Fatalf("second chain %s", g)
	}
	if !plans[0].CrossTelemetry() || plans[1].CrossTelemetry() {
		t.Fatal("cross-telemetry flags")
	}

	// Without the pod's own token, later audit requests cannot join.
	cov[1+1].Action = "read_host_file"
	plans, _ = PlanPath(in)
	if g := got(plans[0]); g != "s01:objectref s02:runtime s03:runtime" {
		t.Fatalf("no pod token: %s", g)
	}
}

// rules: a1 (create deployment), r2 (cat reads a token), a4 (get secret).
func testRules(t *testing.T) (map[string]*sigma.Rule, map[string]string) {
	t.Helper()
	src := map[string]string{
		"11111111-1111-5111-8111-111111111111": `title: Workload Created
id: 11111111-1111-5111-8111-111111111111
status: experimental
logsource:
  product: kubernetes
  service: audit
  category: application
detection:
  selection:
    verb: create
    objectRef.resource: deployments
  condition: selection
level: medium
`,
		"22222222-2222-5222-8222-222222222222": `title: Token Read
id: 22222222-2222-5222-8222-222222222222
status: experimental
logsource:
  product: linux
  service: falco
  category: file_access
detection:
  selection:
    proc.name: cat
    fd.name|startswith: /var/run/secrets/kubernetes.io/serviceaccount/
  condition: selection
level: medium
`,
		"44444444-4444-5444-8444-444444444444": `title: Secret Read
id: 44444444-4444-5444-8444-444444444444
status: experimental
logsource:
  product: kubernetes
  service: audit
  category: application
detection:
  selection:
    verb: get
    objectRef.resource: secrets
  condition: selection
level: high
`,
	}
	bases := map[string]*sigma.Rule{}
	tels := map[string]string{}
	for id, y := range src {
		r, issues := sigma.Parse([]byte(y))
		if r == nil {
			t.Fatalf("%s: %v", id, issues)
		}
		bases[id] = r
		tels[id] = compile.RuleTelemetry(r)
	}
	return bases, tels
}

func testChain() *sigma.Rule {
	p := Plan{ScenarioID: "KubeSeek-T", PathID: "p001", Steps: []Step{
		{StepID: "s01", Action: "create_workload", Telemetry: rt.CoveredAudit, Key: fields.EntityObjectRef, RuleID: "11111111-1111-5111-8111-111111111111", Level: "medium"},
		{StepID: "s02", Action: "read_provided_token", Telemetry: rt.CoveredRuntime, Key: fields.EntityRuntime, RuleID: "22222222-2222-5222-8222-222222222222", Level: "medium"},
		{StepID: "s04", Action: "read_secret", Telemetry: rt.CoveredAudit, Key: fields.EntityToken, RuleID: "44444444-4444-5444-8444-444444444444", Level: "high"},
	}}
	return Rule(p, Request{Date: "2026-11-30", Status: "TRUE"})
}

func TestRuleRoundTripAndValidation(t *testing.T) {
	bases, _ := testRules(t)
	r := testChain()
	y := sigma.Emit(r)
	if !strings.Contains(y, "aliases:\n    workload:\n      11111111-1111-5111-8111-111111111111: kubeseek.workload.objectref") {
		t.Fatalf("aliases not emitted:\n%s", y)
	}
	parsed, res := validate.YAML(y, validate.Context{Bundle: bases})
	if !res.Valid {
		t.Fatalf("chain invalid: %+v", res.Errors)
	}
	if !IsChain(parsed) || strings.Join(Keys(parsed), ",") != fields.EntityObjectRef+","+fields.EntityRuntime+","+fields.EntityToken {
		t.Fatalf("keys %v", Keys(parsed))
	}
	if sigma.Emit(parsed) != y {
		t.Fatal("emit(parse(x)) != x")
	}
	// A runtime rule keyed by an audit entity key is rejected.
	bad := strings.Replace(y, "22222222-2222-5222-8222-222222222222: kubeseek.workload.runtime", "22222222-2222-5222-8222-222222222222: kubeseek.workload.token", 1)
	if _, res := validate.YAML(bad, validate.Context{Bundle: bases}); res.Valid || !hasCode(res.Errors, "E-COR-005") {
		t.Fatalf("telemetry mismatch accepted: %+v", res.Errors)
	}
	bad = strings.Replace(y, "kubeseek.workload.objectref", "objectRef.name", 1)
	if _, res := validate.YAML(bad, validate.Context{Bundle: bases}); res.Valid || !hasCode(res.Errors, "E-COR-005") {
		t.Fatalf("raw field alias accepted: %+v", res.Errors)
	}
}

func hasCode(is []diag.Issue, code string) bool {
	for _, i := range is {
		if i.Code == code {
			return true
		}
	}
	return false
}

func TestEvaluateJoinsOneWorkload(t *testing.T) {
	bases, tels := testRules(t)
	r := testChain()
	t0 := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	create := func(id, ns, name string, at time.Duration) *Event {
		return &Event{ID: id, Telemetry: fields.Audit, Time: t0.Add(at), Data: map[string]any{
			"verb": "create", "objectRef": map[string]any{"resource": "deployments", "namespace": ns, "name": name},
			"user": map[string]any{"username": "mallory"}}}
	}
	read := func(id, ns, pod string, at time.Duration) *Event {
		return &Event{ID: id, Telemetry: fields.Runtime, Time: t0.Add(at), Data: rt.NestFields(map[string]any{
			"proc.name": "cat", "fd.name": "/var/run/secrets/kubernetes.io/serviceaccount/token", "k8s.ns.name": ns, "k8s.pod.name": pod})}
	}
	secret := func(id, ns, pod string, at time.Duration) *Event {
		return &Event{ID: id, Telemetry: fields.Audit, Time: t0.Add(at), Data: map[string]any{
			"verb": "get", "objectRef": map[string]any{"resource": "secrets", "namespace": "kube-system", "name": "admin"},
			"user": map[string]any{"username": "system:serviceaccount:" + ns + ":web", "extra": map[string]any{fields.PodNameExtra: []any{pod}}}}}
	}
	evs := []*Event{
		// a: one Deployment end to end (pod names carry generated suffixes)
		create("a1", "a", "web", 0), read("a2", "a", "web-6c9f7d8b5-x2kq4", time.Minute), secret("a3", "a", "web-6c9f7d8b5-zz2t4", 2*time.Minute),
		// b: the token is read in another workload of the namespace
		create("b1", "b", "web", 0), read("b2", "b", "sidecar-6c9f7d8b5-x2kq4", time.Minute), secret("b3", "b", "sidecar-6c9f7d8b5-x2kq4", 2*time.Minute),
		// c: right workload, wrong order
		read("c2", "c", "web-0", 0), create("c1", "c", "web", time.Minute), secret("c3", "c", "web-0", 2*time.Minute),
		// d: the secret is read with a legacy token (no pod name)
		create("d1", "d", "web", 0), read("d2", "d", "web-x2kq4", time.Minute), secret("d3", "d", "", 2*time.Minute),
		// e: too slow for the 30m span
		create("e1", "e", "web", 0), read("e2", "e", "web-x2kq4", time.Minute), secret("e3", "e", "web-x2kq4", 31*time.Minute),
	}
	m, err := Evaluate(r, bases, tels, 1800, NewCorpus(evs))
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 || m[0].Key != "a/web" {
		t.Fatalf("matches %+v", m)
	}
}

func TestCompileChainAllTargets(t *testing.T) {
	bases, _ := testRules(t)
	r := testChain()
	for _, tc := range []struct {
		target, lang string
		want         []string
	}{
		{"elastic", "esql", []string{"FROM logs-kubernetes.audit_logs-*, falco*", "MV_EXPAND ks_entity", "ks_entity = SPLIT(CONCAT(COALESCE(ks_k1, \"\"), \"|\", COALESCE(ks_k2, \"\"), \"|\", COALESCE(ks_k3, \"\")), \"|\")", "ks_t3 = CASE((", ") AND ks_k3 == ks_entity, @timestamp, null)", "MV_FIRST(`kubernetes.audit.user.extra.authentication.kubernetes.io/pod-name`)", "CONCAT(output_fields.k8s.ns.name, \"/\"", "BY ks_entity", "DATE_DIFF(\"second\", ks_first1, ks_first3) <= 1800"}},
		{"splunk", "spl", []string{"(index=kube_audit sourcetype=\"kube:apiserver:audit\") OR (index=falco sourcetype=\"falco\")", "mvindex('user.extra.authentication.kubernetes.io/pod-name{}', 0)", "ks_entity=mvappend(ks_k1, ks_k2, ks_k3)", "| mvexpand ks_entity", "AND ks_k3==ks_entity,_time,null())", "by ks_entity"}},
		{"sentinel", "kql", []string{"union (AKSAudit), (Falco_CL)", "User.extra[\"authentication.kubernetes.io/pod-name\"][0]", "ks_entity = pack_array(ks_k1, ks_k2, ks_k3)", "mv-expand ks_entity to typeof(string)", "and ks_k3 == ks_entity)", "by ks_entity"}},
	} {
		q, err := compile.Chain(r, bases, tc.target, tc.lang, 1800, compile.ChainSources{})
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(q.Query, w) {
				t.Errorf("%s query lacks %q:\n%s", tc.target, w, q.Query)
			}
		}
	}
	if _, err := compile.Chain(r, bases, "elastic", "lucene", 1800, compile.ChainSources{}); err == nil {
		t.Fatal("lucene cannot express a chain")
	}
}

// Sentinel tables that keep the whole audit event as JSON read the token's
// pod name below the profile's raw event, not from AKSAudit's User column.
func TestCompileChainRawEventProfiles(t *testing.T) {
	bases, _ := testRules(t)
	r := testChain()
	for _, tc := range []struct {
		profile string
		want    []string
	}{
		{"eks-custom", []string{"union (EKSAudit_CL), (Falco_CL)",
			"tostring(parse_json(tostring(AuditEvent)).user.extra[\"authentication.kubernetes.io/pod-name\"][0])",
			"tostring(parse_json(tostring(AuditEvent)).user.username)",
			"tostring(parse_json(tostring(AuditEvent)).objectRef.namespace)"}},
		{"azure-diagnostics-legacy", []string{"union (AzureDiagnostics | where Category == \"kube-audit\"), (Falco_CL)",
			"tostring(parse_json(log_s).user.extra[\"authentication.kubernetes.io/pod-name\"][0])"}},
	} {
		q, err := compile.Chain(r, bases, "sentinel", "kql", 1800, compile.ChainSources{AuditProfile: tc.profile})
		if err != nil {
			t.Fatalf("%s: %v", tc.profile, err)
		}
		if q.Profile != tc.profile+"+sentinel-falco-custom" {
			t.Errorf("%s: query profile %q", tc.profile, q.Profile)
		}
		for _, w := range tc.want {
			if !strings.Contains(q.Query, w) {
				t.Errorf("%s query lacks %q:\n%s", tc.profile, w, q.Query)
			}
		}
		if strings.Contains(q.Query, "User.extra") {
			t.Errorf("%s query reads the AKSAudit User column:\n%s", tc.profile, q.Query)
		}
	}
}

// An event that matches several steps joins each of them under that step's
// key: a DaemonSet created with a stolen token is also "a controller created"
// (keyed by the object it creates), yet it must still complete the chain of
// the workload whose token was used.
func TestEvaluateEventMatchingSeveralSteps(t *testing.T) {
	bases, tels := testRules(t)
	for id, y := range map[string]string{
		"55555555-5555-5555-8555-555555555555": `title: Controller Created
id: 55555555-5555-5555-8555-555555555555
status: experimental
logsource:
  product: kubernetes
  service: audit
  category: application
detection:
  selection:
    verb: create
    objectRef.resource:
      - deployments
      - daemonsets
  condition: selection
level: medium
`,
		"66666666-6666-5666-8666-666666666666": `title: DaemonSet Created
id: 66666666-6666-5666-8666-666666666666
status: experimental
logsource:
  product: kubernetes
  service: audit
  category: application
detection:
  selection:
    verb: create
    objectRef.resource: daemonsets
  condition: selection
level: high
`} {
		r, issues := sigma.Parse([]byte(y))
		if r == nil {
			t.Fatalf("%s: %v", id, issues)
		}
		bases[id] = r
		tels[id] = compile.RuleTelemetry(r)
	}
	r := Rule(Plan{ScenarioID: "KubeSeek-T", PathID: "p002", Steps: []Step{
		{StepID: "s01", Action: "create_controller_with_sa", Telemetry: rt.CoveredAudit, Key: fields.EntityObjectRef, RuleID: "55555555-5555-5555-8555-555555555555", Level: "medium"},
		{StepID: "s02", Action: "read_provided_token", Telemetry: rt.CoveredRuntime, Key: fields.EntityRuntime, RuleID: "22222222-2222-5222-8222-222222222222", Level: "medium"},
		{StepID: "s04", Action: "deploy_daemonset", Telemetry: rt.CoveredAudit, Key: fields.EntityToken, RuleID: "66666666-6666-5666-8666-666666666666", Level: "high"},
	}}, Request{Date: "2026-11-30", Status: "TRUE"})
	t0 := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	evs := []*Event{
		{ID: "f1", Telemetry: fields.Audit, Time: t0, Data: map[string]any{
			"verb": "create", "objectRef": map[string]any{"resource": "deployments", "namespace": "f", "name": "web"},
			"user": map[string]any{"username": "mallory"}}},
		{ID: "f2", Telemetry: fields.Runtime, Time: t0.Add(time.Minute), Data: rt.NestFields(map[string]any{
			"proc.name": "cat", "fd.name": "/var/run/secrets/kubernetes.io/serviceaccount/token", "k8s.ns.name": "f", "k8s.pod.name": "web-6c9f7d8b5-x2kq4"})},
		{ID: "f3", Telemetry: fields.Audit, Time: t0.Add(2 * time.Minute), Data: map[string]any{
			"verb": "create", "objectRef": map[string]any{"resource": "daemonsets", "namespace": "kube-system", "name": "node-probe"},
			"user": map[string]any{"username": "system:serviceaccount:f:web", "extra": map[string]any{fields.PodNameExtra: []any{"web-6c9f7d8b5-x2kq4"}}}}},
	}
	m, err := Evaluate(r, bases, tels, 1800, NewCorpus(evs))
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 || m[0].Key != "f/web" {
		t.Fatalf("matches %+v", m)
	}
}
