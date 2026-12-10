package setting

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

func table(t *testing.T) *policy.SettingImpact {
	t.Helper()
	im, err := policy.LoadImpact("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := policy.LoadSettingImpact("", im)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type res struct {
	kind, ns, name, uid string
	labels              map[string]any
	props               map[string]any
	owners              []any
}

func index(objs ...res) *cluster.Index {
	s := &observation.Snapshot{ByUID: map[string]*observation.Resource{}}
	for _, o := range objs {
		r := &observation.Resource{Ref: observation.ResourceRef{Kind: o.kind, Namespace: o.ns, Name: o.name, UID: o.uid},
			Labels: o.labels, Properties: o.props, Row: map[string]any{"owner_references": o.owners}}
		if r.Labels == nil {
			r.Labels = map[string]any{}
		}
		if r.Properties == nil {
			r.Properties = map[string]any{}
		}
		s.Resources = append(s.Resources, r)
		if o.uid != "" {
			s.ByUID[o.uid] = r
		}
	}
	return cluster.New(s)
}

func ns(name, enforce string) res {
	l := map[string]any{"kubernetes.io/metadata.name": name}
	if enforce != "" {
		l["pod-security.kubernetes.io/enforce"] = enforce
	}
	return res{kind: "Namespace", name: name, labels: l}
}

func rule(groups, resources, verbs []string, names ...string) adapter.Rule {
	return adapter.Rule{APIGroups: groups, Resources: resources, Verbs: verbs, ResourceNames: names}
}

var (
	crb = bindingCtx{clusterWide: true, label: "ClusterRoleBinding x"}
	rb  = bindingCtx{namespace: "app", label: "RoleBinding app/x"}
)

// gradeRules grades rules in one binding context.
func gradeRules(t *testing.T, ix *cluster.Index, ctx bindingCtx, rules ...adapter.Rule) Grade {
	g := &grader{ix: ix, t: table(t)}
	g.rules(rules, rules, []bindingCtx{ctx}, "")
	return g.grade()
}

func want(t *testing.T, name string, g Grade, score, scope int, rows ...string) {
	t.Helper()
	if g.Score != score || g.Scope != scope || !reflect.DeepEqual(g.Rows, rows) {
		t.Fatalf("%s: score %d scope %d rows %v (matches %+v, unclassified %v)", name, g.Score, g.Scope, g.Rows, g.Matches, g.Unclassified)
	}
}

func wantUnclassified(t *testing.T, name string, g Grade) {
	t.Helper()
	if g.Reason != ReasonUnclassified || g.Score != 0 || len(g.Matches) != 0 || len(g.Unclassified) == 0 {
		t.Fatalf("%s: want unclassified, got %+v", name, g)
	}
}

func TestRBACRows(t *testing.T) {
	ix := index(ns("app", "restricted"))
	rbac := []string{"rbac.authorization.k8s.io"}
	core := []string{""}
	cases := []struct {
		name         string
		ctx          bindingCtx
		rules        []adapter.Rule
		score, scope int
		rows         []string
	}{
		{"R-01 cluster", crb, []adapter.Rule{rule(rbac, []string{"clusterroles"}, []string{"escalate"})}, 9, 3, []string{"R-01"}},
		{"R-01 namespace", rb, []adapter.Rule{rule(rbac, []string{"roles"}, []string{"escalate"})}, 7, 2, []string{"R-01"}},
		{"R-02 cluster", crb, []adapter.Rule{rule(rbac, []string{"roles"}, []string{"bind"})}, 9, 3, []string{"R-02"}},
		{"R-03 cluster", crb, []adapter.Rule{rule(core, []string{"users"}, []string{"impersonate"})}, 9, 3, []string{"R-03"}},
		{"R-03 namespace", rb, []adapter.Rule{rule(core, []string{"serviceaccounts"}, []string{"impersonate"})}, 7, 2, []string{"R-03"}},
		{"R-05 cluster", crb, []adapter.Rule{rule([]string{"admissionregistration.k8s.io"}, []string{"mutatingwebhookconfigurations"}, []string{"patch"})}, 9, 3, []string{"R-05"}},
		{"R-06 get is not read-only", crb, []adapter.Rule{rule(core, []string{"nodes/proxy"}, []string{"get"})}, 9, 3, []string{"R-06"}},
		{"R-07 create and approve", crb, []adapter.Rule{
			rule([]string{"certificates.k8s.io"}, []string{"certificatesigningrequests"}, []string{"create"}),
			rule([]string{"certificates.k8s.io"}, []string{"certificatesigningrequests/approval"}, []string{"update"})}, 9, 3, []string{"R-07"}},
		{"R-08 cluster", crb, []adapter.Rule{rule(core, []string{"persistentvolumes"}, []string{"create"})}, 9, 3, []string{"R-08"}},
		{"R-09 restricted namespace", rb, []adapter.Rule{rule([]string{"batch"}, []string{"cronjobs"}, []string{"create"})}, 7, 2, []string{"R-09"}},
		{"R-10 named deployment", rb, []adapter.Rule{rule([]string{"apps"}, []string{"deployments"}, []string{"get", "update"}, "web")}, 7, 1, []string{"R-10"}},
		{"R-11 exec one Pod", rb, []adapter.Rule{rule(core, []string{"pods/exec"}, []string{"create"}, "debug")}, 7, 1, []string{"R-11"}},
		{"R-11 ephemeral containers", rb, []adapter.Rule{rule(core, []string{"pods/ephemeralcontainers"}, []string{"patch"})}, 7, 2, []string{"R-11"}},
		{"R-12 token request", rb, []adapter.Rule{rule(core, []string{"serviceaccounts/token"}, []string{"create"})}, 7, 2, []string{"R-12"}},
		{"R-13 list secrets", rb, []adapter.Rule{rule(core, []string{"secrets"}, []string{"list"})}, 7, 2, []string{"R-13"}},
		{"R-14 one named secret", rb, []adapter.Rule{rule(core, []string{"secrets"}, []string{"get"}, "db")}, 5, 1, []string{"R-14"}},
		{"R-15 own namespace", rb, []adapter.Rule{rule(core, []string{"namespaces"}, []string{"patch"})}, 9, 2, []string{"R-15"}},
		{"R-16 services", rb, []adapter.Rule{rule(core, []string{"services"}, []string{"update"})}, 7, 2, []string{"R-16"}},
		{"R-16 ingresses", rb, []adapter.Rule{rule([]string{"networking.k8s.io"}, []string{"ingresses"}, []string{"create"})}, 7, 2, []string{"R-16"}},
		{"R-17 delete events", rb, []adapter.Rule{rule([]string{"events.k8s.io"}, []string{"events"}, []string{"deletecollection"})}, 4, 2, []string{"R-17"}},
		{"R-18 logs", rb, []adapter.Rule{rule(core, []string{"pods/log"}, []string{"get"})}, 5, 2, []string{"R-18"}},
		{"R-18 configmaps", rb, []adapter.Rule{rule(core, []string{"configmaps"}, []string{"list"})}, 5, 2, []string{"R-18"}},
		{"R-19 port-forward", rb, []adapter.Rule{rule(core, []string{"pods/portforward"}, []string{"create"})}, 2, 2, []string{"R-19"}},
		// */* is every row: 9 cluster-wide (workload creation stays 7: every
		// namespace here is restricted), and through a RoleBinding the
		// cluster-scoped rows do not apply; namespace patch is node control
		{"R-04 cluster", crb, []adapter.Rule{rule([]string{"*"}, []string{"*"}, []string{"*"})}, 9, 3,
			[]string{"R-01", "R-02", "R-03", "R-04", "R-05", "R-06", "R-07", "R-08", "R-15"}},
		{"R-04 namespace", rb, []adapter.Rule{rule([]string{"*"}, []string{"*"}, []string{"*"})}, 9, 2, []string{"R-15"}},
		{"cluster-scoped rows need a ClusterRoleBinding", rb, []adapter.Rule{
			rule([]string{"admissionregistration.k8s.io"}, []string{"validatingwebhookconfigurations"}, []string{"create"}),
			rule(core, []string{"persistentvolumes"}, []string{"create"}),
			rule(core, []string{"secrets"}, []string{"get"}, "db")}, 5, 1, []string{"R-14"}},
	}
	for _, c := range cases {
		want(t, c.name, gradeRules(t, ix, c.ctx, c.rules...), c.score, c.scope, c.rows...)
	}
	// R-07 needs both grants: CSR create alone is not in the table
	wantUnclassified(t, "R-07 create only", gradeRules(t, ix, crb, rule([]string{"certificates.k8s.io"}, []string{"certificatesigningrequests"}, []string{"create"})))
	// reads that no row names, and non-resource URLs
	wantUnclassified(t, "get deployments", gradeRules(t, ix, rb, rule([]string{"apps"}, []string{"deployments"}, []string{"get", "list"})))
	wantUnclassified(t, "non-resource", gradeRules(t, ix, crb, adapter.Rule{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}}))
}

// Workload creation or change is node control unless the namespace
// enforces baseline or restricted Pod Security; a missing label or
// namespace counts as not blocked.
func TestWorkloadCreationFollowsPodSecurityLabel(t *testing.T) {
	create := rule([]string{""}, []string{"pods"}, []string{"create"})
	patch := rule([]string{"apps"}, []string{"deployments"}, []string{"patch"})
	for _, c := range []struct {
		name    string
		ix      *cluster.Index
		ctx     bindingCtx
		r       adapter.Rule
		score   int
		class   string
		rowWant string
	}{
		{"restricted", index(ns("app", "restricted")), rb, create, 7, "workload_execution", "R-09"},
		{"baseline", index(ns("app", "baseline")), rb, patch, 7, "workload_execution", "R-10"},
		{"privileged", index(ns("app", "privileged")), rb, create, 9, "node_control", "R-09"},
		{"no label", index(ns("app", "")), rb, patch, 9, "node_control", "R-10"},
		{"namespace not observed", index(), rb, create, 9, "node_control", "R-09"},
		{"cluster, one namespace unlabeled", index(ns("app", "restricted"), ns("kube-system", "")), crb, create, 9, "node_control", "R-09"},
		{"cluster, every namespace blocked", index(ns("app", "restricted"), ns("ops", "baseline")), crb, create, 7, "workload_execution", "R-09"},
	} {
		g := gradeRules(t, c.ix, c.ctx, c.r)
		if g.Score != c.score || g.Class != c.class || !reflect.DeepEqual(g.Rows, []string{c.rowWant}) {
			t.Fatalf("%s: %+v", c.name, g)
		}
	}
}

func gradeHost(t *testing.T, spec map[string]any, settings ...string) Grade {
	g := &grader{ix: index(), t: table(t)}
	for _, s := range settings {
		g.hostSetting(s, spec, ScopeNamespace)
	}
	return g.grade()
}

func TestHostSettingRows(t *testing.T) {
	hostNet := map[string]any{"hostNetwork": true}
	hostPID := map[string]any{"hostPID": true}
	cases := []struct {
		name     string
		spec     map[string]any
		settings []string
		score    int
		rows     []string
	}{
		{"W-01 privileged", nil, []string{"privileged"}, 9, []string{"W-01"}},
		{"W-01b hostProcess", nil, []string{"hostProcess"}, 9, []string{"W-01b"}},
		{"W-02 hostPID", nil, []string{"hostPID"}, 9, []string{"W-02"}},
		{"W-02 hostIPC", nil, []string{"hostIPC"}, 9, []string{"W-02"}},
		{"W-02 ptrace in a hostPID Pod", hostPID, []string{"capabilities.add SYS_PTRACE"}, 9, []string{"W-02"}},
		{"W-03 hostNetwork", nil, []string{"hostNetwork"}, 5, []string{"W-03"}},
		{"W-04 SYS_ADMIN", nil, []string{"capabilities.add SYS_ADMIN"}, 9, []string{"W-04"}},
		{"W-04 CAP_ prefix", nil, []string{"capabilities.add CAP_SYS_MODULE"}, 9, []string{"W-04"}},
		{"W-04 one of a list", nil, []string{"capabilities.add NET_RAW,BPF"}, 9, []string{"W-04"}},
		{"W-04 ALL", nil, []string{"capabilities.add ALL"}, 9, []string{"W-04"}},
		{"W-04b NET_ADMIN with hostNetwork", hostNet, []string{"capabilities.add NET_ADMIN"}, 7, []string{"W-04b"}},
		{"W-05 writable hostPath", nil, []string{"hostPath /var/lib/kubelet (volume kubeletdir)"}, 9, []string{"W-05"}},
		{"W-05 writable through a claim", nil, []string{"persistentVolumeClaim data -> /srv (volume data)"}, 9, []string{"W-05"}},
		{"W-06 read-only hostPath", nil, []string{"hostPath /etc/kubernetes/scheduler.conf (volume input-0, read-only)"}, 5, []string{"W-06"}},
		{"W-07 sa.key", nil, []string{"hostPath /etc/kubernetes/pki/sa.key (volume input-3, read-only)"}, 9, []string{"W-07"}},
		{"W-07 a directory above it", nil, []string{"hostPath / (volume host, read-only)"}, 9, []string{"W-07", "W-08"}},
		{"W-07 kubeconfig", nil, []string{"hostPath /etc/kubernetes/admin.conf (volume k, read-only)"}, 9, []string{"W-07"}},
		{"W-08 etcd data", nil, []string{"hostPath /var/lib/etcd (volume etcd-data)"}, 9, []string{"W-05", "W-08"}},
		{"W-08 etcd data read-only", nil, []string{"hostPath /var/lib/etcd (volume etcd-data, read-only)"}, 9, []string{"W-08"}},
		{"highest of several", nil, []string{"hostNetwork", "privileged"}, 9, []string{"W-01"}},
	}
	for _, c := range cases {
		g := gradeHost(t, c.spec, c.settings...)
		want(t, c.name, g, c.score, ScopeNamespace, c.rows...)
	}
	// W-04c, W-09 and settings no row names are unclassified, never low
	for _, c := range []struct {
		name     string
		spec     map[string]any
		settings []string
	}{
		{"W-04c NET_RAW", nil, []string{"capabilities.add NET_RAW"}},
		{"W-04c runtime default NET_RAW", nil, []string{"capabilities.drop without NET_RAW"}},
		{"W-04c ptrace alone", nil, []string{"capabilities.add SYS_PTRACE"}},
		{"W-04c NET_ADMIN alone", nil, []string{"capabilities.add NET_ADMIN"}},
		{"W-09 hostPort", nil, []string{"hostPort"}},
		{"not in the table", nil, []string{"volumeDevices"}},
	} {
		wantUnclassified(t, c.name, gradeHost(t, c.spec, c.settings...))
	}
	// an unclassified setting next to a classified one is listed apart
	g := gradeHost(t, nil, "hostNetwork", "capabilities.add NET_RAW")
	if g.Score != 5 || g.Reason != "" || !reflect.DeepEqual(g.Unclassified, []string{"capabilities.add NET_RAW (W-04c)"}) {
		t.Fatalf("mixed: %+v", g)
	}
}

func TestWorkloadScopeAndCandidates(t *testing.T) {
	podOn := func(name, node, owner string) res {
		return res{kind: "Pod", ns: "kube-system", name: name, uid: name,
			props:  map[string]any{"spec": map[string]any{"nodeName": node, "hostNetwork": true}},
			owners: []any{map[string]any{"kind": "DaemonSet", "name": owner, "uid": owner, "controller": true}}}
	}
	ix := index(
		res{kind: "Node", name: "n1"}, res{kind: "Node", name: "n2"},
		res{kind: "DaemonSet", ns: "kube-system", name: "everywhere", uid: "everywhere",
			props: map[string]any{"template": map[string]any{"spec": map[string]any{"hostNetwork": true}}}},
		res{kind: "DaemonSet", ns: "kube-system", name: "some", uid: "some"},
		podOn("e1", "n1", "everywhere"), podOn("e2", "n2", "everywhere"), podOn("s1", "n1", "some"),
	)
	tb := table(t)
	ds := func(name string, settings ...string) *candidate.Candidate {
		return &candidate.Candidate{Family: candidate.FamilyWorkloadSecurity, Changes: []candidate.Change{
			{Object: adapter.Ref{Kind: "DaemonSet", Namespace: "kube-system", Name: name, UID: name}, Settings: settings}}}
	}
	// every node: 3; some nodes: 2; the template's hostNetwork gives W-04b
	want(t, "every node", Of(ds("everywhere", "capabilities.add NET_ADMIN"), ix, tb), 7, ScopeCluster, "W-04b")
	want(t, "some nodes", Of(ds("some", "privileged"), ix, tb), 9, ScopeNamespace, "W-01")
	pod := &candidate.Candidate{Family: candidate.FamilyWorkloadSecurity, Changes: []candidate.Change{
		{Object: adapter.Ref{Kind: "Pod", Namespace: "kube-system", Name: "etcd-n1"}, Settings: []string{"hostPath /var/lib/etcd (volume etcd-data)"}}}}
	want(t, "static Pod", Of(pod, ix, tb), 9, ScopeNarrow, "W-05", "W-08")

	// N-01: staticPodPath on one node
	node := &candidate.Candidate{Family: candidate.FamilyNodeSetting, Changes: []candidate.Change{
		{Object: adapter.Ref{Kind: "Node", Name: "n1"}, Settings: []string{"staticPodPath=/etc/kubernetes/manifests"}}}}
	want(t, "N-01", Of(node, ix, tb), 7, ScopeNarrow, "N-01")
	g := Of(&candidate.Candidate{Family: candidate.FamilyNodeSetting, Changes: []candidate.Change{
		{Object: adapter.Ref{Kind: "Node", Name: "n1"}, Settings: []string{"maxPods=500"}}}}, ix, tb)
	wantUnclassified(t, "other kubelet setting", g)
}

func rbacObjs() []res {
	sub := func(ns, name string) map[string]any {
		return map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name}
	}
	r := func(groups, resources, verbs []any, names ...any) map[string]any {
		m := map[string]any{"apiGroups": groups, "resources": resources, "verbs": verbs}
		if len(names) > 0 {
			m["resourceNames"] = names
		}
		return m
	}
	return []res{
		ns("app", "restricted"),
		res{kind: "Role", ns: "app", name: "runner", uid: "role-runner", props: map[string]any{"rules": []any{
			r([]any{"batch"}, []any{"cronjobs"}, []any{"create"}),
			r([]any{""}, []any{"secrets"}, []any{"get"}, "db"),
		}}},
		res{kind: "RoleBinding", ns: "app", name: "runner", uid: "rb-runner", props: map[string]any{
			"roleRef": map[string]any{"kind": "Role", "name": "runner"}, "subjects": []any{sub("app", "web")}}},
		res{kind: "ClusterRole", name: "reader", uid: "cr-reader", props: map[string]any{"rules": []any{
			r([]any{"apps"}, []any{"deployments"}, []any{"get", "list"}),
		}}},
		res{kind: "ClusterRoleBinding", name: "reader", uid: "crb-reader", props: map[string]any{
			"roleRef": map[string]any{"kind": "ClusterRole", "name": "reader"}, "subjects": []any{sub("app", "web"), sub("app", "idle")}}},
	}
}

func TestBindingRemovalAndNarrowing(t *testing.T) {
	ix := index(rbacObjs()...)
	tb := table(t)
	// binding removal: every rule of the role
	rm := &candidate.Candidate{Family: candidate.FamilyBindingRemove,
		Alternative: []adapter.Ref{{Kind: "RoleBinding", Namespace: "app", Name: "runner", UID: "rb-runner"}}}
	want(t, "binding removal", Of(rm, ix, tb), 7, ScopeNamespace, "R-09")
	// narrowing: only the verbs taken away (here the named secret read)
	nw := &candidate.Candidate{Family: candidate.FamilyRuleNarrow,
		Alternative: []adapter.Ref{{Kind: "RoleBinding", Namespace: "app", Name: "runner", UID: "rb-runner"}},
		Changes: []candidate.Change{{Object: adapter.Ref{Kind: "Role", Namespace: "app", Name: "runner", UID: "role-runner"},
			Rules: []candidate.RuleChange{{Rule: rule([]string{""}, []string{"secrets"}, []string{"get"}, "db"), RemovedVerbs: []string{"get"}}}}}}
	want(t, "narrowing", Of(nw, ix, tb), 5, ScopeNarrow, "R-14")
	// a role no row scores
	ro := &candidate.Candidate{Family: candidate.FamilyBindingRemove,
		Alternative: []adapter.Ref{{Kind: "ClusterRoleBinding", Name: "reader", UID: "crb-reader"}}}
	wantUnclassified(t, "read-only role", Of(ro, ix, tb))
}

// T-01: an automounted token is graded by its ServiceAccount's RBAC rows.
func TestTokenGradeIsTheServiceAccountsPermissions(t *testing.T) {
	ix := index(rbacObjs()...)
	g := &grader{ix: ix, t: table(t)}
	g.tokenOf(&adapter.Ref{Kind: "ServiceAccount", Namespace: "app", Name: "web"})
	want(t, "token", g.grade(), 7, ScopeNamespace, "T-01/R-09")
	g = &grader{ix: ix, t: table(t)}
	g.tokenOf(&adapter.Ref{Kind: "ServiceAccount", Namespace: "app", Name: "idle"})
	wantUnclassified(t, "token of a read-only account", g.grade())
	g = &grader{ix: ix, t: table(t)}
	g.tokenOf(&adapter.Ref{Kind: "ServiceAccount", Namespace: "app", Name: "nobody"})
	wantUnclassified(t, "token without permissions", g.grade())
}

func TestTableIsCheckedAgainstTheImpactClasses(t *testing.T) {
	tb := table(t)
	if !tb.Usable() || tb.PolicyVersion != "kubeseek-setting-impact/1.1" || tb.Score("node_control") != 9 || tb.Score("internal_reach") != 2 {
		t.Fatalf("table: %s %s", tb.Status, tb.PolicyVersion)
	}
	// every class the table names is the impact table's
	for _, r := range tb.RBAC {
		for _, c := range []string{r.Class, r.NamespaceClass, r.PSAUnblockedClass} {
			if c != "" && tb.Score(c) == 0 {
				t.Fatalf("%s class %s", r.ID, c)
			}
		}
	}
}

// 1.1: every row says what it rests on; official rows link the Kubernetes
// documentation section, rows of the table's own say OWN.
func TestRowsCarryTheirBasis(t *testing.T) {
	refs := table(t).Refs()
	for id, w := range map[string]struct {
		source, url string
		cis         []string
	}{
		"R-01":  {"RBAC", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#escalate-verb", []string{"5.1.8"}},
		"R-04":  {"OWN", "", []string{"5.1.3"}},
		"R-11":  {"OWN", "", []string{}},
		"W-02":  {"PSS", "https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline", []string{"5.2.3", "5.2.4", "5.2.9"}},
		"T-01":  {"RBAC", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#minimize-distribution-of-privileged-tokens", []string{"5.1.6"}},
	} {
		got, ok := refs.Rows[id]
		if !ok || got.Source != w.source || got.URL != w.url || strings.Join(got.CIS, ",") != strings.Join(w.cis, ",") {
			t.Errorf("%s: %+v", id, got)
		}
		for _, c := range got.CIS {
			if refs.CIS[c] == "" {
				t.Errorf("%s: CIS %s has no title", id, c)
			}
		}
	}
	if refs.CISBenchmark == "" || refs.ClassLabels["cluster_control"] == "" {
		t.Errorf("benchmark %q, labels %v", refs.CISBenchmark, refs.ClassLabels)
	}
}

func TestTableRejectsUnknownClassesAndRows(t *testing.T) {
	im, err := policy.LoadImpact("")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "policy", "setting-impact.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"unknown class":  {"class: internal_reach", "class: made_up"},
		"duplicate row":  {"id: R-02", "id: R-01"},
		"bad names":      {"names: unnamed", "names: some"},
		"bad host mode":  {"mode: write", "mode: maybe"},
		"wrong format":   {"format: kubeseek.recommend.setting-impact.v1", "format: other"},
		"no psa label":   {"psa_label: pod-security.kubernetes.io/enforce", "psa_label: \"\""},
		"two row shapes": {"wildcard_all: true", "wildcard_all: true\n    requests: [{verbs: [get], groups: [\"\"], resources: [pods]}]"},
	} {
		doc := strings.Replace(string(raw), edit[0], edit[1], 1)
		if doc == string(raw) {
			t.Fatalf("%s: edit did not apply", name)
		}
		p := filepath.Join(t.TempDir(), "s.yaml")
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.LoadSettingImpact(p, im); err == nil || !strings.HasPrefix(err.Error(), "setting_impact_policy_invalid") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}
