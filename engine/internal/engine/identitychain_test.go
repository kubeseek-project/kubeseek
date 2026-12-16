package engine

import (
	"slices"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Identity chains (identity-chain-design.md 4, 5, 8).

// chainCluster: web on n1 and power on n2 mount their tokens; quiet on n2
// mounts none (automount off, no token volume); cred on n1 mounts the
// token Secret of the ServiceAccount power.
func chainCluster(t *testing.T) *chainBuilderFixture {
	t.Helper()
	quiet := synPod("app", "quiet", "n2", "quiet", "10.0.0.3")
	spec := quiet["properties"].(map[string]any)["spec"].(map[string]any)
	spec["automountServiceAccountToken"] = false
	spec["volumes"] = []any{}
	c := spec["containers"].([]any)[0].(map[string]any)
	c["volumeMounts"] = []any{}
	cred := synPod("app", "cred", "n1", "web", "10.0.0.4")
	cspec := cred["properties"].(map[string]any)["spec"].(map[string]any)
	cspec["volumes"] = append(cspec["volumes"].([]any), map[string]any{"name": "tok", "secret": map[string]any{"secretName": "power-token"}})
	cc := cspec["containers"].([]any)[0].(map[string]any)
	cc["volumeMounts"] = append(cc["volumeMounts"].([]any), map[string]any{"name": "tok", "mountPath": "/tok"})
	tokenSecret := synObj("v1", "Secret", "app", "power-token", map[string]any{"type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "power",
			"kubernetes.io/service-account.uid": "uid-serviceaccount-power"}}}, nil)
	oc := synSnapshot(t, []string{"Pod", "Node", "ServiceAccount", "Secret"},
		synObj("v1", "Node", "", "n1", map[string]any{}, nil), synObj("v1", "Node", "", "n2", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "web", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "quiet", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "power", map[string]any{}, nil),
		synPod("app", "web", "n1", "web", "10.0.0.1"), synPod("app", "power", "n2", "power", "10.0.0.2"), quiet, cred, tokenSecret)
	return &chainBuilderFixture{run: &Run{Context: oc}}
}

type chainBuilderFixture struct{ run *Run }

// path adds a path whose state edges and start states are given.
func (f *chainBuilderFixture) path(def, id, use string, edges []ChainEdge, uses map[string][]string) {
	d := &catalog.Definition{Ref: "builtin:" + def}
	f.run.Definitions = append(f.run.Definitions, &DefinitionRun{Selected: &catalog.SelectedDefinition{Definition: d},
		Paths: []*PathRun{{Decl: catalog.PathDecl{ID: id, SourceUse: use}, Chain: &ChainPlan{Edges: edges, Uses: uses}}}})
}

func stateOf(t *testing.T, g *ChainGraph, id string) int {
	t.Helper()
	for i, s := range g.States {
		if s.ID == id {
			return i
		}
	}
	t.Fatalf("no state %s in %+v", id, g.States)
	return -1
}

func reachOf(g *ChainGraph, start int, model string) *ChainReach {
	for i, r := range g.Reach {
		if r.Start == start && slices.Contains(r.Models, model) {
			return &g.Reach[i]
		}
	}
	return nil
}

// A Pod gives the tokens mounted in it (its own and a token Secret's); a
// node's root gives its Pods and its kubelet; a Pod without a token gives
// no ServiceAccount. Chains hold under the models of every edge, and the
// admin is reached by the shortest chain.
func TestIdentityChainRulesAndReach(t *testing.T) {
	f := chainCluster(t)
	both := []string{"general-v1", "vulnerable-v1"}
	// web's Pod escapes to its node n1 (both models); the node root of n2
	// only under vulnerable-v1; power's token makes the admin
	f.path("KubeSeek-064", "p001", catalog.SourcePosition,
		[]ChainEdge{{From: "pod:uid-pod-web", To: "noderoot:uid-node-n1", Models: both},
			{From: "pod:uid-pod-quiet", To: "noderoot:uid-node-n2", Models: []string{"vulnerable-v1"}}},
		map[string][]string{"pod:uid-pod-web": both, "pod:uid-pod-quiet": both})
	f.path("KubeSeek-001", "p001", catalog.SourceIdentity,
		[]ChainEdge{{From: "sa:app/power", To: "admin", Models: both}}, map[string][]string{"sa:app/power": both})
	g := BuildChains(f.run)
	if !g.Complete {
		t.Fatalf("complete: %v", g.Reasons)
	}
	web, quiet := stateOf(t, g, "pod:app/web"), stateOf(t, g, "pod:app/quiet")
	has := func(from, to, via string) bool {
		for _, e := range g.Edges {
			if g.States[e.From].ID == from && g.States[e.To].ID == to && e.Via.Kind == via {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		from, to, via string
		want          bool
	}{
		{"pod:app/web", "sa:app/web", ViaTokenMount, true},
		{"noderoot:n1", "pod:app/cred", ViaNodeContain, true},
		{"noderoot:n1", "node:n1", ViaNodeKubelet, true},
		{"pod:app/cred", "sa:app/power", ViaTokenMount, true}, // the mounted token Secret
		{"pod:app/quiet", "sa:app/quiet", ViaTokenMount, false},
	} {
		if has(c.from, c.to, c.via) != c.want {
			t.Errorf("%s -%s-> %s: want %v", c.from, c.via, c.to, c.want)
		}
	}
	// web: n1 root -> cred -> power's token -> admin, two relation edges
	r := reachOf(g, web, "general-v1")
	if r == nil || !r.Admin || r.AdminDepth != 2 || !slices.Equal(r.Models, both) {
		t.Fatalf("web: %+v", r)
	}
	at := web
	for _, e := range r.AdminChain {
		if g.Edges[e].From != at {
			t.Fatalf("chain breaks at edge %d", e)
		}
		at = g.Edges[e].To
	}
	if g.States[at].ID != "admin" {
		t.Fatalf("chain ends at %s", g.States[at].ID)
	}
	if !slices.Contains(r.ChainOnlyPaths, "builtin:KubeSeek-001/p001") {
		t.Errorf("web reaches 001 only through the chain: %v", r.ChainOnlyPaths)
	}
	// quiet reaches n2 only under vulnerable-v1, and power's Pod there
	// holds its token: the admin under vulnerable-v1 only
	if r := reachOf(g, quiet, "general-v1"); r != nil {
		t.Errorf("quiet under general-v1: %+v", r)
	}
	if r := reachOf(g, quiet, "vulnerable-v1"); r == nil || !r.Admin || slices.Contains(r.Models, "general-v1") {
		t.Errorf("quiet under vulnerable-v1: %+v", r)
	}
	// the ServiceAccount power starts 001 itself: nothing chain-only there
	if r := reachOf(g, stateOf(t, g, "sa:app/power"), "general-v1"); r == nil || len(r.ChainOnlyPaths) != 0 || r.AdminDepth != 1 {
		t.Errorf("power: %+v", r)
	}
	// determinism: the same run gives the same graph
	g2 := BuildChains(f.run)
	if len(g2.States) != len(g.States) || len(g2.Edges) != len(g.Edges) || len(g2.Reach) != len(g.Reach) {
		t.Fatal("a second build differs")
	}
	for i := range g.Edges {
		x, y := g.Edges[i], g2.Edges[i]
		if x.From != y.From || x.To != y.To || x.Via.Kind != y.Via.Kind || x.Via.DefinitionRef != y.Via.DefinitionRef ||
			!slices.Equal(x.Via.Paths, y.Via.Paths) || !slices.Equal(x.Models, y.Models) {
			t.Fatalf("edge %d differs", i)
		}
	}
}

// Chains are at most maxChainDepth relation edges long.
func TestIdentityChainDepth(t *testing.T) {
	f := chainCluster(t)
	all := []string{"general-v1"}
	// sa:app/s0 -> s1 -> ... -> s7 -> admin
	var edges []ChainEdge
	for i := 0; i < 7; i++ {
		edges = append(edges, ChainEdge{From: "sa:app/s" + itoa(i), To: "sa:app/s" + itoa(i+1), Models: all})
	}
	edges = append(edges, ChainEdge{From: "sa:app/s7", To: "admin", Models: all})
	f.path("KubeSeek-001", "p001", catalog.SourceIdentity, edges, nil)
	g := BuildChains(f.run)
	if r := reachOf(g, stateOf(t, g, "sa:app/s2"), "general-v1"); r == nil || !r.Admin || r.AdminDepth != 6 {
		t.Errorf("s2 (6 edges): %+v", r)
	}
	if r := reachOf(g, stateOf(t, g, "sa:app/s1"), "general-v1"); r == nil || r.Admin || r.Reached != 6 {
		t.Errorf("s1 (7 edges to the admin): %+v", r)
	}
}

// A self grant joins a ServiceAccount to its virtual identity, where the
// chain ends (what it reaches is not evaluated), or to the admin for a
// grant of the cluster admin; each counts one edge. The virtual identity
// is reached but is not a start.
func TestIdentityChainVirtual(t *testing.T) {
	f := chainCluster(t)
	both := []string{"general-v1", "vulnerable-v1"}
	// quiet gets web's token; quiet may make itself admin of app; web may
	// make itself the cluster admin under vulnerable-v1
	f.path("KubeSeek-028", "p001", catalog.SourceIdentity,
		[]ChainEdge{{From: "sa:app/quiet", To: "sa:app/web", Models: both}}, map[string][]string{"sa:app/quiet": both})
	f.run.Virtual = []*VirtualIdentity{{
		Grant:  operators.SelfGrant{SANamespace: "app", SAName: "quiet", Namespace: "app", RoleKind: "ClusterRole", RoleName: "cluster-admin", NamespaceAdmin: true},
		Models: both,
	}, {
		Grant:  operators.SelfGrant{SANamespace: "app", SAName: "web", RoleKind: "ClusterRole", RoleName: "cluster-admin", Admin: true},
		Models: []string{"vulnerable-v1"},
	}}
	f.run.VirtualUnresolved = true
	g := BuildChains(f.run)
	if !slices.Contains(g.Reasons, "self_grant_not_followed") || !slices.Contains(g.Reasons, "self_grant_unresolved") || g.Complete {
		t.Errorf("reasons: %v", g.Reasons)
	}
	v := stateOf(t, g, "virtual:app/quiet:app:ClusterRole/cluster-admin")
	if s := g.States[v]; s.Kind != StateVirtual || s.Grant == nil || !s.Grant.NamespaceAdmin || s.Label != "ServiceAccount app/quiet as admin of namespace app" {
		t.Fatalf("virtual state: %+v", s)
	}
	for _, e := range g.Edges {
		if e.From == v {
			t.Errorf("an edge leaves the virtual identity: %+v", e)
		}
	}
	quiet := stateOf(t, g, "sa:app/quiet")
	// general-v1: the virtual identity and web's token, no admin
	if r := reachOf(g, quiet, "general-v1"); r == nil || r.Admin || r.Reached != 2 || slices.Contains(r.Models, "vulnerable-v1") {
		t.Errorf("quiet under general-v1: %+v", r)
	}
	// vulnerable-v1: web's token, then web's grant of the admin
	r := reachOf(g, quiet, "vulnerable-v1")
	if r == nil || !r.Admin || r.AdminDepth != 2 {
		t.Fatalf("quiet under vulnerable-v1: %+v", r)
	}
	kinds := []string{}
	for _, e := range r.AdminChain {
		kinds = append(kinds, g.Edges[e].Via.Kind)
	}
	if !slices.Equal(kinds, []string{ViaRelation, ViaSelfGrant}) {
		t.Errorf("chain: %v", kinds)
	}
	if r := reachOf(g, stateOf(t, g, "sa:app/web"), "vulnerable-v1"); r == nil || !r.Admin || r.AdminDepth != 1 {
		t.Errorf("web under vulnerable-v1: %+v", r)
	}
	for _, x := range g.Reach {
		if g.States[x.Start].Kind == StateVirtual {
			t.Errorf("a virtual identity is a start: %+v", x)
		}
	}
}

// Where a witness's start acts from: a path that acts inside the start
// from its Pod; one that reads a credential there from that credential's
// subject (here another ServiceAccount's token mounted in the Pod), never
// from the Pod; one whose start is an operator from its identity.
func TestIdentityChainSource(t *testing.T) {
	entry := map[string]any{"execution": map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "web", "uid": "uid-pod-web"}},
		"operator": map[string]any{"resource_ref": map[string]any{"kind": "User", "name": "system:node:n1"}}}
	pos := &pathEval{path: catalog.PathDecl{SourceUse: catalog.SourcePosition}}
	if got := pos.chainSource(nil, entry, false); got != "pod:uid-pod-web" {
		t.Errorf("position: %s", got)
	}
	cred := &pathEval{path: catalog.PathDecl{SourceUse: catalog.SourceIdentity, CredentialStep: "s01"}}
	wch := map[string]any{"s01.target": map[string]any{"subject_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "power"}}}
	if got := cred.chainSource(wch, entry, false); got != "sa:app/power" {
		t.Errorf("credential read: %s", got)
	}
	if got := cred.chainSource(nil, entry, true); got != "pod:uid-pod-web" {
		t.Errorf("an untraced lineage of a credential read keeps the Pod: %s", got)
	}
	op := &pathEval{path: catalog.PathDecl{SourceUse: catalog.SourceIdentity}}
	if got := op.chainSource(nil, entry, false); got != "kubelet:n1" {
		t.Errorf("operator: %s", got)
	}
	if got := (&pathEval{}).chainSource(nil, entry, false); got != "" {
		t.Errorf("no source use: %s", got)
	}
}

// What a target gives under the definition's declared state: a Pod the
// attacker defines gives its ServiceAccount only when its spec mounts a
// token; a static Pod's node gives root there; a token Secret is named for
// the graph to resolve.
func TestIdentityChainGains(t *testing.T) {
	steps := map[string]any{"steps": []any{map[string]any{"id": "s01"}}}
	made := func(automount bool) map[string]any {
		spec := map[string]any{"automountServiceAccountToken": automount}
		return map[string]any{"s01.result_execution": map[string]any{"members": []any{map[string]any{"attacker_defined": true,
			"pod_spec": spec, "serviceaccount_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "power"}}}}}
	}
	wl := &pathEval{def: &catalog.Definition{EffectState: catalog.EffectStateWorkloadPosition}, path: catalog.PathDecl{Doc: steps}}
	if got := wl.chainGains(made(true), nil, false); !slices.Equal(got, []string{"sa:app/power"}) {
		t.Errorf("made Pod with a token: %v", got)
	}
	if got := wl.chainGains(made(false), nil, false); len(got) != 0 {
		t.Errorf("made Pod without a token: %v", got)
	}
	if got := wl.chainGains(nil, &RelEnd{Kind: "Deployment", UID: "uid-d"}, false); !slices.Equal(got, []string{"wl:uid-d"}) {
		t.Errorf("workload: %v", got)
	}
	root := &pathEval{def: &catalog.Definition{EffectState: catalog.EffectStateNodeRoot}, path: catalog.PathDecl{Doc: steps}}
	st := map[string]any{"s01.target": map[string]any{"resource_ref": map[string]any{"kind": "Pod", "name": "kubeseek-static-1-n1"},
		"node_ref": map[string]any{"kind": "Node", "uid": "uid-node-n1"}}}
	if got := root.chainGains(st, &RelEnd{Kind: "Pod", Label: "Pod default/kubeseek-static-1-n1"}, false); !slices.Equal(got, []string{"noderoot:uid-node-n1"}) {
		t.Errorf("static Pod: %v", got)
	}
	cr := &pathEval{def: &catalog.Definition{EffectState: catalog.EffectStateCredential}, path: catalog.PathDecl{Doc: steps}}
	if got := cr.chainGains(nil, &RelEnd{Kind: "Secret", UID: "uid-s"}, true); !slices.Equal(got, []string{"secret:uid-s"}) {
		t.Errorf("secret: %v", got)
	}
	if got := cr.chainGains(nil, &RelEnd{Kind: "HostFile", Label: "HostFile uid-node-n1:kubelet_kubeconfig:/etc/kubernetes/kubelet.conf"}, true); !slices.Equal(got,
		[]string{"hostfile:uid-node-n1:kubelet_kubeconfig:/etc/kubernetes/kubelet.conf"}) {
		t.Errorf("host file: %v", got)
	}
}

// A host file gives the state of its purpose: an admin kubeconfig the admin,
// the kubelet's kubeconfig that node's kubelet; other files nothing. A
// token Secret gives its ServiceAccount.
func TestIdentityChainResolve(t *testing.T) {
	b := newChainBuilder(chainCluster(t).run)
	for tok, want := range map[string]string{
		"hostfile:uid-node-n1:administrative_kubeconfig:<not-collected>":  "admin",
		"hostfile:n2:/etc/kubernetes/admin.conf":                          "admin",
		"hostfile:uid-node-n1:kubelet_kubeconfig:/etc/kubernetes/kubelet": "node:n1",
		"hostfile:n1:/etc/kubernetes/kubelet.conf":                        "node:n1",
		"hostfile:uid-node-n1:kube_proxy_kubeconfig:<not-collected>":      "",
		"hostfile:uid-node-n1:scheduler_kubeconfig:<not-collected>":       "",
		"secret:uid-secret-power-token":                                   "sa:app/power",
		// kubelet Pod token files: the Pod's ServiceAccount, or the token
		// Secret's for a Secret volume
		"hostfile:n1:/var/lib/kubelet/pods/uid-pod-web/volumes/kubernetes.io~projected/kube-api-access-x/token": "sa:app/web",
		"hostfile:n1:/var/lib/kubelet/pods/uid-pod-cred/volumes/kubernetes.io~secret/tok/token":                 "sa:app/power",
		"hostfile:n1:/var/lib/kubelet/pods/uid-pod-missing/volumes/kubernetes.io~projected/x/token":             "",
		"noderoot:uid-node-n2": "noderoot:n2",
		"kubelet:n2":           "node:n2",
		"pod:uid-pod-missing":  "",
	} {
		got := ""
		if s := b.resolve(tok); len(s) == 1 {
			got = b.states[s[0]].ID
		}
		if got != want {
			t.Errorf("%s: %q, want %q", tok, got, want)
		}
	}
}
