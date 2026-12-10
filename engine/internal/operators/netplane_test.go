package operators

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// TestPolicyPlane covers the network policy plane: served traffic-policy extensions and the
// NetworkPolicy enforcer evidence.
func TestPolicyPlane(t *testing.T) {
	type flow struct{ src, dst string }
	allowed := flow{"web", "db"} // shop/web -> shop/db:5432 allowed by policy
	denied := flow{"db", "web"}  // shop/db egress denied
	cases := []struct {
		name               string
		extra              []any
		cols               []string
		wantAllow, wantDen evaluate.Value
		reason             string
		gap                string // expected bridged extensions (assumption attached)
	}{
		{"calico enforcer, no extension", []any{enforcerCRD}, []string{crdCollection}, evaluate.True, evaluate.False, "", ""},
		{"no enforcer evidenced", nil, []string{crdCollection}, evaluate.True, evaluate.Unknown, "network_policy_enforcement_not_evidenced", ""},
		{"CRD inventory not collected", []any{enforcerCRD}, nil, evaluate.Unknown, evaluate.Unknown, "served_policy_apis_unknown", ""},
		{"cilium policy API not collected", []any{crd("cilium.io", "CiliumNetworkPolicy")}, []string{crdCollection},
			evaluate.True, evaluate.False, "", "cilium.io/CiliumNetworkPolicy"},
		{"upstream ClusterNetworkPolicy not collected", []any{enforcerCRD, crd("policy.networking.k8s.io", "ClusterNetworkPolicy")}, []string{crdCollection},
			evaluate.True, evaluate.False, "", "policy.networking.k8s.io/ClusterNetworkPolicy"},
		{"two uncollected extensions", []any{enforcerCRD, crd("security.istio.io", "AuthorizationPolicy"), crd("policy.networking.k8s.io", "AdminNetworkPolicy")}, []string{crdCollection},
			evaluate.True, evaluate.False, "", "policy.networking.k8s.io/AdminNetworkPolicy,security.istio.io/AuthorizationPolicy"},
		{"extension collected and empty", []any{crd("cilium.io", "CiliumNetworkPolicy")}, []string{crdCollection, "K8S::cilium.io::CiliumNetworkPolicy"},
			evaluate.True, evaluate.False, "", ""},
		{"extension collected with objects", []any{crd("cilium.io", "CiliumNetworkPolicy"), ciliumPolicy()}, []string{crdCollection, "K8S::cilium.io::CiliumNetworkPolicy"},
			evaluate.Unknown, evaluate.Unknown, "network_policy_extension_not_modeled:cilium.io/CiliumNetworkPolicy", ""},
		{"staged policies are not enforced", []any{enforcerCRD, crd("crd.projectcalico.org", "StagedNetworkPolicy")}, []string{crdCollection},
			evaluate.True, evaluate.False, "", ""},
		// Calico 3.30+ serves HostEndpoint in projectcalico.org: host
		// endpoints carry host traffic rules like the crd group's
		{"calico 3.30 HostEndpoint not collected", []any{crd("projectcalico.org", "HostEndpoint")}, []string{crdCollection},
			evaluate.True, evaluate.False, "", "projectcalico.org/HostEndpoint"},
	}
	for _, c := range cases {
		oc := netContextWith(t, c.extra, c.cols...)
		end := func(n string) flowEnd { return podEnd(t, oc, "shop", n) }
		a := FlowAllowed(oc, end(allowed.src), end(allowed.dst), 5432, "TCP")
		d := FlowAllowed(oc, end(denied.src), end(denied.dst), 80, "TCP")
		if a.v != c.wantAllow || d.v != c.wantDen {
			t.Errorf("%s: allowed flow %s (%s), denied flow %s (%s)", c.name, a.v.Letter(), a.reason, d.v.Letter(), d.reason)
			continue
		}
		if c.reason != "" && !strings.HasPrefix(d.reason, c.reason) {
			t.Errorf("%s: reason %q, want prefix %q", c.name, d.reason, c.reason)
		}
		for _, v := range []verdict{a, d} {
			assumed := has(v.assume, PlaneAssumption)
			if v.v != evaluate.Unknown && (assumed != (c.gap != "") || v.gap != c.gap) {
				t.Errorf("%s: assumption %v gap %q, want gap %q", c.name, v.assume, v.gap, c.gap)
			}
		}
	}
}

type modelTestEnv struct {
	testEnv
	kind string
}

func (e modelTestEnv) ModelKind() string { return e.kind }

// The plane assumption is a model-plan hook: withheld unless the plan
// approves it for the path and model.
func TestPlaneAssumptionGate(t *testing.T) {
	oc := netContextWith(t, []any{enforcerCRD, crd("policy.networking.k8s.io", "ClusterNetworkPolicy")}, crdCollection)
	web, db := podEnd(t, oc, "shop", "web"), podEnd(t, oc, "shop", "db")
	r := FlowAllowed(oc, web, db, 5432, "TCP").result(nil)
	if r.Value != evaluate.True || !has(r.Assumptions, PlaneAssumption) {
		t.Fatalf("bridged flow must be T with the plane assumption: %s %v", r.Value.Letter(), r.Assumptions)
	}
	if g := engineAssumptionGate(modelTestEnv{testEnv{oc}, "GENERAL"}, r); g.Value != evaluate.Unknown {
		t.Fatalf("without model-plan approval the assumed verdict is withheld, got %s", g.Value.Letter())
	}
	approved := coreTestEnv{testEnv{oc}, map[string]bool{PlaneAssumption: true}}
	if g := engineAssumptionGate(approved, r); g.Value != evaluate.True {
		t.Fatalf("an approved assumption keeps the bridged verdict, got %s", g.Value.Letter())
	}
	// no deny: a NetworkPolicy denial bridged over the gap stays
	// undecided even when approved — an admin-tier policy may allow the flow
	denied := evaluate.Decided(false, "egress_denied", map[string]any{"policy_extension_gap": "policy.networking.k8s.io/ClusterNetworkPolicy"})
	denied.Assumptions = []string{PlaneAssumption}
	if g := engineAssumptionGate(approved, denied); g.Value != evaluate.Unknown ||
		g.Reason != "network_policy_extension_may_allow:policy.networking.k8s.io/ClusterNetworkPolicy" {
		t.Fatalf("approved, denied flow: got %s %s", g.Value.Letter(), g.Reason)
	}
	if g := engineAssumptionGate(modelTestEnv{testEnv{oc}, "GENERAL"}, denied); g.Value != evaluate.Unknown ||
		g.Reason != "network_policy_extension_not_collected:policy.networking.k8s.io/ClusterNetworkPolicy" {
		t.Fatalf("not approved, denied flow: got %s %s", g.Value.Letter(), g.Reason)
	}
	g := engineAssumptionGate(modelTestEnv{testEnv{oc}, "NONE"}, r)
	if g.Value != evaluate.Unknown || g.Reason != "network_policy_extension_not_collected:policy.networking.k8s.io/ClusterNetworkPolicy" {
		t.Fatalf("NONE model must withhold the assumed verdict, got %s %s", g.Value.Letter(), g.Reason)
	}
	// a verdict that needs no assumption passes under NONE
	plain := netContext(t)
	p := FlowAllowed(plain, podEnd(t, plain, "shop", "web"), podEnd(t, plain, "shop", "db"), 5432, "TCP").result(nil)
	if g := engineAssumptionGate(modelTestEnv{testEnv{plain}, "NONE"}, p); g.Value != evaluate.True {
		t.Fatalf("unassumed verdict must pass under NONE, got %s", g.Value.Letter())
	}
}

// A custom kind named NetworkPolicy in another group is not evaluated with
// Kubernetes semantics.
func TestCustomNetworkPolicyKindIgnoredByCoreEvaluation(t *testing.T) {
	antrea := row("NetworkPolicy", "ops", "antrea-deny", map[string]any{"spec": map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Egress"}}})
	antrea["api_version"] = "crd.antrea.io/v1beta1"
	antrea["uid"] = "antrea-np"
	oc := netContextWith(t, []any{enforcerCRD, antrea}, crdCollection)
	if got := len(policiesIn(indexOf(oc), "ops", "Egress")); got != 0 {
		t.Fatalf("an Antrea NetworkPolicy must not be read as a core NetworkPolicy, got %d", got)
	}
}

func TestReceiverPlacementNeedsEnforcer(t *testing.T) {
	oc := netContextWith(t, nil, crdCollection)
	db := podEnd(t, oc, "shop", "db")
	if v, _ := receiverPlacement(oc, db); v.v != evaluate.Unknown {
		t.Fatalf("an unenforced egress denial must stay undecided: %s %s", v.v.Letter(), v.reason)
	}
}

// A Calico namespaced NetworkPolicy applies only to the workload endpoints
// of its own namespace: flows between other namespaces' Pods are decided by
// Kubernetes NetworkPolicy, a side with an end in the Calico namespace stays
// undecided, and the other side's denial still decides the flow.
func TestCalicoNamespacedPolicyScope(t *testing.T) {
	const calicoCol = "K8S::projectcalico.org::NetworkPolicy"
	calicoNP := row("NetworkPolicy", "ops", "default.allow-tool", map[string]any{"spec": map[string]any{}})
	calicoNP["api_version"] = "projectcalico.org/v3"
	calicoNP["uid"] = "calico-np"
	oc := netContextWith(t, []any{crd("projectcalico.org", "NetworkPolicy"), calicoNP}, crdCollection, calicoCol)
	web, db, tool := podEnd(t, oc, "shop", "web"), podEnd(t, oc, "shop", "db"), podEnd(t, oc, "ops", "tool")
	cases := []struct {
		name     string
		src, dst flowEnd
		port     int64
		want     evaluate.Value
	}{
		{"shop pair allowed", web, db, 5432, evaluate.True},
		{"shop egress denied", db, web, 80, evaluate.False},
		{"calico namespace source", tool, flowEnd{external: true}, 443, evaluate.Unknown},
		{"calico namespace destination, source egress denies", web, tool, 80, evaluate.False},
		{"calico namespace source, destination ingress denies", tool, db, 5432, evaluate.False},
		{"attacker pod in calico namespace", flowEnd{attacker: true, namespace: "ops"}, flowEnd{external: true}, 443, evaluate.Unknown},
		{"attacker pod elsewhere", flowEnd{attacker: true, namespace: "shop"}, db, 5432, evaluate.True},
		{"pod of unknown namespace", flowEnd{attacker: true}, flowEnd{external: true}, 443, evaluate.Unknown},
	}
	for _, c := range cases {
		got := FlowAllowed(oc, c.src, c.dst, c.port, "TCP")
		if got.v != c.want {
			t.Errorf("%s: got %s (%s)", c.name, got.v.Letter(), got.reason)
		}
		if c.want == evaluate.Unknown && got.reason != "calico_policy_evaluation_not_implemented" {
			t.Errorf("%s: reason %q", c.name, got.reason)
		}
	}
	if v, _ := receiverPlacement(oc, tool); v.v != evaluate.Unknown {
		t.Errorf("receiver from the calico namespace: got %s (%s)", v.v.Letter(), v.reason)
	}
	if v, _ := receiverPlacement(oc, web); v.v == evaluate.Unknown {
		t.Errorf("receiver from shop must be decided: %s", v.reason)
	}
	// a global policy still leaves every flow undecided
	gnp := row("GlobalNetworkPolicy", "", "default.deny", map[string]any{"spec": map[string]any{}})
	gnp["api_version"] = "projectcalico.org/v3"
	gnp["uid"] = "calico-gnp"
	oc = netContextWith(t, []any{crd("projectcalico.org", "NetworkPolicy"), calicoNP, crd("projectcalico.org", "GlobalNetworkPolicy"), gnp},
		crdCollection, calicoCol, "K8S::projectcalico.org::GlobalNetworkPolicy")
	if got := FlowAllowed(oc, podEnd(t, oc, "shop", "web"), podEnd(t, oc, "shop", "db"), 5432, "TCP"); got.v != evaluate.Unknown {
		t.Errorf("global policy: got %s (%s)", got.v.Letter(), got.reason)
	}
}

func ciliumPolicy() map[string]any {
	r := row("CiliumNetworkPolicy", "shop", "cnp", map[string]any{"spec": map[string]any{}})
	r["api_version"] = "cilium.io/v2"
	return r
}
