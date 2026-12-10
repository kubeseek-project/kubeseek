package operators

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// apiserverOptionsContext builds a snapshot whose process arguments are not
// resolved and whose kube-apiserver Pod carries captured options (nil: no
// capture). Namespace "lab" enforces baseline; "open" has no label.
func apiserverOptionsContext(t *testing.T, value map[string]any) *observation.Context {
	lab := row("Namespace", "", "lab", map[string]any{})
	lab["labels"] = map[string]any{"pod-security.kubernetes.io/enforce": "baseline"}
	rows := []any{lab, row("Namespace", "", "open", map[string]any{}),
		row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})}
	ds := map[string]any{"components.process_arguments": map[string]any{"items": []any{map[string]any{
		"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "unresolved"}, "values": map[string]any{}}}}}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": ds,
		"inventory": map[string]any{"collections": map[string]any{}, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		value["component"] = "kube-apiserver"
		for _, r := range snap.Resources {
			if r.Ref.Name == "kube-apiserver-n1" {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
					"state": "PRESENT", "value": value}}}
			}
		}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// apiserverValue renders captured kube-apiserver options; extra option
// states and values override the kubeadm-shaped defaults.
func apiserverValue(authzConfig string, states, opts map[string]any) map[string]any {
	st := map[string]any{"authorization-mode": "PRESENT", "enable-admission-plugins": "PRESENT",
		"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API",
		"admission-control-config-file": "ABSENT_IN_API"}
	op := map[string]any{"authorization-mode": []any{"Node", "RBAC"}, "enable-admission-plugins": []any{"NodeRestriction"}}
	for k, v := range states {
		if v == nil {
			delete(st, k)
			continue
		}
		st[k] = v
	}
	for k, v := range opts {
		op[k] = v
	}
	return map[string]any{"authorization_config_reference_state": authzConfig, "option_states": st, "options": op}
}

// The authorizer chain comes from the captured kube-apiserver options when
// the process arguments are not resolved.
func TestCapturedAuthorizationModes(t *testing.T) {
	cases := []struct {
		name     string
		value    map[string]any
		modes    []string
		observed bool
	}{
		{"captured flag", apiserverValue("ABSENT_IN_API", nil, nil), []string{"Node", "RBAC"}, true},
		{"flag absent: default AlwaysAllow", apiserverValue("ABSENT_IN_API", map[string]any{"authorization-mode": "ABSENT_IN_API"}, nil), []string{"AlwaysAllow"}, true},
		{"structured authorization file", apiserverValue("PRESENT", nil, nil), nil, false},
		{"authorization config state unknown", apiserverValue("", nil, nil), nil, false},
		{"flag not captured", apiserverValue("ABSENT_IN_API", map[string]any{"authorization-mode": nil}, nil), nil, false},
		{"no capture", nil, nil, false},
	}
	for _, c := range cases {
		modes, observed := authorizationModes(apiserverOptionsContext(t, c.value))
		if observed != c.observed || (c.observed && !reflect.DeepEqual(modes, c.modes)) {
			t.Errorf("%s: modes %v observed %v", c.name, modes, observed)
		}
	}
	// a captured Node,RBAC chain makes an RBAC denial decisive for a user
	oc := apiserverOptionsContext(t, apiserverValue("ABSENT_IN_API", nil, nil))
	if may, why := NonRBACMayAllow(oc, Subject{User: "alice", Groups: []string{"system:authenticated"}}, "get", "", "secrets", ""); may {
		t.Errorf("captured Node,RBAC: RBAC denial not decisive (%s)", why)
	}
}

// Pod Security follows the captured admission configuration state.
func TestPodSecurityConfigurationState(t *testing.T) {
	priv := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "x",
		"securityContext": map[string]any{"privileged": true}}}}
	check := func(value map[string]any, ns string) *evaluate.Result {
		return psaCheckIn(facts.IndexOf(apiserverOptionsContext(t, value)), facts.State{}, ns, priv)
	}
	// no configuration file: the labels decide, no exemptions
	if r := check(apiserverValue("ABSENT_IN_API", nil, nil), "lab"); r.Value != evaluate.False {
		t.Errorf("no configuration file: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := check(apiserverValue("ABSENT_IN_API", nil, nil), "open"); r.Value != evaluate.True {
		t.Errorf("unlabelled namespace, defaults: %s %s", r.Value.Letter(), r.Reason)
	}
	// a configuration file that is not collected may exempt or set defaults
	file := apiserverValue("ABSENT_IN_API", map[string]any{"admission-control-config-file": "PRESENT"},
		map[string]any{"admission-control-config-file": "/etc/kubernetes/admission.yaml"})
	if r := check(file, "lab"); r.Value != evaluate.Unknown || r.Reason != "pod_security_exemptions_not_collected" {
		t.Errorf("configuration file, labelled: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := check(file, "open"); r.Value != evaluate.Unknown {
		t.Errorf("configuration file, unlabelled: %s %s", r.Value.Letter(), r.Reason)
	}
	// the PodSecurity plugin disabled
	off := apiserverValue("ABSENT_IN_API", map[string]any{"disable-admission-plugins": "PRESENT"},
		map[string]any{"disable-admission-plugins": []any{"PodSecurity"}})
	if r := check(off, "lab"); r.Value != evaluate.True || r.Reason != "pod_security_admission_disabled" {
		t.Errorf("plugin disabled: %s %s", r.Value.Letter(), r.Reason)
	}
	// options not captured and no model (--models NONE): undecided
	if r := check(nil, "lab"); r.Value != evaluate.Unknown || r.Details["configuration"] != string(psaConfigUnobserved) {
		t.Errorf("not captured: %s %s %v", r.Value.Letter(), r.Reason, r.Details)
	}
}

// A collected configuration file decides: an
// exempt namespace or user is admitted, an unlabelled namespace gets the
// configured default level.
func TestPodSecurityConfigurationCollected(t *testing.T) {
	priv := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "x",
		"securityContext": map[string]any{"privileged": true}}}}
	file := apiserverValue("ABSENT_IN_API", map[string]any{"admission-control-config-file": "PRESENT"},
		map[string]any{"admission-control-config-file": "/etc/kubernetes/admission.yaml"})
	psa := map[string]any{"apiVersion": "pod-security.admission.config.k8s.io/v1", "kind": "PodSecurityConfiguration",
		"defaults":   map[string]any{"enforce": "baseline", "enforce-version": "latest"},
		"exemptions": map[string]any{"namespaces": []any{"open"}, "usernames": []any{"system:serviceaccount:ci:deployer"}}}
	oc := apiserverOptionsContext(t, file)
	ds := oc.Snapshot.Doc["datasets"].(map[string]any)
	ds["cluster.admission_configuration"] = map[string]any{"items": []any{map[string]any{
		"resolution": map[string]any{"status": "resolved"}, "flag": "--admission-control-config-file",
		"content": map[string]any{"state": "PRESENT", "value": map[string]any{"kind": "AdmissionConfiguration",
			"plugins": []any{map[string]any{"name": "PodSecurity", "configuration": psa}}}}}}}
	ix := facts.IndexOf(oc)
	if got := PodSecurityConfigurationState(oc); got != string(psaConfigObserved) {
		t.Fatalf("state: %s", got)
	}
	if r := psaCheckIn(ix, facts.State{}, "open", priv); r.Value != evaluate.True || r.Reason != "psa_exempt_namespace" {
		t.Errorf("exempt namespace: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := psaCheckFor(nil, ix, facts.State{}, "lab", priv, "system:serviceaccount:lab:web"); r.Value != evaluate.False {
		t.Errorf("labelled baseline, no exemption: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := psaCheckFor(nil, ix, facts.State{}, "other", priv, "system:serviceaccount:lab:web"); r.Value != evaluate.Unknown {
		t.Errorf("an unobserved namespace stays undecided: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := psaCheckFor(nil, ix, facts.State{}, "lab", priv, "system:serviceaccount:ci:deployer"); r.Value != evaluate.True {
		t.Errorf("exempt user: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := psaCheckFor(nil, ix, facts.State{}, "lab", priv, ""); r.Value != evaluate.Unknown {
		t.Errorf("unknown requester with user exemptions: %s %s", r.Value.Letter(), r.Reason)
	}
}

type psaModelEnv struct {
	testEnv
	kind string
	keys int
}

func (e psaModelEnv) ModelKind() string { return e.kind }
func (e psaModelEnv) CoreKeyCount() int { return e.keys }

// An uncollected PodSecurity configuration: a matching dry-run probe
// decides; otherwise the model does — NONE undecided, GENERAL the Kubernetes
// default (no exemption), VULNERABLE an assumed exemption unless the path
// already uses two core assumptions.
func TestPSAUncollectedByModelAndProbe(t *testing.T) {
	priv := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "x",
		"securityContext": map[string]any{"privileged": true}}}}
	oc := apiserverOptionsContext(t, nil) // API server options not captured (managed control plane)
	ix := facts.IndexOf(oc)
	run := func(env Env, ns, creator string) *evaluate.Result {
		return psaCheckFor(env, ix, facts.State{}, ns, priv, creator)
	}
	cases := []struct {
		name, kind string
		keys       int
		ns         string
		want       string
		assumption string
	}{
		{"none", "NONE", 0, "lab", "U:pod_security_exemptions_not_collected", ""},
		{"general", "GENERAL", 0, "lab", "F:psa_baseline_denied_assumed_no_exemption", PSAConfigurationDefault},
		{"vulnerable", "VULNERABLE", 1, "lab", "T:psa_exemption_assumed", PSAExemption},
		{"vulnerable at the core limit", "VULNERABLE", 2, "lab", "U:psa_exemption_assumption_exceeds_core_limit", ""},
		{"unlabelled, none", "NONE", 0, "open", "U:pod_security_configuration_not_collected", ""},
		{"unlabelled, general", "GENERAL", 0, "open", "T:psa_unset_default_privileged_assumed", PSAConfigurationDefault},
	}
	for _, c := range cases {
		r := run(psaModelEnv{testEnv{oc}, c.kind, c.keys}, c.ns, "alice")
		got := r.Value.Letter() + ":" + r.Reason
		if got != c.want || (c.assumption != "" && (len(r.Assumptions) != 1 || r.Assumptions[0] != c.assumption)) {
			t.Errorf("%s: got %s %v, want %s %s", c.name, got, r.Assumptions, c.want, c.assumption)
		}
	}
	// dry-run probes decide before any model assumption
	probes, err := observation.ParseAdmissionProbes(map[string]any{"format": observation.AdmissionProbesFormat, "cluster_id": "c",
		"probes": []any{
			map[string]any{"namespace": "lab", "user": "alice", "enforce_label": "baseline", "profile": "privileged",
				"result": "DENIED", "denied_by": "PodSecurity"},
			map[string]any{"namespace": "lab", "user": "system:serviceaccount:kube-system:replicaset-controller",
				"enforce_label": "baseline", "profile": "privileged", "result": "ALLOWED"},
			map[string]any{"namespace": "lab", "user": "bob", "enforce_label": "baseline", "profile": "privileged",
				"result": "DENIED", "denied_by": "ValidatingAdmissionWebhook"},
			map[string]any{"namespace": "lab", "user": "carol", "enforce_label": "restricted", "profile": "privileged",
				"result": "DENIED", "denied_by": "PodSecurity"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	oc.AttachAdmissionProbes(probes)
	vuln := psaModelEnv{testEnv{oc}, "VULNERABLE", 0}
	for _, c := range []struct{ creator, want string }{
		{"alice", "F:psa_baseline_denied_probe"},
		{"system:serviceaccount:kube-system:replicaset-controller", "T:psa_exemption_observed_by_probe"},
		{"bob", "T:psa_exemption_assumed"},   // denied by a webhook: Pod Security undecided by the probe
		{"carol", "T:psa_exemption_assumed"}, // probed under another label
		{"dave", "T:psa_exemption_assumed"},  // not probed
	} {
		r := run(vuln, "lab", c.creator)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("probe for %s: got %s, want %s", c.creator, got, c.want)
		}
	}
	if _, err := observation.ParseAdmissionProbes(map[string]any{"format": observation.AdmissionProbesFormat, "cluster_id": "c",
		"probes": []any{map[string]any{"namespace": "lab", "user": "x", "profile": "privileged", "result": "MAYBE"}}}); err == nil {
		t.Error("an unknown probe result must be rejected")
	}
}
