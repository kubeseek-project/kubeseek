package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

var kubeAPIAccess = map[string]any{"name": "kube-api-access", "projected": map[string]any{"sources": []any{
	map[string]any{"serviceAccountToken": map[string]any{"expirationSeconds": wire.NewInt(3607), "path": "token"}}}}}

type audienceCase struct {
	volumes   []any
	options   map[string]any // API server option states; nil = not captured
	opts      map[string]any
	extra     []any
	noVersion bool
}

func activeOptions() map[string]any {
	return map[string]any{"feature-gates": "ABSENT_IN_API", "enable-admission-plugins": "PRESENT",
		"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"}
}

func audienceContext(t *testing.T, c audienceCase) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"Node", "Pod", "ServiceAccount", "CSIDriver", "PersistentVolumeClaim", "PersistentVolume",
		"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	res := append([]any{row("Node", "", "n1", map[string]any{}),
		row("ServiceAccount", "app", "web", map[string]any{}),
		row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n1", "serviceAccountName": "web", "volumes": c.volumes}}),
		row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})}, c.extra...)
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	if c.options != nil {
		for _, r := range snap.Resources {
			if r.Ref.Name == "kube-apiserver-n1" {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
					"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver", "option_states": c.options, "options": c.opts}}}}
			}
		}
	}
	sup := &observation.Supplement{Doc: map[string]any{}}
	if !c.noVersion {
		sup.Doc["api_metadata"] = map[string]any{"kubernetes_version": map[string]any{"state": "PRESENT",
			"value": map[string]any{"gitVersion": "v1.36.6", "emulationMajor": "1", "emulationMinor": "36"}}}
	}
	return &observation.Context{Snapshot: snap, Supplement: sup, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func tokenRequestArgs(oc *observation.Context, audiences ...any) map[string]any {
	req := map[string]any{"verb": "create", "api_group": "", "resource": "serviceaccounts", "subresource": "token",
		"namespace": "app", "name": "web", "subject": map[string]any{"kind": "User", "username": "system:node:n1",
			"groups": []any{"system:nodes", "system:authenticated"}}}
	if audiences != nil {
		req["body"] = map[string]any{"spec": map[string]any{"audiences": audiences}}
	}
	return map[string]any{"requests": []any{req}, "before_state": facts.Observed(oc),
		"proposal": map[string]any{"targets": map[string]any{"pod": map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}}}}
}

func audienceGrant(audience string) []any {
	return []any{
		row("ClusterRole", "", "aud", map[string]any{"rules": []any{rule([]any{""}, []any{audience}, []any{"request-serviceaccounts-token-audience"})}}),
		row("ClusterRoleBinding", "", "aud", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "aud"},
			"subjects": []any{map[string]any{"kind": "Group", "name": "system:nodes"}}}),
	}
}

// The NodeRestriction audience rule for node TokenRequests.
func TestNodeTokenAudienceRestriction(t *testing.T) {
	restricted := map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}
	csiVol := map[string]any{"name": "secrets", "csi": map[string]any{"driver": "secrets-store"}}
	csiDriver := row("CSIDriver", "", "secrets-store", map[string]any{"spec": map[string]any{"tokenRequests": []any{map[string]any{"audience": "vault"}}}})
	cases := []struct {
		name      string
		c         audienceCase
		audiences []any
		want      evaluate.Value
		reason    string
	}{
		{"default projected token declares the empty audience", audienceCase{volumes: []any{kubeAPIAccess}, options: activeOptions(), opts: restricted},
			nil, evaluate.True, "node_authorizer_allows_pod_serviceaccount_token"},
		{"no declaration, no RBAC grant", audienceCase{options: activeOptions(), opts: restricted},
			nil, evaluate.False, "audience_not_declared_by_pod_and_not_authorized"},
		{"no declaration, RBAC grants the audience", audienceCase{options: activeOptions(), opts: restricted, extra: audienceGrant("")},
			nil, evaluate.True, "token_audience_rbac_granted"},
		{"projected token does not cover a named audience", audienceCase{volumes: []any{kubeAPIAccess}, options: activeOptions(), opts: restricted},
			[]any{"vault"}, evaluate.False, "audience_not_declared_by_pod_and_not_authorized"},
		{"CSI driver token request declares the audience", audienceCase{volumes: []any{csiVol}, options: activeOptions(), opts: restricted, extra: []any{csiDriver}},
			[]any{"vault"}, evaluate.True, "node_authorizer_allows_pod_serviceaccount_token"},
		{"two audiences", audienceCase{volumes: []any{kubeAPIAccess}, options: activeOptions(), opts: restricted},
			[]any{"", "vault"}, evaluate.False, "node_may_request_at_most_one_audience"},
		{"NodeRestriction not enabled", audienceCase{options: map[string]any{"feature-gates": "ABSENT_IN_API", "enable-admission-plugins": "ABSENT_IN_API",
			"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"}},
			nil, evaluate.True, "node_authorizer_allows_pod_serviceaccount_token"},
		{"gate explicitly disabled", audienceCase{options: map[string]any{"feature-gates": "PRESENT", "enable-admission-plugins": "PRESENT",
			"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"},
			opts: map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}, "feature-gates": map[string]any{audienceGate: false}}},
			nil, evaluate.True, "node_authorizer_allows_pod_serviceaccount_token"},
		{"options not captured, declared audience", audienceCase{volumes: []any{kubeAPIAccess}},
			nil, evaluate.True, "node_authorizer_allows_pod_serviceaccount_token"},
		{"options not captured, undeclared audience", audienceCase{},
			nil, evaluate.Unknown, "node_restriction_admission_unresolved:component_options_not_observed:kube-apiserver"},
		{"version not observed, undeclared audience", audienceCase{options: activeOptions(), opts: restricted, noVersion: true},
			nil, evaluate.Unknown, "feature_gate_unresolved:apiserver_version_not_observed"},
		{"claim not observed", audienceCase{volumes: []any{map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": "gone"}}},
			options: activeOptions(), opts: restricted}, nil, evaluate.Unknown, "persistentvolumeclaim_not_observed:app/gone"},
	}
	for _, c := range cases {
		oc := audienceContext(t, c.c)
		r := nodeTokenOrSecretRequest(testEnv{oc}, tokenRequestArgs(oc, c.audiences...))
		if r.Value != c.want || r.Reason != c.reason {
			t.Errorf("%s: got %s %s, want %s %s", c.name, r.Value.Letter(), r.Reason, c.want.Letter(), c.reason)
		}
	}
}

func TestAdmissionNodeRestrictionTokenRequest(t *testing.T) {
	restricted := map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}
	stsVol := map[string]any{"name": "aws-iam-token", "projected": map[string]any{"sources": []any{
		map[string]any{"serviceAccountToken": map[string]any{"audience": "sts.amazonaws.com", "expirationSeconds": wire.NewInt(3600), "path": "token"}},
	}}}
	runAdm := func(t *testing.T, oc *observation.Context, auds []any) *evaluate.Result {
		t.Helper()
		for _, k := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
			"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding",
			"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
			"ResourceQuota", "LimitRange"} {
			oc.Snapshot.Collections["K8S::x::"+k] = &observation.Collection{Status: "COMPLETE"}
		}
		req := map[string]any{
			"verb": "create", "api_group": "", "resource": "serviceaccounts", "subresource": "token",
			"namespace": "app", "name": "web",
			"subject": map[string]any{"kind": "User", "username": "system:node:n1", "groups": []any{"system:nodes", "system:authenticated"}},
			"body":    map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": map[string]any{"audiences": auds}},
		}
		return admissionAllowed(testEnv{oc}, map[string]any{"request": req, "state": facts.Observed(oc)})
	}

	// Pod on n1 does NOT declare sts.amazonaws.com + NodeRestriction active -> FALSE (not false T)
	ocNoSTS := audienceContext(t, audienceCase{volumes: []any{kubeAPIAccess}, options: activeOptions(), opts: restricted})
	if r := runAdm(t, ocNoSTS, []any{"sts.amazonaws.com"}); r.Value != evaluate.False {
		t.Fatalf("node TokenRequest without sts.amazonaws.com volume: got (%v, %s), want False", r.Value, r.Reason)
	}

	// Pod on n1 DOES declare sts.amazonaws.com + NodeRestriction active -> TRUE
	ocWithSTS := audienceContext(t, audienceCase{volumes: []any{kubeAPIAccess, stsVol}, options: activeOptions(), opts: restricted})
	if r := runAdm(t, ocWithSTS, []any{"sts.amazonaws.com"}); r.Value != evaluate.True {
		t.Fatalf("node TokenRequest with sts.amazonaws.com volume: got (%v, %s), want True", r.Value, r.Reason)
	}

	// Managed control plane (apiserver options not captured) + Pod does NOT declare sts.amazonaws.com -> UNKNOWN
	ocManagedNoSTS := audienceContext(t, audienceCase{volumes: []any{kubeAPIAccess}})
	if r := runAdm(t, ocManagedNoSTS, []any{"sts.amazonaws.com"}); r.Value != evaluate.Unknown {
		t.Fatalf("managed node TokenRequest without sts.amazonaws.com volume: got (%v, %s), want Unknown", r.Value, r.Reason)
	}

	// Masked spec.volumes ($kubeseek_unknown) -> UNKNOWN (never false F)
	ocUnknownVols := audienceContext(t, audienceCase{options: activeOptions(), opts: restricted})
	podU := facts.IndexOf(ocUnknownVols).Find("Pod", "app", "web")
	facts.PodSpec(podU)["volumes"] = map[string]any{"$kubeseek_unknown": true}
	if r := runAdm(t, ocUnknownVols, []any{"sts.amazonaws.com"}); r.Value != evaluate.Unknown {
		t.Fatalf("masked spec.volumes: got (%v, %s), want Unknown", r.Value, r.Reason)
	}

	// Masked spec.nodeName ($kubeseek_unknown) -> UNKNOWN (never false F)
	ocUnknownNode := audienceContext(t, audienceCase{volumes: []any{kubeAPIAccess}, options: activeOptions(), opts: restricted})
	podUN := facts.IndexOf(ocUnknownNode).Find("Pod", "app", "web")
	facts.PodSpec(podUN)["nodeName"] = map[string]any{"$kubeseek_unknown": true}
	if r := runAdm(t, ocUnknownNode, []any{"sts.amazonaws.com"}); r.Value != evaluate.Unknown {
		t.Fatalf("masked spec.nodeName: got (%v, %s), want Unknown", r.Value, r.Reason)
	}
}
