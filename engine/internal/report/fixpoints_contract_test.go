package report

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// contractPlan is a fix plan with one point of every kind the engine makes,
// shaped as the operators build them, and a point the cut did not pick.
func contractPlan() *engine.FixPlan {
	rb := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "namespace": "lab", "name": "pod-create", "uid": "u-rb"}
	role := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "namespace": "lab", "name": "pod-create", "uid": "u-r"}
	rbac := &evaluate.Enabler{Kind: "RBAC_GRANT", Key: "RBAC_GRANT|RoleBinding/lab/pod-create", Objects: []map[string]any{rb},
		Detail: map[string]any{"subject": "system:serviceaccount:lab:app", "grants": []any{map[string]any{"binding": rb, "role": role,
			"rule": map[string]any{"verbs": []any{"create"}, "apiGroups": []any{""}, "resources": []any{"pods"}}}}},
		Fix: "remove_or_narrow_bindings"}
	wl := &evaluate.Enabler{Kind: "WORKLOAD_SECURITY", Key: "WORKLOAD_SECURITY|DaemonSet/kube-system/agent|c|privileged",
		Objects: []map[string]any{{"kind": "DaemonSet", "namespace": "kube-system", "name": "agent", "uid": "u-ds"}},
		Detail:  map[string]any{"container": "c", "settings": []any{"privileged"}}, Fix: "remove_host_access_settings"}
	node := &evaluate.Enabler{Kind: "NODE_SETTING", Key: "NODE_SETTING|Node//n1|staticPodPath=/etc/kubernetes/manifests",
		Objects: []map[string]any{{"kind": "Node", "name": "n1", "uid": "u-n"}},
		Detail:  map[string]any{"settings": []any{"staticPodPath=/etc/kubernetes/manifests"}, "assumed": "STATIC_POD_CONFIG"},
		Fix:     "disable_static_pod_path"}
	pt := func(order int, covers, total uint64, alts ...*evaluate.Enabler) *engine.FixPoint {
		p := &engine.FixPoint{Alternatives: alts, Covers: covers, CoversTotal: total, CutOrder: order,
			Requests: map[string][]string{}, Choices: map[string]*engine.DimSet{"s01.target": {}}, Example: engine.FixExample{Model: -1}}
		for _, a := range alts {
			p.Requests[a.Key] = []string{"create pods in lab"}
		}
		return p
	}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "namespace": "app", "name": "web-1-a", "uid": "u-p"}
	sa := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "namespace": "app", "name": "web", "uid": "u-sa"}
	tokenDetail := map[string]any{"pod": pod, "service_account": sa, "volume": "kube-api-access-x7k2p", "governed_by": "default",
		"pod_spec_value": nil, "service_account_value": nil}
	tokOwner := &evaluate.Enabler{Kind: "TOKEN_EXPOSURE", Key: "TOKEN_EXPOSURE|Deployment/app/web",
		Objects: []map[string]any{{"kind": "Deployment", "namespace": "app", "name": "web", "uid": "u-d"}}, Detail: tokenDetail, Fix: "disable_automount"}
	tokSA := &evaluate.Enabler{Kind: "TOKEN_EXPOSURE", Key: "TOKEN_EXPOSURE|ServiceAccount/app/web",
		Objects: []map[string]any{sa}, Detail: tokenDetail, Fix: "disable_automount"}
	const wideRole = "arn:aws:iam::123456789012:role/eks-wide-role"
	iamTrust := &evaluate.Enabler{Kind: "CLOUD_IAM_TRUST", Key: "CLOUD_IAM_TRUST|" + wideRole,
		Objects: []map[string]any{{"kind": "IAMRole", "name": wideRole}},
		Detail: map[string]any{"oidc_provider_arn": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123",
			"audience": "sts.amazonaws.com", "intended_subjects": []any{"system:serviceaccount:app:irsa-sa"}},
		Fix: "narrow_iam_trust_policy"}
	imds := &evaluate.Enabler{Kind: "NODE_SETTING", Key: "NODE_SETTING|imds|w1",
		Objects: []map[string]any{{"apiVersion": "v1", "kind": "Node", "name": "w1", "uid": "u-w1"}},
		Detail: map[string]any{"settings": []any{"ec2_imds_metadata_options=http_tokens:optional,hop_limit:2"}, "node_name": "w1",
			"instance_id": "i-0abc1234567890def", "http_endpoint": "enabled", "http_tokens": "optional", "host_network": false,
			"role_arn": "arn:aws:iam::123456789012:role/eks-node-role", "http_put_response_hop_limit": int64(2)},
		Fix: "enforce_imdsv2_hop_limit_1"}
	assoc := &evaluate.Enabler{Kind: "CLOUD_POD_IDENTITY_ASSOCIATION", Key: "CLOUD_POD_IDENTITY_ASSOCIATION|a-22222222",
		Objects: []map[string]any{{"kind": "PodIdentityAssociation", "name": "a-22222222"}},
		Detail: map[string]any{"association_id": "a-22222222", "namespace": "app", "service_account": "ghost-sa",
			"role_arn": "arn:aws:iam::123456789012:role/eks-pod-identity-role"},
		Fix: "delete_unused_pod_identity_association"}
	return &engine.FixPlan{Witnesses: 9, Untraced: 1, Points: []*engine.FixPoint{
		pt(1, 5, 5, rbac, tokOwner), pt(2, 3, 4, wl, node), pt(0, 0, 2, node), pt(0, 0, 6, tokSA), pt(0, 0, 2, iamTrust), pt(0, 0, 3, imds), pt(0, 0, 1, assoc),
	}, Unexplained: &engine.FixPoint{Covers: 1, Choices: map[string]*engine.DimSet{}, Example: engine.FixExample{Model: -1}}}
}

// Every fix_points the engine writes is valid under
// contracts/report/fix-points-v1.json.
func TestFixPointsWithinContract(t *testing.T) {
	w := fixPlanWire(contractPlan(), &engine.PathRun{})
	if err := schema.Validate(schema.SchemaFixPoints, w); err != nil {
		t.Fatal(err)
	}
	w = fixPlanWire(&engine.FixPlan{Witnesses: 0, Untraced: 3}, &engine.PathRun{})
	if err := schema.Validate(schema.SchemaFixPoints, w); err != nil {
		t.Fatalf("untraced only: %v", err)
	}
}

// altByKey is the alternative of a contract plan's wire whose key starts
// with prefix.
func altByKey(w map[string]any, prefix string) map[string]any {
	for _, p := range w["points"].([]any) {
		for _, a := range p.(map[string]any)["alternatives"].([]any) {
			if am := a.(map[string]any); strings.HasPrefix(am["key"].(string), prefix) {
				return am
			}
		}
	}
	return map[string]any{}
}

// iamAlt is the CLOUD_IAM_TRUST alternative of a contract plan's wire.
func iamAlt(w map[string]any) map[string]any { return altByKey(w, "CLOUD_IAM_TRUST|") }

// The kinds and fix verbs are closed lists: a new kind or verb, a verb on
// the wrong kind, or a point the cut did not pick that claims covers are
// refused, so a change of the engine output does not pass unnoticed.
func TestFixPointsContractIsClosed(t *testing.T) {
	alt := func(w map[string]any, pi, ai int) map[string]any {
		return w["points"].([]any)[pi].(map[string]any)["alternatives"].([]any)[ai].(map[string]any)
	}
	cases := map[string]func(map[string]any){
		"unknown kind":        func(w map[string]any) { alt(w, 0, 0)["kind"] = "SOMETHING_ELSE" },
		"unknown fix":         func(w map[string]any) { alt(w, 0, 0)["fix"] = "delete_cluster" },
		"fix of another kind": func(w map[string]any) { alt(w, 0, 0)["fix"] = "disable_static_pod_path" },
		"key of another kind": func(w map[string]any) { alt(w, 0, 0)["key"] = "NODE_SETTING|x" },
		"no key":              func(w map[string]any) { delete(alt(w, 0, 0), "key") },
		"rbac without grants": func(w map[string]any) { alt(w, 0, 0)["detail"] = map[string]any{"subject": "x"} },
		"workload without setting": func(w map[string]any) {
			alt(w, 1, 0)["detail"] = map[string]any{"container": "c", "settings": []any{}}
		},
		"not picked with covers": func(w map[string]any) { w["points"].([]any)[2].(map[string]any)["covers"] = 2 },
		"token governed by guess": func(w map[string]any) {
			d := map[string]any{}
			for k, v := range alt(w, 0, 1)["detail"].(map[string]any) {
				d[k] = v
			}
			d["governed_by"] = "namespace"
			alt(w, 0, 1)["detail"] = d
		},
		"token fix of another kind": func(w map[string]any) { alt(w, 3, 0)["fix"] = "remove_or_narrow_bindings" },
		"no cut_order":              func(w map[string]any) { delete(w["points"].([]any)[0].(map[string]any), "cut_order") },
		"extra field":               func(w map[string]any) { w["verified"] = true },
		"association on another object": func(w map[string]any) {
			altByKey(w, "CLOUD_POD_IDENTITY_ASSOCIATION|")["objects"] = []any{map[string]any{"kind": "ServiceAccount", "name": "ghost-sa"}}
		},
		"association fix of another kind": func(w map[string]any) {
			altByKey(w, "CLOUD_POD_IDENTITY_ASSOCIATION|")["fix"] = "narrow_iam_trust_policy"
		},
		"imds fix on the static Pod path": func(w map[string]any) { altByKey(w, "NODE_SETTING|imds|")["fix"] = "disable_static_pod_path" },
		"static Pod path with the imds fix": func(w map[string]any) {
			altByKey(w, "NODE_SETTING|Node/")["fix"] = "enforce_imdsv2_hop_limit_1"
		},
		"imds detail with an unknown field": func(w map[string]any) {
			d := map[string]any{}
			for k, v := range altByKey(w, "NODE_SETTING|imds|")["detail"].(map[string]any) {
				d[k] = v
			}
			d["user_data"] = "x"
			altByKey(w, "NODE_SETTING|imds|")["detail"] = d
		},
		"iam trust on another object": func(w map[string]any) {
			iamAlt(w)["objects"] = []any{map[string]any{"kind": "Node", "name": "n1"}}
		},
		"iam trust subject not a ServiceAccount": func(w map[string]any) {
			d := map[string]any{}
			for k, v := range iamAlt(w)["detail"].(map[string]any) {
				d[k] = v
			}
			d["intended_subjects"] = []any{"system:node:n1"}
			iamAlt(w)["detail"] = d
		},
	}
	for name, mutate := range cases {
		w := fixPlanWire(contractPlan(), &engine.PathRun{})
		mutate(w)
		err := schema.Validate(schema.SchemaFixPoints, w)
		if err == nil || !strings.Contains(err.Error(), "schema_validation_failed") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}
