package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// checkEnablerContract puts the enablers of a result, as the report writes
// them (report.fixPointWire), into a fix_points document and validates it
// against contracts/report/fix-points-v1.json, so the shape the operator
// really builds is checked, not a hand-made copy.
func checkEnablerContract(t *testing.T, r *evaluate.Result) {
	t.Helper()
	if r.Enablers == nil || len(r.Enablers.List) == 0 {
		t.Fatal("no enablers")
	}
	alts := []any{}
	for _, en := range r.Enablers.List {
		objs := []any{}
		for _, o := range en.Objects {
			objs = append(objs, o)
		}
		detail := map[string]any{}
		for k, v := range en.Detail {
			detail[k] = v
		}
		alts = append(alts, map[string]any{"kind": en.Kind, "key": en.Key, "objects": objs, "detail": detail,
			"requests": []any{en.Request}, "fix": en.Fix})
	}
	dim := map[string]any{"count": int64(1), "examples": []any{"x"}, "more": false}
	fp := map[string]any{
		"basis": "OBSERVED_WITNESSES", "witnesses": int64(1), "untraced_witnesses": int64(0), "cut_points": int64(1),
		"omitted_points": int64(0), "without_enabler": nil,
		"points": []any{map[string]any{"covers": int64(1), "covers_total": int64(1), "cut_order": int64(1), "alternatives": alts,
			"starts": dim, "attacker_choices": map[string]any{}, "example_lineage": nil}},
	}
	if err := schema.Validate(schema.SchemaFixPoints, fp); err != nil {
		t.Fatalf("enablers %+v outside the fix points contract: %v", r.Enablers.List, err)
	}
}

func imdsTestContext(pod *observation.Resource, node *observation.Resource, extra ...*observation.Resource) *observation.Context {
	all := []*observation.Resource{
		{Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Namespace", Name: "app", UID: "ns-app"}},
		node,
		pod,
	}
	all = append(all, extra...)
	byUID := map[string]*observation.Resource{}
	for _, r := range all {
		byUID[r.Ref.UID] = r
	}
	return &observation.Context{
		Snapshot: &observation.Snapshot{
			ClusterID: "k8s:eks",
			Collections: map[string]*observation.Collection{
				"K8S::Namespace":                {Status: observation.CollectionComplete},
				"K8S::Node":                     {Status: observation.CollectionComplete},
				"K8S::Pod":                      {Status: observation.CollectionComplete},
				"K8S::NetworkPolicy":            {Status: observation.CollectionComplete},
				"K8S::CustomResourceDefinition": {Status: observation.CollectionComplete},
			},
			Resources: all,
			ByUID:     byUID,
		},
	}
}

func TestCloudIMDSReachableCases(t *testing.T) {
	node := &observation.Resource{
		Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Node", Name: "node-1", UID: "n-1"},
		Properties: map[string]any{
			"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/i-0abc1234567890def"},
		},
	}
	mkPod := func(name, nodeName string, hostNet bool) *observation.Resource {
		return &observation.Resource{
			Ref:    observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Pod", Namespace: "app", Name: name, UID: "pod-" + name},
			Labels: map[string]any{"app": name},
			Properties: map[string]any{
				"spec": map[string]any{
					"nodeName":    nodeName,
					"hostNetwork": hostNet,
					"containers":  []any{map[string]any{"name": "app"}},
				},
				"status": map[string]any{
					"phase": "Running",
					"podIP": "10.0.1.5",
					"containerStatuses": []any{map[string]any{
						"name": "app", "ready": true, "started": true,
						"state": map[string]any{"running": map[string]any{"startedAt": "2026-12-13T00:00:00Z"}},
					}},
				},
			},
		}
	}
	mkTarget := func(endpoint, tokens string, hop any) map[string]any {
		return map[string]any{
			"node_ref":                    node.Ref.Wire(),
			"node_name":                   "node-1",
			"instance_id":                 "i-0abc1234567890def",
			"cloud_identity":              "arn:aws:iam::123456789012:role/eks-node-role",
			"http_endpoint":               endpoint,
			"http_tokens":                 tokens,
			"http_put_response_hop_limit": hop,
		}
	}
	execOf := func(p *observation.Resource) map[string]any {
		return map[string]any{
			"resource_ref":  p.Ref.Wire(),
			"pod_ref":       p.Ref.Wire(),
			"container_ref": map[string]any{"name": "app"},
		}
	}

	// 1. IMDSv1 (http_tokens=optional, hop=1) -> TRUE with NODE_SETTING enabler
	p := mkPod("web", "node-1", false)
	r := cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "optional", int64(1)),
	})
	if r.Value != evaluate.True {
		t.Fatalf("IMDSv1 regular pod: got %s (%s), want T", r.Value.Letter(), r.Reason)
	}
	if r.Enablers == nil || len(r.Enablers.List) != 1 || r.Enablers.List[0].Kind != "NODE_SETTING" || r.Enablers.List[0].Fix != "enforce_imdsv2_hop_limit_1" {
		t.Fatalf("expected NODE_SETTING enforce_imdsv2_hop_limit_1 enabler, got %+v", r.Enablers)
	}
	checkEnablerContract(t, r)
	// without a collected hop limit (IMDSv1 does not need it)
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "optional", nil),
	})
	if r.Value != evaluate.True {
		t.Fatalf("IMDSv1 without hop limit: got %s (%s), want T", r.Value.Letter(), r.Reason)
	}
	checkEnablerContract(t, r)

	// 2. IMDSv2 hop=2 -> TRUE with NODE_SETTING enabler
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "required", int64(2)),
	})
	if r.Value != evaluate.True {
		t.Fatalf("IMDSv2 hop=2 regular pod: got %s (%s), want T", r.Value.Letter(), r.Reason)
	}
	checkEnablerContract(t, r)

	// 3. IMDSv2 hop=1 regular Pod -> FALSE
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "required", int64(1)),
	})
	if r.Value != evaluate.False {
		t.Fatalf("IMDSv2 hop=1 regular pod: got %s (%s), want F", r.Value.Letter(), r.Reason)
	}

	// 3b. IMDSv2 hop=1, privileged container with hostPID -> UNKNOWN: it can
	// join the host network namespace. hostPID alone stays FALSE.
	pPID := mkPod("pid", "node-1", false)
	spec := pPID.Properties["spec"].(map[string]any)
	spec["hostPID"] = true
	r = cloudIMDSReachable(testEnv{imdsTestContext(pPID, node)}, map[string]any{
		"execution": execOf(pPID), "target": mkTarget("enabled", "required", int64(1)),
	})
	if r.Value != evaluate.False {
		t.Fatalf("hostPID without privileged: got %s (%s), want F", r.Value.Letter(), r.Reason)
	}
	spec["containers"] = []any{map[string]any{"name": "app", "securityContext": map[string]any{"privileged": true}}}
	r = cloudIMDSReachable(testEnv{imdsTestContext(pPID, node)}, map[string]any{
		"execution": execOf(pPID), "target": mkTarget("enabled", "required", int64(1)),
	})
	if r.Value != evaluate.Unknown || r.Reason != "ec2_imds_host_network_entry_possible" {
		t.Fatalf("privileged hostPID pod: got %s (%s), want U", r.Value.Letter(), r.Reason)
	}

	// 4. IMDSv2 hop=1 hostNetwork Pod -> TRUE (1 hop!) with WORKLOAD_SECURITY hostNetwork enabler (NOT enforce_imdsv2_hop_limit_1)
	pHost := mkPod("hostnet", "node-1", true)
	r = cloudIMDSReachable(testEnv{imdsTestContext(pHost, node)}, map[string]any{
		"execution": execOf(pHost), "target": mkTarget("enabled", "required", int64(1)),
	})
	if r.Value != evaluate.True {
		t.Fatalf("IMDSv2 hop=1 hostNetwork pod: got %s (%s), want T", r.Value.Letter(), r.Reason)
	}
	if r.Enablers == nil || len(r.Enablers.List) != 1 || r.Enablers.List[0].Kind != "WORKLOAD_SECURITY" {
		t.Fatalf("expected WORKLOAD_SECURITY enabler for hostNetwork pod, got %+v", r.Enablers)
	}

	// 5. http_endpoint=disabled -> FALSE even for hostNetwork Pod
	r = cloudIMDSReachable(testEnv{imdsTestContext(pHost, node)}, map[string]any{
		"execution": execOf(pHost), "target": mkTarget("disabled", "optional", int64(2)),
	})
	if r.Value != evaluate.False {
		t.Fatalf("http_endpoint=disabled: got %s (%s), want F", r.Value.Letter(), r.Reason)
	}

	// 6. Missing metadata_options fields -> UNKNOWN (never false F)
	for name, tgt := range map[string]map[string]any{
		"missing_endpoint": mkTarget("", "required", int64(1)),
		"missing_tokens":   mkTarget("enabled", "", int64(1)),
		"missing_hop":      mkTarget("enabled", "required", nil),
	} {
		r = cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{"execution": execOf(p), "target": tgt})
		if r.Value != evaluate.Unknown {
			t.Errorf("%s: got %s (%s), want U", name, r.Value.Letter(), r.Reason)
		}
	}

	// 7. Pod on different node -> FALSE; unscheduled Pod (empty nodeName) -> FALSE (not running);
	// hypothetical execution with missing node placement -> UNKNOWN.
	pOther := mkPod("other", "node-2", false)
	r = cloudIMDSReachable(testEnv{imdsTestContext(pOther, node)}, map[string]any{
		"execution": execOf(pOther), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.False {
		t.Fatalf("different node: got %s (%s), want F", r.Value.Letter(), r.Reason)
	}
	pNoNode := mkPod("nonode", "", false)
	r = cloudIMDSReachable(testEnv{imdsTestContext(pNoNode, node)}, map[string]any{
		"execution": execOf(pNoNode), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.False || r.Reason != "execution_not_running" {
		t.Fatalf("unscheduled pod: got %s (%s), want F (execution_not_running)", r.Value.Letter(), r.Reason)
	}
	hypoNoNode := map[string]any{
		"hypothetical": true,
		"pod_ref":      map[string]any{"kind": "Pod", "namespace": "app", "name": "hypo"},
		"pod_spec":     map[string]any{"hostNetwork": false},
	}
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node)}, map[string]any{
		"execution": hypoNoNode, "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.Unknown || r.Reason != "execution_node_not_observed" {
		t.Fatalf("hypothetical missing node: got %s (%s), want U (execution_node_not_observed)", r.Value.Letter(), r.Reason)
	}

	// 8. Egress NetworkPolicy blocking 169.254.169.254/32 where only the VPC CNI's
	// PolicyEndpoint API is served -> UNKNOWN: the VPC CNI serves it with its
	// NetworkPolicy enforcement off (the default)
	npBlockIMDS := &observation.Resource{
		Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "app", Name: "block-imds", UID: "np-1"},
		Properties: map[string]any{
			"spec": map[string]any{
				"podSelector": map[string]any{},
				"policyTypes": []any{"Egress"},
				"egress": []any{map[string]any{
					"to": []any{map[string]any{
						"ipBlock": map[string]any{
							"cidr":   "0.0.0.0/0",
							"except": []any{"169.254.169.254/32"},
						},
					}},
				}},
			},
		},
	}
	eksNetPolCRD := &observation.Resource{
		Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition", Name: "policyendpoints.networking.k8s.aws", UID: "crd-eks-np"},
		Properties: map[string]any{
			"spec": map[string]any{
				"group":    "networking.k8s.aws",
				"names":    map[string]any{"kind": "PolicyEndpoint"},
				"versions": []any{map[string]any{"name": "v1alpha1", "served": true}},
			},
		},
	}
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node, npBlockIMDS, eksNetPolCRD)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.Unknown {
		t.Fatalf("Egress NetworkPolicy blocking IMDS with only the VPC CNI PolicyEndpoint API: got %s (%s), want U", r.Value.Letter(), r.Reason)
	}

	// 8b. the same policy does not filter a privileged container sharing the
	// host PID namespace, which can enter the host network namespace ->
	// UNKNOWN, as at hop limit 1 (enforcement evidenced by a Cilium CRD)
	ciliumCRD := &observation.Resource{
		Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition", Name: "ciliumnetworkpolicies.cilium.io", UID: "crd-cilium"},
		Properties: map[string]any{
			"spec": map[string]any{
				"group":    "cilium.io",
				"names":    map[string]any{"kind": "CiliumNetworkPolicy"},
				"versions": []any{map[string]any{"name": "v2", "served": true}},
			},
		},
	}
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node, npBlockIMDS, ciliumCRD)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.False {
		t.Fatalf("Egress NetworkPolicy blocking IMDS with Cilium: got %s (%s), want F", r.Value.Letter(), r.Reason)
	}
	r = cloudIMDSReachable(testEnv{imdsTestContext(pPID, node, npBlockIMDS, ciliumCRD)}, map[string]any{
		"execution": execOf(pPID), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.Unknown || r.Reason != "ec2_imds_host_network_entry_possible" {
		t.Fatalf("privileged hostPID pod behind an egress policy: got %s (%s), want U", r.Value.Letter(), r.Reason)
	}

	// 9. Egress NetworkPolicy blocking IMDS WITHOUT observed NetworkPolicy enforcement -> UNKNOWN
	r = cloudIMDSReachable(testEnv{imdsTestContext(p, node, npBlockIMDS)}, map[string]any{
		"execution": execOf(p), "target": mkTarget("enabled", "optional", int64(2)),
	})
	if r.Value != evaluate.Unknown {
		t.Fatalf("Egress NetworkPolicy blocking IMDS without enforcement evidence: got %s (%s), want U", r.Value.Letter(), r.Reason)
	}
}
