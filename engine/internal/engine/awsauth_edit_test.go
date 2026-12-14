package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// awsAuthSupplement: an EKS cluster of the given authentication mode.
func awsAuthSupplement(mode string) *observation.AWSSupplement {
	return &observation.AWSSupplement{
		AccountID:   "123456789012",
		ClusterName: "shop-eks",
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries: {Status: observation.AWSStatusComplete},
		},
		Cluster: &observation.AWSClusterInfo{Name: "shop-eks", ARN: "arn:aws:eks:us-east-1:123456789012:cluster/shop-eks",
			AuthenticationMode: mode},
	}
}

// kubeSystemConfigMapGrant: a Role in kube-system on configmaps (limited to
// names when given) bound to app/attacker-sa.
func kubeSystemConfigMapGrant(name string, verbs, names []string) []any {
	rule := map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": anyList(verbs)}
	if len(names) > 0 {
		rule["resourceNames"] = anyList(names)
	}
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "kube-system", name, map[string]any{"rules": []any{rule}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "kube-system", name, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "attacker-sa"}},
	}, nil)
	return []any{role, rb}
}

func anyList(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// awsAuthCluster: the EKS test cluster with kube-system, the ConfigMap
// collection complete and, when present, kube-system/aws-auth mapping the
// node role.
func awsAuthCluster(t *testing.T, sup *observation.AWSSupplement, present bool, extra ...any) *observation.Context {
	t.Helper()
	objs := []any{synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})}
	var cm map[string]any
	if present {
		cm = synObj("v1", "ConfigMap", "kube-system", "aws-auth", map[string]any{}, nil)
		objs = append(objs, cm)
	}
	oc := eksStage4Cluster(t, sup, append(objs, extra...)...)
	oc.Snapshot.Collections["K8S::ConfigMap"] = &observation.Collection{Key: "K8S::ConfigMap", Status: observation.CollectionComplete}
	if cm != nil {
		if r := oc.Snapshot.ByUID[cm["uid"].(string)]; r != nil {
			r.Supplement = &observation.SupplementItem{Fields: map[string]any{"scenarioCapturedAwsAuth": map[string]any{
				"state": "PRESENT",
				"value": map[string]any{"profile": "eks-aws-auth/v1", "map_roles": []any{map[string]any{
					"rolearn":  "arn:aws:iam::123456789012:role/eks-node-role",
					"username": "system:node:{{EC2PrivateDNSName}}",
					"groups":   []any{"system:bootstrappers", "system:nodes"},
				}}},
			}}}
		}
	}
	return oc
}

// runPathModels runs one path under the given model selection.
func runPathModels(t *testing.T, oc *observation.Context, def, path, models string) *PathRun {
	t.Helper()
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sp := filepath.Join(t.TempDir(), "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:`+def+`","path_id":"`+path+`"}]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	ms, err := ResolveModels(models, plan)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: ms, Started: time.Now(), ModelPlan: plan, RetainAll: true, MaxCandidates: 256})
	if err != nil {
		t.Fatal(err)
	}
	return r.Definitions[0].Paths[0]
}

func modelLetters(pr *PathRun) string {
	out := ""
	for _, m := range pr.Models {
		out += m.Result.Value.Letter()
	}
	return out
}

// TestKubeSeek075AwsAuthEdit: whoever may rewrite (update or patch) or,
// when it is absent, create kube-system/aws-auth maps an IAM role of their
// own AWS account to system:masters and becomes cluster administrator, in
// the authentication modes that read the ConfigMap.
func TestKubeSeek075AwsAuthEdit(t *testing.T) {
	update := kubeSystemConfigMapGrant("edit-aws-auth", []string{"update"}, []string{"aws-auth"})
	patch := kubeSystemConfigMapGrant("patch-aws-auth", []string{"patch"}, []string{"aws-auth"})
	create := kubeSystemConfigMapGrant("create-cms", []string{"create"}, nil)
	getOnly := kubeSystemConfigMapGrant("read-aws-auth", []string{"get"}, []string{"aws-auth"})
	otherName := kubeSystemConfigMapGrant("edit-other", []string{"update", "patch"}, []string{"coredns"})

	want := func(pr *PathRun, letters, what string) {
		t.Helper()
		if got := modelLetters(pr); got != letters {
			t.Fatalf("%s: models %s, want %s (%v)", what, got, letters, stepOutcomes(pr))
		}
	}

	// update in API_AND_CONFIG_MAP: T in every model, without an assumption
	pr := runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), true, update...), "KubeSeek-075", "p001", "NONE")
	want(pr, "T", "p001 update, API_AND_CONFIG_MAP")
	if len(pr.Result.Assumptions) != 0 {
		t.Fatalf("p001 decided mode carries assumptions %v", pr.Result.Assumptions)
	}
	assertAwsAuthProjection(t, pr, "ConfigMap")
	assertRBACFixPoint(t, pr)

	// patch alone is enough, in CONFIG_MAP
	want(runPathModels(t, awsAuthCluster(t, awsAuthSupplement("CONFIG_MAP"), true, patch...), "KubeSeek-075", "p001", "NONE"),
		"T", "p001 patch, CONFIG_MAP")

	// mode API ignores aws-auth
	want(runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API"), true, update...), "KubeSeek-075", "p001", "NONE"),
		"F", "p001 update, API")

	// reading it, or editing another ConfigMap, is not enough
	want(runPathModels(t, awsAuthCluster(t, awsAuthSupplement("CONFIG_MAP"), true, getOnly...), "KubeSeek-075", "p001", "NONE"),
		"F", "p001 get only")
	want(runPathModels(t, awsAuthCluster(t, awsAuthSupplement("CONFIG_MAP"), true, otherName...), "KubeSeek-075", "p001", "NONE"),
		"F", "p001 other ConfigMap name")

	// mode not collected: UNKNOWN in the deterministic model, T under the
	// named assumption in the approved models
	pr = runPathModels(t, awsAuthCluster(t, nil, true, update...), "KubeSeek-075", "p001", "NONE")
	want(pr, "U", "p001 mode unknown, NONE")
	pr = runPathAll(t, awsAuthCluster(t, nil, true, update...), "KubeSeek-075", "p001")
	for _, m := range pr.Models {
		if m.Result.Value != evaluate.True || !hasString(m.Result.Assumptions, operators.EKSAwsAuthHonored) {
			t.Fatalf("p001 mode unknown, %s: %s assumptions %v (%v)", m.Profile.Kind, m.Result.Value.Letter(), m.Result.Assumptions, stepOutcomes(pr))
		}
	}

	// create when the ConfigMap is observed absent
	pr = runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), false, create...), "KubeSeek-075", "p002", "NONE")
	want(pr, "T", "p002 create, absent")
	assertAwsAuthProjection(t, pr, "Namespace")
	// it exists: nothing to create
	pr = runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), true, create...), "KubeSeek-075", "p002", "NONE")
	if pr.Result.Value == evaluate.True {
		t.Fatalf("p002 with aws-auth present: T (%v)", stepOutcomes(pr))
	}
	// absent but no edit target: p001 is not T
	pr = runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), false, update...), "KubeSeek-075", "p001", "NONE")
	if pr.Result.Value == evaluate.True {
		t.Fatalf("p001 with aws-auth absent: T (%v)", stepOutcomes(pr))
	}
	// ConfigMap collection incomplete: the absence is not known
	oc := awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), false, create...)
	oc.Snapshot.Collections["K8S::ConfigMap"] = &observation.Collection{Key: "K8S::ConfigMap", Status: observation.CollectionPartialSelector}
	if pr := runPathModels(t, oc, "KubeSeek-075", "p002", "NONE"); pr.Result.Value == evaluate.False {
		t.Fatalf("p002 with ConfigMaps partly collected: F (%v)", stepOutcomes(pr))
	}
}

// TestKubeSeek075AwsAuthRecreate: delete on aws-auth and create on
// ConfigMaps in kube-system are enough without update or patch: delete it,
// then create it again with the attacker's row (p003).
func TestKubeSeek075AwsAuthRecreate(t *testing.T) {
	del := kubeSystemConfigMapGrant("delete-aws-auth", []string{"delete"}, []string{"aws-auth"})
	create := kubeSystemConfigMapGrant("create-cms", []string{"create"}, nil)
	both := append(append([]any{}, del...), create...)

	pr := runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), true, both...), "KubeSeek-075", "p003", "NONE")
	if got := modelLetters(pr); got != "T" {
		t.Fatalf("p003 delete+create: models %s, want T (%v)", got, stepOutcomes(pr))
	}
	assertAwsAuthProjection(t, pr, "ConfigMap")
	assertRBACFixPoint(t, pr)
	// p001 (update or patch) is not open to this actor
	if pr := runPathModels(t, awsAuthCluster(t, awsAuthSupplement("API_AND_CONFIG_MAP"), true, both...), "KubeSeek-075", "p001", "NONE"); pr.Result.Value != evaluate.False {
		t.Fatalf("p001 with delete+create: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	for _, c := range []struct {
		why     string
		mode    string
		present bool
		grants  []any
	}{
		{"delete only", "API_AND_CONFIG_MAP", true, del},
		{"create only", "API_AND_CONFIG_MAP", true, create},
		{"mode API", "API", true, both},
		{"aws-auth absent (p002 applies)", "API_AND_CONFIG_MAP", false, both},
	} {
		pr := runPathModels(t, awsAuthCluster(t, awsAuthSupplement(c.mode), c.present, c.grants...), "KubeSeek-075", "p003", "NONE")
		if pr.Result.Value != evaluate.False {
			t.Errorf("p003 %s: got %s (%v)", c.why, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}
}

func hasString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// assertAwsAuthProjection: the witnesses project to an administrative
// identity connection ending on the given kind (the edited ConfigMap, or
// kube-system when it is created).
func assertAwsAuthProjection(t *testing.T, pr *PathRun, wantKind string) {
	t.Helper()
	n := 0
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			steps := make([][2]string, len(c.Steps))
			for i, st := range c.Steps {
				steps[i] = [2]string{st.Step, st.Action}
			}
			for _, p := range connection.Project(connection.Witness{EffectKey: "ADMIN_API_IDENTITY", Choices: c.Choices, Steps: steps}) {
				if p.Status != connection.Verifiable {
					t.Fatalf("unverifiable projection: %+v", p)
				}
				if tgt, _ := p.Object["target"].(map[string]any); tgt["kind"] != wantKind {
					t.Fatalf("projection target %v, want kind %s", tgt, wantKind)
				}
				n++
			}
		}
	}
	if n == 0 {
		t.Fatal("no projected connection")
	}
}

// assertRBACFixPoint: the ConfigMap permission is the path's fix point.
func assertRBACFixPoint(t *testing.T, pr *PathRun) {
	t.Helper()
	if pr.Fixes == nil {
		t.Fatal("no fix plan")
	}
	for _, p := range pr.Fixes.Points {
		for _, a := range p.Alternatives {
			if a.Kind == "RBAC_GRANT" {
				return
			}
		}
	}
	t.Fatalf("no RBAC_GRANT fix point in %+v", pr.Fixes.Points)
}
