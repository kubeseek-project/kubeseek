package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// webhookCreateCluster: the webhookCluster foothold and victim workload
// without any observed webhook configuration; with createRBAC the foothold's
// ServiceAccount may create MutatingWebhookConfigurations. A tokenless Pod
// gives a foothold that holds only its network position.
func webhookCreateCluster(t *testing.T, createRBAC bool) *observation.Context {
	oc := webhookCluster(t, false, false, nil)
	var rows []any
	for _, r := range oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any) {
		if r.(map[string]any)["kind"] != "MutatingWebhookConfiguration" {
			rows = append(rows, r)
		}
	}
	bare := synPod("lab", "bare-pod", "n1", "builder", "10.244.1.41")
	bareSpec := bare["properties"].(map[string]any)["spec"].(map[string]any)
	bareSpec["automountServiceAccountToken"] = false
	bareSpec["volumes"] = []any{}
	delete(bareSpec["containers"].([]any)[0].(map[string]any), "volumeMounts")
	rows = append(rows, bare)
	if createRBAC {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "webhook-create", map[string]any{"rules": []any{
				map[string]any{"apiGroups": []any{"admissionregistration.k8s.io"}, "resources": []any{"mutatingwebhookconfigurations"},
					"verbs": []any{"create"}}}}, nil),
			synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "webhook-create", map[string]any{
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "webhook-create"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "lab"}}}, nil))
	}
	return synSnapshot(t, webhookKinds, rows...)
}

// KubeSeek-066: create a mutating webhook configuration
// that calls an attacker endpoint, then have it inject a container into a
// Pod a workload controller creates later. The create needs RBAC; the
// endpoint is bridged only by the vulnerable CONFIG_BRANCH_BACKEND_SUPPLY. A
// foothold without an API identity cannot create it (its anonymous requests
// are the anonymous foothold).
func TestKubeSeek066WebhookCreationChain(t *testing.T) {
	full := "s01=T:complete_all | s02=T:complete_all"
	pr := runPathAll(t, webhookCreateCluster(t, true), "KubeSeek-066", "p001")
	s := allSteps(pr)
	if pr.Result.Value != evaluate.True || s["general-v1"]["s01=U:attacker_webhook_backend_not_observed | s02=T:complete_all"] == 0 ||
		s["vulnerable-v1"][full] == 0 {
		t.Fatalf("create allowed: path %s, steps %v", pr.Result.Value.Letter(), s)
	}
	for _, mr := range pr.Models {
		uses := has(mr.Result.Assumptions, "CONFIG_BRANCH_BACKEND_SUPPLY")
		if uses != (mr.Profile.ID == "vulnerable-v1") {
			t.Fatalf("%s: assumptions %v", mr.Profile.ID, mr.Result.Assumptions)
		}
	}
	if o := stepOutcomes(pr); o["general-v1"]["s01:create_admission_webhook=F:no_api_identity_held"] == 0 {
		t.Fatalf("tokenless foothold: %v", o)
	}
	pr = runPathAll(t, webhookCreateCluster(t, false), "KubeSeek-066", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.False || o["vulnerable-v1"]["s01:create_admission_webhook=F:request_rbac_denied"] == 0 {
		t.Fatalf("create denied: path %s, %v", pr.Result.Value.Letter(), o)
	}
}
