package engine

import "testing"

// KubeSeek-036 CONFIG: a foothold that holds only its network position (a Pod
// without a ServiceAccount token) sends no authenticated request, so it
// cannot patch the webhook configuration — F, as discovery's API query. Its
// anonymous requests are the separate anonymous foothold.
func TestWebhookControlNeedsAPIIdentity(t *testing.T) {
	oc := webhookCluster(t, false, true, nil)
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	bare := synPod("lab", "bare-pod", "n1", "builder", "10.244.1.41")
	spec := bare["properties"].(map[string]any)["spec"].(map[string]any)
	spec["automountServiceAccountToken"] = false
	spec["volumes"] = []any{}
	delete(spec["containers"].([]any)[0].(map[string]any), "volumeMounts")
	rows = append(rows, bare)
	pr := runBuiltin(t, synSnapshot(t, webhookKinds, rows...), "KubeSeek-036", "p001")
	o := stepOutcomes(pr)
	if o["general-v1"]["s01:control_webhook=F:no_api_identity_held"] == 0 {
		t.Fatalf("tokenless foothold: %v", o)
	}
	for m, keys := range o {
		for k := range keys {
			if k == "s01:control_webhook=U:subject_argument_invalid" {
				t.Fatalf("%s: %s", m, k)
			}
		}
	}
}
