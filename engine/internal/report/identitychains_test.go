package report

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

// identity_chains renders the chain graph within its contract: fixed rules
// carry no models, a reach row without the admin has no chain.
func TestIdentityChainsWire(t *testing.T) {
	g := &engine.ChainGraph{Complete: true,
		States: []engine.ChainState{
			{ID: "admin", Kind: engine.StateAdmin, Label: "cluster admin"},
			{ID: "noderoot:n1", Kind: engine.StateNodeRoot, Label: "NodeRoot n1", UID: "uid-n1"},
			{ID: "pod:app/web", Kind: engine.StatePod, Label: "Pod app/web", UID: "uid-web", Node: "n1"},
			{ID: "sa:app/web", Kind: engine.StateServiceAccount, Label: "ServiceAccount app/web"},
		},
		Edges: []engine.ChainGraphEdge{
			{From: 1, To: 2, Via: engine.ChainVia{Kind: engine.ViaNodeContain}},
			{From: 2, To: 1, Via: engine.ChainVia{Kind: engine.ViaRelation, DefinitionRef: "builtin:KubeSeek-064", Paths: []string{"p001", "p002"},
				SourceUse: "POSITION", RelSource: "DaemonSet app/web"}, Models: []string{"general-v1"}},
			{From: 2, To: 3, Via: engine.ChainVia{Kind: engine.ViaTokenMount}},
			{From: 3, To: 0, Via: engine.ChainVia{Kind: engine.ViaRelation, DefinitionRef: "builtin:KubeSeek-001", Paths: []string{"p001"},
				SourceUse: "IDENTITY", RelSource: "ServiceAccount app/web", RelTarget: "ClusterRole cluster-admin"}, Models: []string{"general-v1"}},
		},
		Reach: []engine.ChainReach{
			{Start: 2, Models: []string{"general-v1"}, Admin: true, AdminDepth: 1, AdminChain: []int{2, 3}, Reached: 2,
				ChainOnlyPaths: []string{"builtin:KubeSeek-001/p001"}},
			{Start: 3, Models: []string{"vulnerable-v1"}, AdminDepth: -1, Reached: 1},
		},
	}
	w := chainsWire(g)
	if err := schema.Validate(schema.SchemaIdentityChains, w); err != nil {
		t.Fatal(err)
	}
	edges := w["edges"].([]any)
	if _, has := edges[0].(map[string]any)["models"]; has {
		t.Error("a fixed rule lists models")
	}
	if rel := edges[1].(map[string]any)["via"].(map[string]any)["relation"].(map[string]any); rel["target"] != nil {
		t.Errorf("an undetermined target: %v", rel)
	}
	r := w["reach"].([]any)[1].(map[string]any)
	if r["admin_depth"] != nil || len(r["admin_chain"].([]any)) != 0 {
		t.Errorf("no admin: %v", r)
	}
	// the contract refuses models on a fixed rule
	edges[0].(map[string]any)["models"] = []any{"general-v1"}
	if err := schema.Validate(schema.SchemaIdentityChains, w); err == nil {
		t.Error("models on a fixed rule pass")
	}
	// an empty graph
	if err := schema.Validate(schema.SchemaIdentityChains, chainsWire(&engine.ChainGraph{Complete: true})); err != nil {
		t.Fatal(err)
	}
}

// A virtual identity carries its grant; a self grant names it and lists
// models.
func TestIdentityChainsWireVirtual(t *testing.T) {
	cg := &engine.ChainGrant{Namespace: "app", RoleKind: "ClusterRole", RoleName: "cluster-admin", NamespaceAdmin: true}
	g := &engine.ChainGraph{Complete: false, Reasons: []string{"self_grant_not_followed", "self_grant_unresolved"},
		States: []engine.ChainState{
			{ID: "admin", Kind: engine.StateAdmin, Label: "cluster admin"},
			{ID: "sa:app/quiet", Kind: engine.StateServiceAccount, Label: "ServiceAccount app/quiet"},
			{ID: "sa:app/web", Kind: engine.StateServiceAccount, Label: "ServiceAccount app/web"},
			{ID: "virtual:app/quiet:app:ClusterRole/cluster-admin", Kind: engine.StateVirtual, Label: "ServiceAccount app/quiet as admin of namespace app", Grant: cg},
		},
		Edges: []engine.ChainGraphEdge{
			{From: 1, To: 3, Via: engine.ChainVia{Kind: engine.ViaSelfGrant, Grant: cg}, Models: []string{"general-v1"}},
			{From: 2, To: 0, Via: engine.ChainVia{Kind: engine.ViaSelfGrant, Grant: &engine.ChainGrant{RoleKind: "ClusterRole", RoleName: "cluster-admin"}}, Models: []string{"general-v1"}},
		},
	}
	w := chainsWire(g)
	if err := schema.Validate(schema.SchemaIdentityChains, w); err != nil {
		t.Fatal(err)
	}
	st := w["states"].([]any)[3].(map[string]any)
	if gr := st["grant"].(map[string]any); gr["namespace"] != "app" || gr["namespace_admin"] != true {
		t.Errorf("grant: %v", gr)
	}
	if gr := w["edges"].([]any)[1].(map[string]any)["via"].(map[string]any)["grant"].(map[string]any); gr["namespace"] != nil {
		t.Errorf("a cluster-wide grant: %v", gr)
	}
	// a virtual identity's state without its grant, a self grant without
	// models: refused
	delete(st, "grant")
	if err := schema.Validate(schema.SchemaIdentityChains, w); err == nil {
		t.Error("a virtual identity without its grant passes")
	}
	st["grant"] = grantWire(cg)
	delete(w["edges"].([]any)[0].(map[string]any), "models")
	if err := schema.Validate(schema.SchemaIdentityChains, w); err == nil {
		t.Error("a self grant without models passes")
	}
}
