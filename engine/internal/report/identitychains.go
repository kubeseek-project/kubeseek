package report

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

// chainsWire renders the run's identity chains (identity-chain-design.md 9,
// contracts/report/identity-chains-v1.json).
func chainsWire(g *engine.ChainGraph) map[string]any {
	reasons := []any{}
	for _, r := range g.Reasons {
		reasons = append(reasons, r)
	}
	states := []any{}
	for _, s := range g.States {
		var uid any
		if s.UID != "" {
			uid = s.UID
		}
		w := map[string]any{"id": s.ID, "kind": s.Kind, "label": s.Label, "uid": uid}
		if s.Kind == engine.StatePod && s.Node != "" {
			w["node"] = s.Node
		}
		if s.Grant != nil {
			w["grant"] = grantWire(s.Grant)
		}
		states = append(states, w)
	}
	edges := []any{}
	for _, e := range g.Edges {
		via := map[string]any{"kind": e.Via.Kind}
		if e.Via.Grant != nil {
			via["grant"] = grantWire(e.Via.Grant)
		}
		if e.Via.Kind == engine.ViaRelation {
			var target any
			if e.Via.RelTarget != "" {
				target = e.Via.RelTarget
			}
			via["definition_ref"] = e.Via.DefinitionRef
			via["path_ids"] = anyStrings(e.Via.Paths)
			via["source_use"] = e.Via.SourceUse
			via["relation"] = map[string]any{"source": e.Via.RelSource, "target": target}
		}
		w := map[string]any{"from": g.States[e.From].ID, "to": g.States[e.To].ID, "via": via}
		if e.Models != nil {
			w["models"] = anyStrings(e.Models)
		}
		edges = append(edges, w)
	}
	reach := []any{}
	for _, r := range g.Reach {
		var depth any
		chain := []any{}
		if r.Admin {
			depth = r.AdminDepth
			for _, e := range r.AdminChain {
				chain = append(chain, e)
			}
		}
		reach = append(reach, map[string]any{
			"start": g.States[r.Start].ID, "models": anyStrings(r.Models), "admin": r.Admin, "admin_depth": depth,
			"admin_chain": chain, "reached_states": r.Reached, "chain_only_paths": anyStrings(r.ChainOnlyPaths),
			"complete": g.Complete,
		})
	}
	return map[string]any{"complete": g.Complete, "incomplete_reasons": reasons, "states": states, "edges": edges, "reach": reach}
}

// grantWire is a self grant's binding: its namespace (null cluster-wide),
// the role and whether it makes the ServiceAccount that namespace's admin.
func grantWire(g *engine.ChainGrant) map[string]any {
	var ns any
	if g.Namespace != "" {
		ns = g.Namespace
	}
	return map[string]any{"namespace": ns, "role": map[string]any{"kind": g.RoleKind, "name": g.RoleName}, "namespace_admin": g.NamespaceAdmin}
}

func anyStrings(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}
