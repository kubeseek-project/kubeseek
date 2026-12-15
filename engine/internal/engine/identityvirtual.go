package engine

import (
	"context"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Virtual identities (identity-chain-design.md 6, 18).
//
// A ServiceAccount that may bind a role to itself (operators.SelfGrants)
// becomes a new identity: itself plus that role. The grant is an edge of
// the chains: to the admin for a role with every permission cluster-wide,
// otherwise to the virtual identity. What a virtual identity reaches is
// not evaluated (re-evaluating the scenarios for each grant costs several
// main evaluations); the chains past it are reported as not followed. The
// binding must pass admission under a model for the grant to hold there.

// VirtualIdentity is one self grant and the models whose admission allows
// its binding.
type VirtualIdentity struct {
	Grant  operators.SelfGrant
	Models []string
}

// evaluateVirtual finds the run's self grants and decides their admission.
func evaluateVirtual(ctx context.Context, run *Run, selected []*catalog.SelectedDefinition, opt Options) error {
	oc := run.Context
	if oc == nil || oc.Snapshot == nil || len(opt.Models) == 0 {
		return nil
	}
	grants, ok := operators.SelfGrants(oc)
	if !ok {
		run.VirtualUnresolved = true
		return nil
	}
	var def001 *catalog.SelectedDefinition
	for _, sd := range selected {
		if sd.Definition.ID == "KubeSeek-001" && len(sd.PathIDs) > 0 {
			def001 = sd
			break
		}
	}
	for gi, g := range grants {
		if err := ctx.Err(); err != nil {
			return ErrCanceled
		}
		name := "kubeseek-self-grant-" + wire.MustDigest(map[string]any{"grant": gi, "sa": g.SANamespace + "/" + g.SAName,
			"namespace": g.Namespace, "role": g.RoleKind + "/" + g.RoleName})[:12]
		vi := &VirtualIdentity{Grant: g}
		for _, m := range opt.Models {
			switch admitted(oc, def001, m, opt, g, name) {
			case evaluate.True:
				vi.Models = append(vi.Models, m.ID)
			case evaluate.Unknown:
				run.VirtualUnresolved = true
			}
		}
		if len(vi.Models) > 0 {
			run.Virtual = append(run.Virtual, vi)
		}
	}
	return nil
}

// admitted decides whether admission allows the grant's binding under a
// model (as KubeSeek-001's admission check does); unknown without 001
// among the selected definitions.
func admitted(oc *observation.Context, def *catalog.SelectedDefinition, m ModelProfile, opt Options, g operators.SelfGrant, name string) evaluate.Value {
	if def == nil {
		return evaluate.Unknown
	}
	decl, _ := def.Definition.Path(def.PathIDs[0])
	pe := &pathEval{ctx: context.Background(), oc: oc, def: def.Definition, path: decl, model: m, opt: opt}
	r := operators.Call(pe, "admission.allowed", map[string]any{"request": g.Request(name), "actor": g.Actor(), "state": facts.Observed(oc)})
	if r == nil {
		return evaluate.Unknown
	}
	return r.Value
}
