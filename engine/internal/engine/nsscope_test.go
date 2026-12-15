package engine

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/metamorph"
)

// scopedContext is oc as a reader allowed only in the namespaces keep
// accepts would collect it (metamorph.ScopeNamespaces).
func scopedContext(t *testing.T, oc *observation.Context, keep func(string) bool) (*observation.Context, []string) {
	t.Helper()
	if oc.Supplement != nil || oc.AWSSupplement != nil {
		t.Fatal("scopedContext takes a snapshot-only fixture")
	}
	d := &metamorph.Docs{Snapshot: wire.Clone(oc.Snapshot.Doc).(map[string]any)}
	dropped, err := metamorph.ScopeNamespaces(d, keep)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(d.Snapshot)
	if err != nil {
		t.Fatalf("scoped snapshot: %v", err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}, dropped
}

// scopeVerdicts are the definition, path and model results of a run of
// every default path.
func scopeVerdicts(t *testing.T, oc *observation.Context) (map[string]string, string) {
	t.Helper()
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	// witnesses only (no RetainAll: every trace of a scoped run is many
	// times the full run's); the guard keeps one test process small, and a
	// path it stops is U, which the relation allows
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, ModelPlan: plan, MaxCandidates: 256,
		Started: time.Now(), Workers: 4, MemoryGuard: 1200 << 20})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range r.Definitions {
		ref := d.Selected.Definition.Ref
		out[ref] = d.Result.Value.Letter()
		for _, p := range d.Paths {
			out[ref+"/"+p.Decl.ID] = p.Result.Value.Letter()
			for _, m := range p.Models {
				out[ref+"/"+p.Decl.ID+"|"+m.Profile.ID] = m.Result.Value.Letter()
			}
		}
	}
	return out, strings.Join(runSignature(r), "\n")
}

// A reader that may list namespaced kinds only in some namespaces sees a
// part of the cluster. What it decides must hold for the whole cluster: a T
// stays T and an F stays F on the full input, so every result of the
// scoped input is the full input's or U, and nothing it reports names an
// object it did not read. KUBESEEK_NSSCOPE_ALL=1 also leaves out one
// namespace at a time (about 17 minutes; 2026-12-15: 11 variants, no
// decision changed, 9749 results moved to U).
func TestNamespaceScopeOnlyMovesToUnknown(t *testing.T) {
	if testing.Short() {
		t.Skip("all default paths on several scoped variants")
	}
	clusters := map[string]func() *observation.Context{
		"privileged": func() *observation.Context { return privilegedCluster(t, nil) },
		"cleanup":    func() *observation.Context { return cleanupCluster(t, true) },
		"role edit": func() *observation.Context {
			return roleEditCluster(t, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
				rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"))
		},
	}
	names := make([]string, 0, len(clusters))
	for n := range clusters {
		names = append(names, n)
	}
	sort.Strings(names)
	moved := 0
	for _, cn := range names {
		oc := clusters[cn]()
		start := time.Now()
		base, _ := scopeVerdicts(t, oc)
		if os.Getenv("KUBESEEK_NSSCOPE_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "%s: base %v\n", cn, time.Since(start))
		}
		namespaces := map[string]bool{}
		for _, r := range oc.Snapshot.Resources {
			if r.Ref.Namespace != "" {
				namespaces[r.Ref.Namespace] = true
			}
		}
		// a scoped run explores far more than the full one (an incomplete
		// source never ends a branch as empty: 40 s to 4 min per variant
		// here, against under 1 s), so one namespace at a time only on request
		variants := map[string]func(string) bool{"no namespace": func(string) bool { return false }}
		if os.Getenv("KUBESEEK_NSSCOPE_ALL") != "" {
			for ns := range namespaces {
				variants["without "+ns] = func(n string) bool { return n != ns }
			}
		}
		for vn, keep := range variants {
			name := cn + "/" + vn
			soc, dropped := scopedContext(t, oc, keep)
			start := time.Now()
			got, sig := scopeVerdicts(t, soc)
			if os.Getenv("KUBESEEK_NSSCOPE_TRACE") != "" {
				fmt.Fprintf(os.Stderr, "%s: %d dropped, %v\n", name, len(dropped), time.Since(start))
			}
			for k, b := range base {
				g, ok := got[k]
				switch {
				case !ok:
					t.Errorf("%s: %s missing", name, k)
				case g == b:
				case g == "U":
					moved++
				default:
					t.Errorf("%s: %s is %s on the full input, %s when scoped", name, k, b, g)
				}
			}
			for _, uid := range dropped {
				if strings.Contains(sig, uid) {
					t.Errorf("%s: the run names %s, an object not read", name, uid)
				}
			}
		}
		t.Logf("%s: %d namespaces, %d variants", cn, len(namespaces), len(variants))
	}
	t.Logf("results moved to U: %d", moved)
	if moved == 0 {
		t.Error("no variant took a decision away: the fixtures do not exercise the scope")
	}
}
