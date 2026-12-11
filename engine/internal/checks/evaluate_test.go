package checks

import (
	"errors"
	"strings"
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

func TestCatalogLoads(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Checks) != len(judges)+len(objectJudges) {
		t.Fatalf("%d checks, %d judges", len(cat.Checks), len(judges)+len(objectJudges))
	}
	l := cat.List()
	if l.Format != ListFormat || len(l.Checks) != len(cat.Checks) || strings.Join(l.Frameworks, ",") != strings.Join(cat.Frameworks(), ",") || len(l.Frameworks) == 0 {
		t.Fatalf("list %+v", l)
	}
}

func TestCatalogRejects(t *testing.T) {
	base := func() string {
		b, err := contract.CheckCatalog()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, tc := range map[string]struct {
		edit func(s string) string
		want string
	}{
		"no judge": {func(s string) string {
			return strings.Replace(s, "id: pod.privileged\n", "id: pod.privileged-x\n", 1)
		}, "no judge"},
		"bad group": {func(s string) string {
			return strings.Replace(s, "id: pod.privileged\n    aliases: []\n    group: pod-security", "id: pod.privileged\n    aliases: []\n    group: nowhere", 1)
		}, "group nowhere has no label"},
		"alias is an id": {func(s string) string {
			return strings.Replace(s, "id: pod.privileged\n    aliases: []", "id: pod.privileged\n    aliases: [pod.selinux]", 1)
		}, "already a check id"},
		"unknown field": {func(s string) string {
			return strings.Replace(s, "id: pod.privileged\n", "id: pod.privileged\n    extra: 1\n", 1)
		}, "schema"},
	} {
		t.Run(name, func(t *testing.T) {
			edited := tc.edit(base())
			if edited == base() {
				t.Fatal("the edit changed nothing")
			}
			_, err := ParseCatalog([]byte(edited))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// ctxOf builds a run input from Pod specs (by name) and a Pod collection
// status ("" for no collection record).
func ctxOf(t *testing.T, specs map[string]string, status string, posture bool, version string) *observation.Context {
	t.Helper()
	snap := &observation.Snapshot{Doc: map[string]any{}, ByUID: map[string]*observation.Resource{}, Collections: map[string]*observation.Collection{}}
	if posture {
		snap.Doc["collector"] = map[string]any{"posture_fields": PostureFieldsMarker}
	}
	for name, spec := range specs {
		p := podOf(t, podCase{name: name, spec: spec})
		p.res.Ref.Name, p.res.Ref.UID = name, "uid-"+name
		snap.Resources = append(snap.Resources, p.res)
	}
	if status != "" {
		snap.Collections[podCollection] = &observation.Collection{Key: podCollection, Status: status}
		// the workloads that would be judged from their template: none
		for _, k := range templateWorkloads {
			snap.Collections[k] = &observation.Collection{Key: k, Status: observation.CollectionComplete}
		}
	}
	ctx := &observation.Context{Snapshot: snap, SnapshotSHA: strings.Repeat("a", 64)}
	if version != "" {
		ctx.Supplement = &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{
			"kubernetes_version": map[string]any{"state": "PRESENT", "value": map[string]any{"gitVersion": version}},
		}}}
		ctx.SupplementSHA = strings.Repeat("b", 64)
	}
	return ctx
}

func run(t *testing.T, ctx *observation.Context, only ...string) *ch.Results {
	t.Helper()
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(Input{Ctx: ctx, Catalog: cat, Only: only, EngineVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEvaluate(t *testing.T) {
	good := `{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"a","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}`
	bad := `{"hostNetwork":true,"containers":[{"name":"a","securityContext":{"privileged":true}}]}`

	r := run(t, ctxOf(t, map[string]string{"good": good, "bad": bad}, observation.CollectionComplete, true, "v1.36.2"))
	if *r.PSSVersion != "v1.36" || *r.ClusterVersion != "v1.36.2" || r.SupplementSHA256 == nil {
		t.Fatalf("versions %v %v", r.PSSVersion, r.ClusterVersion)
	}
	if len(r.Checks) != len(judges)+len(objectJudges) {
		t.Fatalf("%d checks", len(r.Checks))
	}
	byID := map[string]ch.Check{}
	for _, c := range r.Checks {
		byID[c.ID] = c
	}
	if c := byID["pod.privileged"]; c.Result != ch.Fail || c.Counts != (ch.ObjectTally{Pass: 1, Fail: 1}) || c.Objects[0].Name != "bad" {
		t.Fatalf("privileged %+v", c)
	}
	if c := byID["pod.windows-hostprocess"]; c.Result != ch.Pass {
		t.Fatalf("hostprocess %+v", c)
	}

	// an incomplete Pod collection: passing checks are unknown, failing stay
	r = run(t, ctxOf(t, map[string]string{"good": good, "bad": bad}, "PARTIAL_SELECTOR", true, "v1.36.2"), "pod.privileged", "pod.windows-hostprocess")
	if r.Checks[0].ID != "pod.windows-hostprocess" || r.Checks[0].Result != ch.Unknown || *r.Checks[0].Reason != reasonTargetsIncomplete {
		t.Fatalf("incomplete pass %+v", r.Checks[0])
	}
	if r.Checks[1].Result != ch.Fail {
		t.Fatalf("incomplete fail %+v", r.Checks[1])
	}
	// no collection record at all is incomplete too
	r = run(t, ctxOf(t, map[string]string{"good": good}, "", true, ""), "pod.privileged")
	if r.Checks[0].Result != ch.Unknown || *r.Checks[0].Reason != reasonTargetsIncomplete || r.PSSVersion != nil || r.ClusterVersion != nil {
		t.Fatalf("no record %+v", r.Checks[0])
	}

	// no Pods
	r = run(t, ctxOf(t, nil, observation.CollectionComplete, true, "v1.36.2"), "pod.privileged")
	if r.Checks[0].Result != ch.NotApplicable || *r.Checks[0].Reason != reasonNoObjects {
		t.Fatalf("no pods %+v", r.Checks[0])
	}
	r = run(t, ctxOf(t, nil, "NOT_COLLECTED_BY_SCOPE", true, "v1.36.2"), "pod.privileged")
	if r.Checks[0].Result != ch.Unknown || *r.Checks[0].Reason != reasonTargetsIncomplete {
		t.Fatalf("no pods, not collected %+v", r.Checks[0])
	}

	// a version outside the PSS range
	r = run(t, ctxOf(t, map[string]string{"good": good}, observation.CollectionComplete, true, "v1.39.0"), "pod.privileged")
	if r.PSSVersion != nil || *r.ClusterVersion != "v1.39.0" {
		t.Fatalf("1.39 %v %v", r.PSSVersion, r.ClusterVersion)
	}

	// an unknown object names its reason on the check
	r = run(t, ctxOf(t, map[string]string{"old": `{"containers":[{"name":"a","ports":[{"containerPort":80}]}]}`}, observation.CollectionComplete, false, "v1.36.2"), "pod.host-ports")
	if c := r.Checks[0]; c.Result != ch.Unknown || *c.Reason != reasonNotCollected || *c.Objects[0].Reason != reasonNotCollected {
		t.Fatalf("old snapshot %+v", c)
	}
}

func TestSelectByAlias(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Select([]string{"pod.nothing"}); !errors.As(err, new(*SelectionError)) {
		t.Fatalf("unknown id: %v", err)
	}
	defs, err := cat.Select([]string{"pod.selinux", "pod.privileged", "pod.selinux"})
	if err != nil || len(defs) != 2 || defs[0].ID != "pod.privileged" {
		t.Fatalf("select %v %v", defs, err)
	}
}
