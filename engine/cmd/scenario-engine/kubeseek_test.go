package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/selfmark"
)

// digest shows only the points of the greedy cut; a stored report written
// before cut_order existed shows every point.
func TestCutFixPoints(t *testing.T) {
	fp := map[string]any{"witnesses": int64(3), "points": []any{
		map[string]any{"cut_order": int64(1), "covers": int64(3)},
		map[string]any{"cut_order": nil, "covers": int64(0)},
	}}
	got := cutFixPoints(fp)
	if pts := got["points"].([]any); len(pts) != 1 || pts[0].(map[string]any)["covers"] != int64(3) || got["witnesses"] != int64(3) {
		t.Fatalf("digest points: %v", got)
	}
	if len(fp["points"].([]any)) != 2 {
		t.Fatal("the stored report was changed")
	}
	old := map[string]any{"points": []any{map[string]any{"covers": int64(3)}}}
	if pts := cutFixPoints(old)["points"].([]any); len(pts) != 1 {
		t.Fatalf("old report: %v", pts)
	}
	if cutFixPoints(nil) != nil {
		t.Fatal("no fix_points: nil")
	}
	// a stored report's integers (wire.Int) stay numbers in the digest
	stored := map[string]any{"witnesses": wire.NewInt(3), "untraced_witnesses": wire.NewInt(0), "points": []any{
		map[string]any{"cut_order": wire.NewInt(1), "covers": wire.NewInt(3)}}}
	b, _ := json.Marshal(cutFixPoints(stored))
	for _, want := range []string{`"witnesses":3`, `"untraced_witnesses":0`, `"cut_order":1`, `"covers":3`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("digest fix_points %s without %s", b, want)
		}
	}
}

// A relation's points name the digest's fix points (the greedy cut); a
// point outside the cut is counted as omitted.
func TestCutRelations(t *testing.T) {
	fp := map[string]any{"points": []any{
		map[string]any{"cut_order": wire.NewInt(1)},
		map[string]any{"cut_order": nil},
		map[string]any{"cut_order": wire.NewInt(2)},
	}}
	rel := map[string]any{"total": wire.NewInt(1), "items": []any{map[string]any{
		"points": []any{wire.NewInt(1), wire.NewInt(2)}, "points_omitted": wire.NewInt(1)}}}
	b, _ := json.Marshal(cutRelations(rel, fp))
	if want := `{"items":[{"points":[1],"points_omitted":2}],"total":1}`; string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
	if cutRelations(nil, fp) != nil {
		t.Fatal("no relations: nil")
	}
	// the stored relations are left as they are
	if pts := rel["items"].([]any)[0].(map[string]any)["points"].([]any); len(pts) != 2 {
		t.Fatalf("stored points changed: %v", pts)
	}
}

func TestShow(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMain([]string{"show", "--id", "kubeseek-014"}, &out, &errb); code != 0 {
		t.Fatalf("show: exit %d %s", code, errb.String())
	}
	var d struct {
		Format, Ref, Namespace, ID string
		Paths                      []struct {
			ID      string
			Steps   []struct{ Use, Name string }
			Default bool `json:"default_selected"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Format != "kubeseek.scenario-definition.v1" || d.ID != "KubeSeek-014" || d.Namespace != "builtin" || len(d.Paths) == 0 {
		t.Fatalf("show: %s", out.String())
	}
	for _, p := range d.Paths {
		if len(p.Steps) == 0 || p.Steps[0].Use == "" || p.Steps[0].Name == "" {
			t.Errorf("path %s: steps %v", p.ID, p.Steps)
		}
	}

	errb.Reset()
	if code := runMain([]string{"show", "--id", "KubeSeek-999"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "scenario_not_found: KubeSeek-999") {
		t.Errorf("unknown id: exit %d %q", code, errb.String())
	}

	// every path of a user definition is selected
	dir := t.TempDir()
	if code := runMain([]string{"template", "--out", filepath.Join(dir, "t.yaml")}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	out.Reset()
	if code := runMain([]string{"show", "--id", "user:KubeSeek-900:user", "--scenarios", dir}, &out, &errb); code != 0 {
		t.Fatalf("show user: %s", errb.String())
	}
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	for _, p := range d.Paths {
		if !p.Default {
			t.Errorf("user path %s not default_selected", p.ID)
		}
	}
}

func TestHTML(t *testing.T) {
	dir := t.TempDir()
	rep := filepath.Join(dir, "report.json")
	var out, errb bytes.Buffer
	if code := runMain(sampleArgs(t, "--out", rep), &out, &errb); code != 0 {
		t.Fatalf("run: %s", errb.String())
	}
	page := filepath.Join(dir, "report.html")
	for _, c := range []struct {
		extra []string
		names bool
	}{
		{nil, false},
		{[]string{"--snapshot", abs(t, "snapshot.json")}, true},
	} {
		out.Reset()
		errb.Reset()
		args := append([]string{"html", "--report", rep, "--out", page}, c.extra...)
		if code := runMain(args, &out, &errb); code != 0 {
			t.Fatalf("html %v: %s", c.extra, errb.String())
		}
		var st struct {
			Paths       int  `json:"paths"`
			ObjectNames bool `json:"object_names"`
		}
		if err := json.Unmarshal(out.Bytes(), &st); err != nil {
			t.Fatalf("html stdout %q: %v", out.String(), err)
		}
		if st.ObjectNames != c.names {
			t.Errorf("html %v: object_names %v", c.extra, st.ObjectNames)
		}
		b, err := os.ReadFile(page)
		if err != nil || !bytes.Contains(b, []byte("<html")) {
			t.Fatalf("html %v: no page (%v)", c.extra, err)
		}
	}

	// --definition keeps only the named scenarios
	out.Reset()
	if code := runMain([]string{"html", "--report", rep, "--out", page, "--definition", "KubeSeek-999"}, &out, &errb); code != 0 {
		t.Fatalf("html --definition: %s", errb.String())
	}
	if !strings.Contains(out.String(), `"paths":0`) {
		t.Errorf("html --definition of an absent scenario: %s", out.String())
	}

	if code := runMain([]string{"html", "--report", rep}, &out, &errb); code != 1 {
		t.Error("html without --out must fail")
	}
}

// TestDigestSelf: connections that start from KubeSeek's own identity are
// marked, the others are not, and the count is shown with the identity.
func TestDigestSelf(t *testing.T) {
	s := selfmark.Read(map[string]any{"collector": map[string]any{"self": map[string]any{
		"namespace": "kubeseek", "service_account": "kubeseek", "handling": "marked",
		"principals": []any{"pod-self", "sa-self"}}}})
	paths := []*digestPath{{Value: "TRUE", Connections: []digestConn{
		{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "pod-self"}},
		{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "pod-app"}, Via: []string{"sa-self"}},
		{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "pod-app"}, Via: []string{"sa-app"},
			Target: map[string]any{"kind": "Pod", "uid": "pod-self"}},
	}}}
	got := digestSelf(s, paths)
	if got["connections"] != 2 || got["namespace"] != "kubeseek" || got["handling"] != "marked" {
		t.Errorf("self %v", got)
	}
	for i, want := range []bool{true, true, false} {
		if paths[0].Connections[i].Self != want {
			t.Errorf("connection %d self %v", i, !want)
		}
	}
}

func TestDigest(t *testing.T) {
	dir := t.TempDir()
	rep := filepath.Join(dir, "report.json")
	var out, errb bytes.Buffer
	if code := runMain(sampleArgs(t, "--out", rep), &out, &errb); code != 0 {
		t.Fatalf("run: %s", errb.String())
	}
	out.Reset()
	if code := runMain([]string{"digest", "--report", rep, "--snapshot", abs(t, "snapshot.json")}, &out, &errb); code != 0 {
		t.Fatalf("digest: %s", errb.String())
	}
	var d struct {
		Format      string
		ObjectNames bool `json:"object_names"`
		Names       map[string]map[string]any
		Paths       []struct {
			Scenario, Path, Value string
			Assumptions           []map[string]any
			Connections           []map[string]any
			Reasons               []string
			Retention             map[string]any `json:"witness_retention"`
			Relations             map[string]any `json:"relations"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Format != "kubeseek.report-digest.v1" || !d.ObjectNames || len(d.Paths) == 0 {
		t.Fatalf("digest: %.400s", out.String())
	}
	for _, p := range d.Paths {
		// the sample runs without models: nothing rests on an assumption
		if len(p.Assumptions) > 0 {
			t.Errorf("%s/%s assumptions %v under --models NONE", p.Scenario, p.Path, p.Assumptions)
		}
		switch p.Value {
		case "TRUE":
			if len(p.Reasons) > 0 {
				t.Errorf("%s/%s holds with reasons", p.Scenario, p.Path)
			}
			// risk acceptance reads whether the connections stand for
			// every witness: each field as the report has it
			r := p.Retention
			for _, k := range []string{"status", "enumeration_complete", "stopped_on_witness", "untraced_witnesses", "unprojected_witnesses"} {
				if _, ok := r[k]; !ok {
					t.Errorf("%s/%s witness_retention without %s: %v", p.Scenario, p.Path, k, r)
				}
			}
			if s := r["status"]; s != "COMPLETE" && s != "PARTIAL" {
				t.Errorf("%s/%s witness_retention status %v", p.Scenario, p.Path, s)
			}
			// the stored relations pass through as the report has them
			if err := schema.Validate(schema.SchemaRelations, p.Relations); err != nil {
				t.Errorf("%s/%s relations: %v", p.Scenario, p.Path, err)
			}
		case "UNKNOWN":
			if len(p.Reasons) == 0 {
				t.Errorf("%s/%s undetermined without a reason", p.Scenario, p.Path)
			}
			if len(p.Connections) > 0 || p.Retention != nil || p.Relations != nil {
				t.Errorf("%s/%s undetermined with connections", p.Scenario, p.Path)
			}
		case "FALSE":
		default:
			t.Errorf("%s/%s: value %q", p.Scenario, p.Path, p.Value)
		}
	}
	// the shared exceptions reader takes the same fields
	ed, err := exceptions.ReadDigest(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	holds := 0
	for _, p := range ed.Paths {
		if p.Value == "TRUE" {
			holds++
			r := p.Retention
			if r == nil || r.EnumerationComplete == nil || r.StoppedOnWitness == nil || r.Untraced == nil || r.Unprojected == nil {
				t.Errorf("%s/%s: retention not read: %+v", p.Scenario, p.Path, r)
			}
		}
	}
	if holds == 0 {
		t.Fatal("the sample has no path that holds")
	}
	if code := runMain([]string{"digest"}, &out, &errb); code != 1 {
		t.Error("digest without --report must fail")
	}
}

// A path shows the assumptions its value rests on with their categories; a
// connection shows its witnesses' assumptions, and an end whose existence
// one of them supplies is marked on a copy (the projection is not changed).
func TestDigestAssumptions(t *testing.T) {
	plan := &engine.ModelPlan{Doc: map[string]any{
		"core_defaults": map[string]any{"HOST_FILE_EXISTS": map[string]any{"category": "VULNERABLE"},
			"HOST_FILE_ACCESS": map[string]any{"category": "VULNERABLE"}},
		"scope_gates": map[string]any{"API_NETWORK_SCOPE": map[string]any{"category": "GENERAL"}},
	}}
	set := map[string]any{"HOST_FILE_EXISTS": true, "API_NETWORK_SCOPE": true, "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER": true}
	got := pathAssumptions(map[string]any{"assumptions": set, "result": map[string]any{"value": true}}, plan)
	want := []digestAssumption{{"API_NETWORK_SCOPE", "GENERAL"},
		{"ATTACKER_CONTROLLED_EXTERNAL_RECEIVER", "ATTACKER"}, {"HOST_FILE_EXISTS", "VULNERABLE"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("path assumptions %v, want %v", got, want)
	}
	if a := pathAssumptions(map[string]any{"assumptions": set, "result": map[string]any{"value": false}}, plan); len(a) != 3 {
		t.Errorf("a path that does not hold under assumptions: %v", a)
	}
	if a := pathAssumptions(map[string]any{"assumptions": set, "result": map[string]any{"value": nil}}, plan); a != nil {
		t.Errorf("undetermined path: %v", a)
	}
	if a := pathAssumptions(map[string]any{"assumptions": map[string]any{}, "result": map[string]any{"value": true}}, plan); a != nil {
		t.Errorf("no assumptions: %v", a)
	}

	file := map[string]any{"kind": "HostFile", "node_uid": "n1"}
	pod := map[string]any{"kind": "PodContainer", "uid": "p1", "container": "c"}
	recv := map[string]any{"kind": "Receiver", "generation_role": "external-raw-byte-receiver", "name": "attacker-receiver"}
	pp := map[string]any{"models": map[string]any{
		"general-v1": map[string]any{"objects": map[string]any{
			"c1": map[string]any{"effect": "HOST_FILE_READ", "source": pod, "target": file},
			"c2": map[string]any{"effect": "SECRET_READ", "source": pod, "target": map[string]any{"kind": "Secret", "uid": "s1"}},
		}},
		"vulnerable-v1": map[string]any{
			"objects":      map[string]any{"c1": map[string]any{"effect": "HOST_FILE_READ", "source": pod, "target": file}},
			"unverifiable": []any{map[string]any{"object": map[string]any{"effect": "DATA_EXFILTRATION", "source": pod, "target": recv}}},
		},
	}}
	used := map[string][]string{
		"c1":                    {"HOST_FILE_EXISTS", "HOST_FILE_ACCESS", "API_NETWORK_SCOPE"},
		"vulnerable-v1/~000000": {"EXTERNAL_NETWORK_FILTER", "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"},
	}
	conns, _ := digestConnections(pp, used)
	if len(conns) != 3 {
		t.Fatalf("connections %+v", conns)
	}
	byEffect := map[string]digestConn{}
	for _, c := range conns {
		byEffect[c.Effect] = c
	}
	c1 := byEffect["HOST_FILE_READ"]
	if strings.Join(c1.Assumptions, ",") != "API_NETWORK_SCOPE,HOST_FILE_ACCESS,HOST_FILE_EXISTS" ||
		c1.Target["assumed"] != "HOST_FILE_EXISTS" || c1.Source["assumed"] != nil {
		t.Errorf("host file connection %+v", c1)
	}
	if _, ok := file["assumed"]; ok {
		t.Error("the projected object was changed")
	}
	if c := byEffect["SECRET_READ"]; c.Assumptions != nil || c.Target["assumed"] != nil {
		t.Errorf("observed connection %+v", c)
	}
	if c := byEffect["DATA_EXFILTRATION"]; c.Target["assumed"] != "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER" || len(c.Assumptions) != 2 {
		t.Errorf("receiver connection %+v", c)
	}
	b, _ := json.Marshal(byEffect["SECRET_READ"])
	if strings.Contains(string(b), "assumptions") {
		t.Errorf("empty assumptions shown: %s", b)
	}
}

// projectWithUses gathers, per connection, the assumptions every witness
// that projects to it used (over models); the projection itself carries
// none of them.
func TestProjectUses(t *testing.T) {
	ref := func(kind, uid string) map[string]any {
		return map[string]any{"kind": kind, "name": "n-" + uid, "namespace": "ns", "uid": uid}
	}
	witness := func(model string, uses ...string) map[string]any {
		au := []any{}
		for _, u := range uses {
			au = append(au, map[string]any{"assumption": u, "kind": "APPROVED_MODEL_ASSUMPTION"})
		}
		steps := []any{}
		for _, s := range [][2]string{{"s01", "create_pod_with_sa"}, {"s02", "read_provided_token"},
			{"s03", "use_token_for_api"}, {"s04", "read_secret"}} {
			steps = append(steps, map[string]any{"step": s[0], "action": s[1]})
		}
		return map[string]any{"relationship_id": "r", "assumption_uses": au,
			"model_profile": map[string]any{"id": model},
			"trace":         map[string]any{"steps": steps},
			"choices": map[string]any{
				"entry": map[string]any{"operator": map[string]any{"username": "system:serviceaccount:ns:op",
					"resource_ref": ref("ServiceAccount", "sa-op")}, "source": map[string]any{"kind": "EXTERNAL"}},
				"s01.proposal": map[string]any{"workload_kind": "Pod", "serviceaccount_ref": ref("ServiceAccount", "sa-reader")},
				"s01.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
				"s02.target":   map[string]any{"subject_ref": ref("ServiceAccount", "sa-reader")},
				"s04.target":   map[string]any{"resource_ref": ref("Secret", "sec-1")},
			}}
	}
	cands := func() []any {
		return []any{
			witness("general-v1", "API_NETWORK_SCOPE"),
			witness("vulnerable-v1", "HOST_FILE_EXISTS", "API_NETWORK_SCOPE"),
			witness("vulnerable-v1"),
		}
	}
	// KubeSeek-901 has no effect key: its witnesses stay unverifiable
	rep := map[string]any{"results": []any{
		map[string]any{"id": "KubeSeek-900", "definition_ref": "d900", "paths": []any{map[string]any{"id": "p001", "candidates": cands()}}},
		map[string]any{"id": "KubeSeek-901", "paths": []any{map[string]any{"id": "p001", "candidates": cands()}}},
	}}
	cat := &catalog.Catalog{ByRef: map[string]*catalog.Definition{
		"d900": {Doc: map[string]any{"goal": map[string]any{"effect_key": "SECRET_READ"}}}}}
	proj, uses := projectWithUses(rep, cat)
	un := uses["KubeSeek-901/p001"]
	if strings.Join(un["vulnerable-v1/~000000"], ",") != "HOST_FILE_EXISTS,API_NETWORK_SCOPE" ||
		strings.Join(un["general-v1/~000000"], ",") != "API_NETWORK_SCOPE" || un["vulnerable-v1/~000001"] != nil {
		t.Errorf("unverifiable uses %v", un)
	}
	pp, _ := proj["paths"].(map[string]any)["KubeSeek-900/p001"].(map[string]any)
	if pp == nil {
		t.Fatalf("no projection: %v", proj)
	}
	ids := pp["models"].(map[string]any)["general-v1"].(map[string]any)["connection_ids"].([]any)
	if len(ids) != 1 {
		t.Fatalf("connection ids %v: %v", ids, pp)
	}
	got := uses["KubeSeek-900/p001"][ids[0].(string)]
	if strings.Join(got, ",") != "API_NETWORK_SCOPE,HOST_FILE_EXISTS" {
		t.Errorf("uses %v", got)
	}
	b, _ := json.Marshal(proj)
	if strings.Contains(string(b), "API_NETWORK_SCOPE") {
		t.Error("the projection carries assumptions")
	}
}
