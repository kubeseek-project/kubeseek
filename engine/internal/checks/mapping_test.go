package checks

import (
	"errors"
	"strings"
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

func TestBuiltinMappings(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	// the ISMS-P criteria table has 16 + 64 + 21 items
	m := cat.mappings["isms-p"]
	if m == nil || len(m.Controls) != 101 {
		t.Fatalf("isms-p: %v", m)
	}
	for _, ctl := range m.Controls {
		if ctl.Title.Ko == "" {
			t.Errorf("isms-p %s has no Korean name", ctl.ID)
		}
	}
}

func TestMappingRejects(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := contract.CheckMappings()
	if err != nil {
		t.Fatal(err)
	}
	base := string(raw["isms-p"])
	for name, tc := range map[string]struct {
		id, edit, to, want string
	}{
		"wrong file":     {"other", "", "", "holds framework isms-p"},
		"unknown check":  {"isms-p", "checks: [image.unpinned-tag]", "checks: [image.nothing]", "not a check id"},
		"control twice":  {"isms-p", `id: "1.1.2"`, `id: "1.1.1"`, "listed twice"},
		"unknown field":  {"isms-p", "version:", "extra: 1\nversion:", "schema"},
		"no title":       {"isms-p", `title: {ko: "경영진의 참여", en: ""}`, `title: {ko: "", en: ""}`, "schema"},
		"repeated check": {"isms-p", "checks: [image.unpinned-tag]", "checks: [image.unpinned-tag, image.unpinned-tag]", "schema"},
	} {
		t.Run(name, func(t *testing.T) {
			edited := base
			if tc.edit != "" {
				edited = strings.Replace(base, tc.edit, tc.to, 1)
				if edited == base {
					t.Fatal("the edit changed nothing")
				}
			}
			_, err := ParseMapping(tc.id, []byte(edited), cat)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFrameworks(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(Input{Ctx: unitsCtx(t), Catalog: cat, EngineVersion: "test", Frameworks: []string{"isms-p", "isms-p"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(r); err != nil {
		t.Fatal(err)
	}
	if len(r.Frameworks) != 1 {
		t.Fatalf("%d frameworks", len(r.Frameworks))
	}
	f := r.Frameworks[0]
	if f.MappingSHA256 != cat.mappings["isms-p"].SHA256 || len(f.Controls) != 101 {
		t.Fatalf("framework %s %s %d", f.ID, f.MappingSHA256, len(f.Controls))
	}
	results := map[string]string{}
	for _, c := range r.Checks {
		results[c.ID] = c.Result
	}
	for _, ctl := range f.Controls {
		var rs []string
		for _, id := range ctl.Checks {
			rs = append(rs, results[id])
		}
		if want := ch.ControlResult(rs); ctl.Result != want {
			t.Errorf("control %s: %s, want %s", ctl.ID, ctl.Result, want)
		}
		if ctl.ID == "1.1.1" && ctl.Result != ch.NotAssessed {
			t.Errorf("a control without checks is %s", ctl.Result)
		}
	}
	// the privileged Deployment fails the check, so the control fails
	for _, ctl := range f.Controls {
		if ctl.ID == "2.6.2" && ctl.Result != ch.Fail {
			t.Errorf("2.6.2: %s", ctl.Result)
		}
	}
	for _, c := range r.Checks {
		if c.ID == "sa.default-account" && strings.Join(c.Mappings["isms-p"], ",") != "2.5.1,2.5.2" {
			t.Errorf("sa.default-account mappings %v", c.Mappings)
		}
	}

	var fe *FrameworkError
	if _, err := Evaluate(Input{Ctx: unitsCtx(t), Catalog: cat, Frameworks: []string{"nowhere"}}); !errors.As(err, &fe) {
		t.Errorf("unknown framework: %v", err)
	}
	if _, err := Evaluate(Input{Ctx: unitsCtx(t), Catalog: cat, Only: []string{"pod.privileged"}, Frameworks: []string{"isms-p"}}); !errors.As(err, &fe) {
		t.Errorf("--frameworks with --checks: %v", err)
	}
}
