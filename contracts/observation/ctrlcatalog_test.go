package observation

import (
	"strings"
	"testing"
)

func catalogDoc(mut func(e map[string]any)) map[string]any {
	e := map[string]any{
		"id":              "x",
		"controller":      map[string]any{"image_repository": "registry:5000/org/op", "versions": []any{map[string]any{"min_inclusive": "0.10.0", "max_exclusive": "0.14.0"}}},
		"custom_resource": map[string]any{"group": "example.com", "kind": "Thing"},
		"references": []any{map[string]any{"field": "spec.secretRef", "name_field": "name", "namespace_field": "namespace",
			"target": map[string]any{"group": "", "kind": "Secret"}, "namespace_boundary_checked": false, "controller_verbs": []any{"get"}}},
		"delivery": []any{map[string]any{"branch": "SEND_TO_ADDRESS", "address_field": "spec.url"}},
		"source":   map[string]any{"kind": "ADVISORY", "reference": "GHSA-xxxx"},
	}
	if mut != nil {
		mut(e)
	}
	return map[string]any{"format": ControllerCatalogFormat, "entries": []any{e}}
}

// The catalog is an input contract: one
// invalid entry rejects the document.
func TestParseControllerCatalog(t *testing.T) {
	c, err := ParseControllerCatalog(catalogDoc(nil))
	if err != nil || len(c.Entries) != 1 || c.Entries[0].ImageRepository != "registry:5000/org/op" {
		t.Fatalf("valid catalog: %v %+v", err, c)
	}
	bad := map[string]func(e map[string]any){
		"tagged repository": func(e map[string]any) { e["controller"].(map[string]any)["image_repository"] = "org/op:1.0" },
		"no versions":       func(e map[string]any) { delete(e["controller"].(map[string]any), "versions") },
		"bad version": func(e map[string]any) {
			e["controller"].(map[string]any)["versions"] = []any{map[string]any{"equals": "latest"}}
		},
		"status reference": func(e map[string]any) {
			e["references"].([]any)[0].(map[string]any)["field"] = "status.secretRef"
		},
		"no boundary flag": func(e map[string]any) {
			delete(e["references"].([]any)[0].(map[string]any), "namespace_boundary_checked")
		},
		"bad branch": func(e map[string]any) { e["delivery"] = []any{map[string]any{"branch": "LEAK"}} },
		"bad source": func(e map[string]any) { e["source"] = map[string]any{"kind": "RUMOR", "reference": "x"} },
		"write back": func(e map[string]any) {
			e["delivery"] = []any{map[string]any{"branch": "WRITE_BACK", "location": "SECRET"}}
		},
		"unknown behavior": func(e map[string]any) { e["behavior"] = "BUG" },
		"empty external precondition": func(e map[string]any) {
			e["delivery"] = []any{map[string]any{"branch": "WRITE_BACK", "location": "CR_STATUS", "external_preconditions": []any{""}}}
		},
		"no delivery": func(e map[string]any) { delete(e, "delivery") },
	}
	for name, mut := range bad {
		if _, err := ParseControllerCatalog(catalogDoc(mut)); err == nil || !strings.Contains(err.Error(), "controller_catalog_invalid") {
			t.Errorf("%s: %v", name, err)
		}
	}
	dup := catalogDoc(nil)
	dup["entries"] = append(dup["entries"].([]any), dup["entries"].([]any)[0])
	if _, err := ParseControllerCatalog(dup); err == nil {
		t.Error("duplicate id accepted")
	}
}

// A catalog file replaces built-in entries by id in place and adds its
// other entries after them.
func TestMergeControllerCatalogs(t *testing.T) {
	cat := func(sha string, ids ...string) *ControllerCatalog {
		c := &ControllerCatalog{SHA256: sha}
		for _, id := range ids {
			c.Entries = append(c.Entries, CatalogEntry{ID: id, Kind: sha})
		}
		return c
	}
	builtin, file := cat("b", "a1", "a2"), cat("f", "x", "a2")
	if m, r := MergeControllerCatalogs(builtin, nil); m != builtin || r != nil {
		t.Fatal("built-in alone")
	}
	if m, r := MergeControllerCatalogs(nil, file); m != file || r != nil {
		t.Fatal("file alone")
	}
	if m, _ := MergeControllerCatalogs(nil, nil); m != nil {
		t.Fatal("no catalog")
	}
	m, r := MergeControllerCatalogs(builtin, file)
	got := []string{}
	for _, e := range m.Entries {
		got = append(got, e.ID+"/"+e.Kind)
	}
	if strings.Join(got, ",") != "a1/b,a2/f,x/f" || len(r) != 1 || r[0] != "a2" {
		t.Fatalf("merged %v replaced %v", got, r)
	}
	if m.SHA256 == "b" || m.SHA256 == "f" || m.SHA256 == "" {
		t.Fatalf("merged digest %q", m.SHA256)
	}
	if other, _ := MergeControllerCatalogs(builtin, cat("g", "x", "a2")); other.SHA256 == m.SHA256 {
		t.Fatal("the merged digest ignores the file digest")
	}
}

func TestVersionRanges(t *testing.T) {
	r := VersionRange{MinInclusive: "0.10.0", MaxExclusive: "0.14.0"}
	for v, want := range map[string]bool{"v0.13.0": true, "0.10.0": true, "0.14.0": false, "0.14.0-rc.1": true, "0.9.9": false, "0.13": true} {
		sv, ok := ParseSemver(v)
		if !ok || r.Contains(sv) != want {
			t.Errorf("%s: ok %v contains %v, want %v", v, ok, r.Contains(sv), want)
		}
	}
	if _, ok := ParseSemver("latest"); ok {
		t.Error("latest parsed")
	}
}

func TestNormalizeImageRepository(t *testing.T) {
	same := [][]string{
		{"nginx", "library/nginx", "docker.io/nginx", "docker.io/library/nginx", "index.docker.io/library/nginx"},
		{"aivenoy/aiven-operator", "docker.io/aivenoy/aiven-operator", "index.docker.io/aivenoy/aiven-operator"},
	}
	for _, group := range same {
		for _, r := range group {
			if got, want := NormalizeImageRepository(r), NormalizeImageRepository(group[0]); got != want {
				t.Errorf("%s -> %s, want %s", r, got, want)
			}
		}
	}
	for r, want := range map[string]string{
		"ghcr.io/hostzero-gmbh/keycloak-operator": "ghcr.io/hostzero-gmbh/keycloak-operator",
		"registry:5000/org/op":                    "registry:5000/org/op",
		"localhost/op":                            "localhost/op",
		"quay.io/org/op":                          "quay.io/org/op",
	} {
		if got := NormalizeImageRepository(r); got != want {
			t.Errorf("%s -> %s, want unchanged", r, got)
		}
	}
}
