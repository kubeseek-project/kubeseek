package catalog

import (
	"os"
	"sort"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

// impactTable is recommend's approved scenario impact table. recommend grades
// a scenario only while the report's scenario_sha256 equals the row's, so a
// built-in definition edited without a new row loses its risk grade
// (unapproved_definition) and no recommend test notices.
const impactTable = "../../../recommend/policy/impact.yaml"

// TestImpactTablePinsBuiltinDefinitions fails when a built-in definition has
// no row in the impact table, when a row's hashes are not the definition's
// current ones, or when a row names a definition that does not exist. After
// editing a definition, review its grade and put the hashes from a report's
// results (scenario_sha256, scenario_file_sha256) into its row.
func TestImpactTablePinsBuiltinDefinitions(t *testing.T) {
	raw, err := os.ReadFile(impactTable)
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Scenarios []struct {
			ID            string `yaml:"id"`
			DefinitionRef string `yaml:"definition_ref"`
			SHA256        string `yaml:"scenario_sha256"`
			FileSHA256    string `yaml:"scenario_file_sha256"`
		} `yaml:"scenarios"`
	}
	if err := yaml.Unmarshal(raw, &table); err != nil {
		t.Fatalf("%s: %v", impactTable, err)
	}
	c, err := Load(nil)
	if err != nil {
		t.Fatalf("the embedded catalog must load: %v", err)
	}
	builtin := map[string]*Definition{}
	for _, d := range c.Definitions {
		if d.Namespace == "builtin" {
			builtin[d.Ref] = d
		}
	}
	rows := map[string]bool{}
	var bad []string
	for _, r := range table.Scenarios {
		rows[r.DefinitionRef] = true
		d := builtin[r.DefinitionRef]
		switch {
		case d == nil:
			bad = append(bad, r.DefinitionRef+": no such built-in definition")
		case r.SHA256 != d.SHA256 || r.FileSHA256 != d.FileSHA256:
			bad = append(bad, r.DefinitionRef+": the row pins other hashes; the definition now has scenario_sha256 "+d.SHA256+", scenario_file_sha256 "+d.FileSHA256)
		}
	}
	for ref := range builtin {
		if !rows[ref] {
			bad = append(bad, ref+": no row")
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Error(b)
	}
	if len(bad) > 0 {
		t.Logf("review the grade of each definition above and update %s", impactTable)
	}
}
