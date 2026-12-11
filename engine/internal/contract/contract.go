// Package contract gives the engine its product-side contract files. The
// built-in scenario YAML, the selection and model declarations and the
// scenario schemas come from the scenarios module; the input and registry
// schemas come from the contracts module; the operation list and field
// indexes stay embedded here. It never contains expected verdicts.
package contract

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	shared "github.com/kubeseek-project/kubeseek/contracts"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/scenarios"
)

var definitionFS fs.FS = scenarios.Files()

//go:embed operations.json native-json-fields.json binding-source-index.json
var contractFS embed.FS

// Schema names.
const (
	SchemaSnapshot         = schema.SchemaSnapshot
	SchemaControllerPublic = schema.SchemaControllerPublic
	SchemaSupplementV1     = schema.SchemaSupplementV1
	SchemaSupplementV4     = schema.SchemaSupplementV4
	SchemaScenarioPrefix   = "scenario-"
	SchemaNativeRegistry   = schema.SchemaNativeRegistry
)

var (
	compileOnce sync.Once
	compiled    map[string]*jsonschema.Schema
	compileErr  error
)

// compileAll compiles the scenario YAML schemas of the scenarios module; the
// input and registry schemas are compiled by github.com/kubeseek-project/kubeseek/contracts/schema.
func compileAll() {
	files := scenarios.Files()
	paths, err := fs.Glob(files, "schemas/*.json")
	if err != nil {
		compileErr = err
		return
	}
	sources := map[string][]byte{}
	for _, p := range paths {
		raw, err := fs.ReadFile(files, p)
		if err != nil {
			compileErr = err
			return
		}
		sources[p[strings.LastIndex(p, "/")+1:]] = raw
	}
	compiled, compileErr = schema.Compile(sources)
}

// Validate checks a wire value against an embedded schema.
func Validate(name string, v any) error {
	if schema.Has(name) {
		return schema.Validate(name, v)
	}
	compileOnce.Do(compileAll)
	if compileErr != nil {
		return compileErr
	}
	s, ok := compiled[name]
	if !ok {
		return fmt.Errorf("unknown schema %s", name)
	}
	return schema.Check(s, name, v)
}

// CompileInline compiles a schema given as a wire value (for example a
// schema embedded in a rule document).
func CompileInline(doc any) (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	if err := c.AddResource("kubeseek:///inline.json", schema.Value(doc)); err != nil {
		return nil, err
	}
	return c.Compile("kubeseek:///inline.json")
}

// ValidateCompiled checks a wire value against a compiled schema.
func ValidateCompiled(s *jsonschema.Schema, v any) error { return schema.Check(s, "", v) }

// HasSchema reports whether an embedded schema exists.
func HasSchema(name string) bool {
	if schema.Has(name) {
		return true
	}
	_, err := scenarios.Files().ReadFile("schemas/" + name)
	return err == nil
}

// Policy returns an embedded policy file's bytes.
func Policy(name string) ([]byte, error) {
	if name == "source-lock.json" {
		return scenarios.Files().ReadFile(name)
	}
	return scenarios.Files().ReadFile("policy/" + name)
}

// CheckCatalogFile is the built-in posture check catalog, pinned by the
// source lock like the scenario definitions.
const CheckCatalogFile = "checks/catalog.yaml"

// CheckCatalog returns the built-in posture check catalog bytes.
func CheckCatalog() ([]byte, error) { return scenarios.Files().ReadFile(CheckCatalogFile) }

// CheckMappingDir holds the framework mappings of the posture checks, one
// <framework id>.yaml each, pinned by the source lock too.
const CheckMappingDir = "checks/mappings"

// CheckFiles returns every built-in posture check file (the catalog and the
// mappings) by its path under scenarios/, for the source lock.
func CheckFiles() (map[string][]byte, error) {
	out := map[string][]byte{}
	b, err := CheckCatalog()
	if err != nil {
		return nil, err
	}
	out[CheckCatalogFile] = b
	m, err := CheckMappings()
	if err != nil {
		return nil, err
	}
	for id, b := range m {
		out[CheckMappingDir+"/"+id+".yaml"] = b
	}
	return out, nil
}

// CheckMappings returns the built-in framework mappings by framework id.
func CheckMappings() (map[string][]byte, error) {
	paths, err := fs.Glob(scenarios.Files(), CheckMappingDir+"/*.yaml")
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, p := range paths {
		b, err := fs.ReadFile(scenarios.Files(), p)
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(strings.TrimPrefix(p, CheckMappingDir+"/"), ".yaml")] = b
	}
	return out, nil
}

// File returns an embedded top-level contract file.
func File(name string) ([]byte, error) {
	if name == "observed-report-fields.json" {
		return shared.Files().ReadFile("report/" + name)
	}
	return contractFS.ReadFile(name)
}

// Definition is one embedded built-in YAML file.
type Definition struct {
	Name  string // e.g. KubeSeek-001.yaml
	Bytes []byte
}

// Definitions returns the built-in YAML files sorted by name.
func Definitions() ([]Definition, error) {
	return readDefinitions(definitionFS, "definitions")
}

func readDefinitions(fsys fs.FS, dir string) ([]Definition, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Definition
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, Definition{Name: e.Name(), Bytes: b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
