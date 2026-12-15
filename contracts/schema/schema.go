// Package schema validates documents against the JSON Schemas of the
// contracts module: the collector input schemas (collector/), the native
// helper registry schema (native/) and the report schemas listed in
// reportSchemas (report/). It reads no scenario data and makes no
// verdicts. The engine validates its scenario YAML schemas (scenarios
// module) with the same Compile and Check.
package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	contracts "github.com/kubeseek-project/kubeseek/contracts"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Schema names (file names under collector/ and native/).
const (
	SchemaSnapshot         = "collector-snapshot-v1.json"
	SchemaControllerPublic = "collector-controller-public-v1.json"
	SchemaSupplementV1     = "scenario-supplement-v1.json"
	SchemaSupplementV4     = "component-metric-supplement-v4.json"
	SchemaAWSSupplementV1  = "aws-supplement-v1.json"
	SchemaNativeRegistry   = "native-registry.schema.json"
	// SchemaFixPoints is report/: a path's witness_coverage.fix_points
	SchemaFixPoints = "fix-points-v1.json"
	// SchemaRelations is report/: a path's witness_coverage.relations
	SchemaRelations = "relations-v1.json"
	// SchemaIdentityChains is report/: the report's identity_chains
	SchemaIdentityChains = "identity-chains-v1.json"
	// SchemaExceptions is report/: the risk acceptance file (package
	// github.com/kubeseek-project/kubeseek/contracts/exceptions)
	SchemaExceptions = "exceptions-v1.json"
	// SchemaChecks is report/: posture check results, checks.json (package
	// github.com/kubeseek-project/kubeseek/contracts/checks)
	SchemaChecks = "checks-results-v1.json"
)

var dirs = []string{"collector", "native"}

// reportSchemas are the JSON Schemas among report/ (the directory also
// holds files that are not schemas, and schemas other modules check).
var reportSchemas = []string{SchemaFixPoints, SchemaRelations, SchemaIdentityChains, SchemaExceptions, SchemaChecks}

var (
	compileOnce sync.Once
	compiled    map[string]*jsonschema.Schema
	compileErr  error
)

// Sources returns the contract schema files by file name.
func Sources() (map[string][]byte, error) {
	out := map[string][]byte{}
	files := contracts.Files()
	for _, d := range dirs {
		names, err := fs.Glob(files, d+"/*.json")
		if err != nil {
			return nil, err
		}
		for _, p := range names {
			name := p[strings.LastIndex(p, "/")+1:]
			if _, dup := out[name]; dup {
				return nil, fmt.Errorf("duplicate schema: %s", name)
			}
			raw, err := fs.ReadFile(files, p)
			if err != nil {
				return nil, err
			}
			out[name] = raw
		}
	}
	for _, name := range reportSchemas {
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("duplicate schema: %s", name)
		}
		raw, err := files.ReadFile("report/" + name)
		if err != nil {
			return nil, err
		}
		out[name] = raw
	}
	return out, nil
}

// Compile compiles schema documents with one compiler; each is addressed as
// kubeseek:///<name>.
func Compile(sources map[string][]byte) (map[string]*jsonschema.Schema, error) {
	names := make([]string, 0, len(sources))
	for n := range sources {
		names = append(names, n)
	}
	sort.Strings(names)
	c := jsonschema.NewCompiler()
	for _, n := range names {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(sources[n]))
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", n, err)
		}
		if err := c.AddResource("kubeseek:///"+n, doc); err != nil {
			return nil, err
		}
	}
	out := make(map[string]*jsonschema.Schema, len(names))
	for _, n := range names {
		s, err := c.Compile("kubeseek:///" + n)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", n, err)
		}
		out[n] = s
	}
	return out, nil
}

func compileAll() {
	src, err := Sources()
	if err != nil {
		compileErr = err
		return
	}
	compiled, compileErr = Compile(src)
}

// Has reports whether name is a schema of this module.
func Has(name string) bool {
	_, err := Read(name)
	return err == nil
}

// Read returns a schema file of this module by file name.
func Read(name string) ([]byte, error) {
	for _, d := range dirs {
		if b, err := contracts.Files().ReadFile(d + "/" + name); err == nil {
			return b, nil
		}
	}
	for _, r := range reportSchemas {
		if r == name {
			return contracts.Files().ReadFile("report/" + name)
		}
	}
	return nil, fmt.Errorf("unknown schema %s", name)
}

// Validate checks a wire value against a schema of this module.
func Validate(name string, v any) error {
	compileOnce.Do(compileAll)
	if compileErr != nil {
		return compileErr
	}
	s, ok := compiled[name]
	if !ok {
		return fmt.Errorf("unknown schema %s", name)
	}
	return Check(s, name, v)
}

// Check validates a wire value against a compiled schema. name labels the
// error; it may be empty.
func Check(s *jsonschema.Schema, name string, v any) error {
	if err := s.Validate(Value(v)); err != nil {
		if name == "" {
			return fmt.Errorf("schema_validation_failed: %s", FirstLine(err.Error()))
		}
		return fmt.Errorf("schema_validation_failed(%s): %s", name, FirstLine(err.Error()))
	}
	return nil
}

// FirstLine shortens a validation error to one line.
func FirstLine(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = s[:600] + "..."
	}
	return strings.ReplaceAll(s, "\n", " | ")
}

// Value converts a wire value to the form the schema validator reads.
func Value(v any) any {
	switch x := v.(type) {
	case wire.Int:
		return json.Number(x.String())
	case wire.Float:
		s, _ := wire.FormatFloat(float64(x))
		return json.Number(s)
	case int:
		return json.Number(fmt.Sprint(x))
	case int64:
		return json.Number(fmt.Sprint(x))
	case float64:
		s, _ := wire.FormatFloat(x)
		return json.Number(s)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Value(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = Value(e)
		}
		return out
	}
	return v
}
