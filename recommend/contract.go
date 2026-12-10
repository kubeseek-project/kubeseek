package recommend

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	contracts "github.com/kubeseek-project/kubeseek/contracts"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
)

// SchemaFile is the output contract in the contracts module.
const SchemaFile = "report/action-recommendations-v1.json"

// ErrContract is returned when an output does not meet its contract.
var ErrContract = errors.New("output_contract_violation")

var (
	schemaOnce sync.Once
	compiled   *jsonschema.Schema
	schemaErr  error
)

func outputSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		raw, err := contracts.Files().ReadFile(SchemaFile)
		if err != nil {
			schemaErr = err
			return
		}
		name := "action-recommendations-v1.json"
		m, err := schema.Compile(map[string][]byte{name: raw})
		if err != nil {
			schemaErr = err
			return
		}
		compiled = m[name]
	})
	return compiled, schemaErr
}

// ValidateJSON checks an encoded output against the JSON Schema.
func ValidateJSON(raw []byte) error {
	s, err := outputSchema()
	if err != nil {
		return fmt.Errorf("%w: schema: %v", ErrContract, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrContract, err)
	}
	if err := s.Validate(doc); err != nil {
		return fmt.Errorf("%w: %s", ErrContract, schema.FirstLine(err.Error()))
	}
	return nil
}

// CheckReferences checks the rules the schema cannot state: every key a
// path ranking names is a candidate of that path, the tiers, unknown and
// excluded keys of one ranking partition the path's candidates, every path
// lists the output's criteria in order, and the selected criterion is one
// of them.
func CheckReferences(o *Output) error {
	all := map[string]bool{}
	for _, c := range o.Candidates {
		if all[c.Key] {
			return fmt.Errorf("%w: duplicate candidate key %s", ErrContract, c.Key)
		}
		all[c.Key] = true
	}
	scope := func(name string, keys map[string]bool, tiers [][]string, top []string, groups ...[]string) error {
		seen := map[string]bool{}
		add := func(k string) error {
			if !keys[k] {
				return fmt.Errorf("%w: %s names %s outside its scope", ErrContract, name, k)
			}
			if seen[k] {
				return fmt.Errorf("%w: %s names %s twice", ErrContract, name, k)
			}
			seen[k] = true
			return nil
		}
		for _, t := range tiers {
			for _, k := range t {
				if err := add(k); err != nil {
					return err
				}
			}
		}
		for _, g := range groups {
			for _, k := range g {
				if err := add(k); err != nil {
					return err
				}
			}
		}
		if len(seen) != len(keys) {
			return fmt.Errorf("%w: %s covers %d of %d candidates", ErrContract, name, len(seen), len(keys))
		}
		want := []string{}
		if len(tiers) > 0 {
			want = tiers[0]
		}
		if fmt.Sprint(top) != fmt.Sprint(want) {
			return fmt.Errorf("%w: %s top_candidates is not the first tier", ErrContract, name)
		}
		return nil
	}
	ids := make([]string, len(o.Criteria))
	known := map[string]bool{}
	for i, c := range o.Criteria {
		if known[c.Criterion] {
			return fmt.Errorf("%w: duplicate criterion %s", ErrContract, c.Criterion)
		}
		ids[i] = c.Criterion
		known[c.Criterion] = true
	}
	if s, ok := o.Selected.(string); ok && !known[s] {
		return fmt.Errorf("%w: selected_criterion %s is not a criterion", ErrContract, s)
	}
	for _, c := range o.Candidates {
		for id := range c.Metrics {
			if !known[id] {
				return fmt.Errorf("%w: %s has metrics of unknown criterion %s", ErrContract, c.Key, id)
			}
		}
	}
	for _, p := range o.PathResults {
		keys := map[string]bool{}
		for _, k := range p.CandidateKeys {
			if !all[k] {
				return fmt.Errorf("%w: %s candidate %s is not a candidate", ErrContract, p.PathID, k)
			}
			keys[k] = true
		}
		if err := checkRisk(p); err != nil {
			return err
		}
		if len(p.Criteria) != len(ids) {
			return fmt.Errorf("%w: %s has %d criteria, the output %d", ErrContract, p.PathID, len(p.Criteria), len(ids))
		}
		for i, c := range p.Criteria {
			id, tiers, top, rest := c.Partition()
			if id != ids[i] {
				return fmt.Errorf("%w: %s criterion %d is %s, the output's is %s", ErrContract, p.PathID, i, id, ids[i])
			}
			if err := scope(p.PathID+"/criteria/"+id, keys, tiers, top, rest); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkRisk: the risk parts are the path's impact score and likelihood
// score, and a risk score is their product (or the impact alone on the
// impact basis).
func checkRisk(p PathResult) error {
	r := p.Risk
	if !sameInt(r.Impact, p.Impact.Score) {
		return fmt.Errorf("%w: %s risk.impact is not impact.score", ErrContract, p.PathID)
	}
	if r.Basis == criteria.RiskBasisImpactTimesLikelihood && !sameInt(r.Likelihood, p.Likelihood.Score) {
		return fmt.Errorf("%w: %s risk.likelihood is not likelihood.score", ErrContract, p.PathID)
	}
	if r.Score == nil {
		return nil
	}
	if r.Impact == nil || (r.Basis == criteria.RiskBasisImpactTimesLikelihood && r.Likelihood == nil) {
		return fmt.Errorf("%w: %s risk.score without its parts", ErrContract, p.PathID)
	}
	want := *r.Impact
	if r.Basis == criteria.RiskBasisImpactTimesLikelihood {
		want *= *r.Likelihood
	}
	if *r.Score != want {
		return fmt.Errorf("%w: %s risk.score %d, want %d", ErrContract, p.PathID, *r.Score, want)
	}
	return nil
}

func sameInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
