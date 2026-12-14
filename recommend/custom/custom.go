// Package custom reads user-declared criteria: the port
// through which users add ranking criteria without code.
//
// A criteria file declares criteria of two kinds:
//
//   - lexicographic: an ordered list of catalog metrics, each with a
//     direction, compared like the built-in criteria.
//   - weighted: a weighted average of the rank tiers of other criteria
//     (built-in or lexicographic) and a per-family preference score.
//
// The metric catalog is criteria.Catalog(): the metrics the built-in
// criteria expose.
package custom

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	contracts "github.com/kubeseek-project/kubeseek/contracts"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// Format is the criteria file format.
const Format = "kubeseek.recommend.criteria.v1"

// Preference is the weight key of the per-family preference score.
const Preference = "PREFERENCE"

// NeutralScore is the preference score of a family the criterion does not
// score.
const NeutralScore = 50

// Families are the remediation families a criterion can score or exclude
// (the candidate package's families). Families the engine cannot produce yet are listed
// so that criteria can be written before the engine catches up.
var Families = []string{
	"rbac.binding.remove",
	"rbac.rule.narrow",
	"workload.security",
	"node.setting",
	"admission.psa",
	"serviceaccount.automount",
	"networkpolicy.create",
	"cloud.iam_trust",
	"cloud.pod_identity",
}

// FamilyLabels are the Korean names of Families.
var FamilyLabels = map[string]string{
	"rbac.binding.remove":      "RBAC 바인딩 제거",
	"rbac.rule.narrow":         "RBAC 규칙 축소",
	"workload.security":        "워크로드 보안 설정",
	"node.setting":             "노드 설정",
	"admission.psa":            "Pod Security Admission 라벨",
	"serviceaccount.automount": "서비스 계정 토큰 자동 마운트",
	"networkpolicy.create":     "NetworkPolicy 추가",
	"cloud.iam_trust":          "IAM 역할 신뢰 정책",
	"cloud.pod_identity":       "Pod Identity 연결",
}

// Limits of the criteria file.
const (
	MaxCriteria  = 100
	MaxNameRunes = 40
	MaxDescRunes = 300
	MaxMetrics   = 8
)

var fileLimits = wire.Limits{MaxBytes: 4 << 20, MaxDepth: 16, MaxVisits: 1_000_000}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// Fields a criterion record may carry, by kind. The metadata fields are
// what the server stores with a record; they are accepted and ignored.
var (
	commonFields = map[string]bool{
		"id": true, "name": true, "description": true, "kind": true, "excluded": true,
		"deleted": true, "created_by": true, "created_at": true, "updated_by": true, "updated_at": true,
	}
	kindFields = map[string]map[string]bool{
		criteria.KindLexicographic: {"metrics": true},
		criteria.KindWeighted:      {"weights": true, "action_scores": true},
	}
)

// MetricRef is one metric of a lexicographic criterion.
type MetricRef struct {
	Metric    string         `json:"metric"`
	Direction string         `json:"direction"`
	Dir       rank.Direction `json:"-"`
}

// Criterion is one validated user-declared criterion.
type Criterion struct {
	ID          string
	Name        string
	Description string
	Kind        string
	Excluded    []string
	// lexicographic
	Metrics []MetricRef
	// weighted: weights by criterion id (built-in, lexicographic of the
	// same file) and PREFERENCE; ActionScores has every family.
	Weights      map[string]int
	WeightOrder  []string
	ActionScores map[string]int
}

// Set is the criteria file.
type Set struct {
	SHA256   string
	Criteria []Criterion
}

// InputError is an invalid criteria file.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return "criteria_invalid: " + e.Msg }

func invalid(format string, args ...any) error {
	return &InputError{Msg: fmt.Sprintf(format, args...)}
}

// Load reads and validates a criteria file.
func Load(path string) (*Set, error) {
	v, raw, err := wire.ReadFile(path, fileLimits)
	if err != nil {
		return nil, invalid("%v", err)
	}
	s, err := Parse(v)
	if err != nil {
		return nil, err
	}
	s.SHA256 = wire.SHA256Hex(raw)
	return s, nil
}

// SchemaFile is the criteria file contract in the contracts module.
const SchemaFile = "report/recommend-criteria-v1.json"

var fileSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	raw, err := contracts.Files().ReadFile(SchemaFile)
	if err != nil {
		return nil, err
	}
	m, err := schema.Compile(map[string][]byte{"recommend-criteria-v1.json": raw})
	if err != nil {
		return nil, err
	}
	return m["recommend-criteria-v1.json"], nil
})

// Parse validates a decoded criteria file against its schema and the rules
// the schema cannot state. Records marked deleted are skipped.
func Parse(doc any) (*Set, error) {
	if err := CheckSchema(doc); err != nil {
		return nil, err
	}
	return parse(doc)
}

// CheckSchema checks a decoded criteria file against its JSON Schema only.
func CheckSchema(doc any) error {
	s, err := fileSchema()
	if err != nil {
		return invalid("schema: %v", err)
	}
	if err := schema.Check(s, "", doc); err != nil {
		return invalid("%v", err)
	}
	return nil
}

func parse(doc any) (*Set, error) {
	top, ok := doc.(map[string]any)
	if !ok {
		return nil, invalid("top level must be an object")
	}
	for k := range top {
		if k != "format" && k != "criteria" {
			return nil, invalid("unknown field %q", k)
		}
	}
	if f, _ := top["format"].(string); f != Format {
		return nil, invalid("format must be %q", Format)
	}
	list, ok := top["criteria"].([]any)
	if !ok {
		return nil, invalid("criteria must be an array")
	}
	if len(list) > MaxCriteria {
		return nil, invalid("at most %d criteria", MaxCriteria)
	}
	// first pass: ids and kinds, so that weighted criteria can refer to
	// lexicographic criteria declared anywhere in the file
	type rec struct {
		id, kind string
		m        map[string]any
	}
	var live []rec
	seen := map[string]bool{}
	lexIDs := []string{}
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, invalid("criteria[%d] must be an object", i)
		}
		id, _ := m["id"].(string)
		if !idPattern.MatchString(id) {
			return nil, invalid("criteria[%d].id must match %s", i, idPattern)
		}
		if _, builtin := criteria.Labels[id]; builtin || id == Preference {
			return nil, invalid("%s: id is reserved", id)
		}
		if seen[id] {
			return nil, invalid("duplicate criterion id %q", id)
		}
		seen[id] = true
		if d, present := m["deleted"]; present {
			b, ok := d.(bool)
			if !ok {
				return nil, invalid("%s: deleted must be a boolean", id)
			}
			if b {
				continue
			}
		}
		kind, _ := m["kind"].(string)
		if kindFields[kind] == nil {
			return nil, invalid("%s: kind must be %q or %q", id, criteria.KindLexicographic, criteria.KindWeighted)
		}
		for k := range m {
			if !commonFields[k] && !kindFields[kind][k] {
				return nil, invalid("%s: unknown field %q for kind %s", id, k, kind)
			}
		}
		if kind == criteria.KindLexicographic {
			lexIDs = append(lexIDs, id)
		}
		live = append(live, rec{id, kind, m})
	}
	weightKeys := append(append(append([]string{}, criteria.Order...), lexIDs...), Preference)
	s := &Set{Criteria: []Criterion{}}
	for _, r := range live {
		c, err := parseCommon(r.id, r.kind, r.m)
		if err != nil {
			return nil, err
		}
		if r.kind == criteria.KindLexicographic {
			err = parseLexicographic(&c, r.m)
		} else {
			err = parseWeighted(&c, r.m, weightKeys)
		}
		if err != nil {
			return nil, err
		}
		s.Criteria = append(s.Criteria, c)
	}
	return s, nil
}

func parseCommon(id, kind string, m map[string]any) (Criterion, error) {
	c := Criterion{ID: id, Kind: kind, Excluded: []string{}}
	name, _ := m["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > MaxNameRunes {
		return c, invalid("%s: name must be 1..%d characters", id, MaxNameRunes)
	}
	c.Name = name
	if d, present := m["description"]; present && d != nil {
		desc, ok := d.(string)
		if !ok || utf8.RuneCountInString(desc) > MaxDescRunes {
			return c, invalid("%s: description must be a string of at most %d characters", id, MaxDescRunes)
		}
		c.Description = strings.TrimSpace(desc)
	}
	if v, present := m["excluded"]; present {
		ex, ok := v.([]any)
		if !ok {
			return c, invalid("%s: excluded must be an array", id)
		}
		got := map[string]bool{}
		for _, e := range ex {
			f, _ := e.(string)
			if FamilyLabels[f] == "" {
				return c, invalid("%s: excluded has unknown family %v", id, e)
			}
			if got[f] {
				return c, invalid("%s: excluded lists %s twice", id, f)
			}
			got[f] = true
		}
		if len(got) == len(Families) {
			return c, invalid("%s: at least one family must stay recommendable", id)
		}
		for _, f := range Families {
			if got[f] {
				c.Excluded = append(c.Excluded, f)
			}
		}
	}
	return c, nil
}

func parseLexicographic(c *Criterion, m map[string]any) error {
	catalog := map[string]criteria.CatalogEntry{}
	for _, e := range criteria.Catalog() {
		catalog[e.Name] = e
	}
	list, ok := m["metrics"].([]any)
	if !ok || len(list) == 0 || len(list) > MaxMetrics {
		return invalid("%s: metrics must list 1..%d metrics", c.ID, MaxMetrics)
	}
	seen := map[string]bool{}
	for i, item := range list {
		mm, ok := item.(map[string]any)
		if !ok {
			return invalid("%s: metrics[%d] must be an object", c.ID, i)
		}
		for k := range mm {
			if k != "metric" && k != "direction" {
				return invalid("%s: metrics[%d] has unknown field %q", c.ID, i, k)
			}
		}
		name, _ := mm["metric"].(string)
		e, ok := catalog[name]
		if !ok {
			return invalid("%s: metrics[%d] %q is not in the metric catalog", c.ID, i, name)
		}
		if seen[name] {
			return invalid("%s: metric %s is listed twice", c.ID, name)
		}
		seen[name] = true
		dirName := e.Direction
		if d, present := mm["direction"]; present {
			dirName, _ = d.(string)
		}
		dir, ok := criteria.ParseDir(dirName)
		if !ok {
			return invalid("%s: metrics[%d].direction must be higher or lower", c.ID, i)
		}
		c.Metrics = append(c.Metrics, MetricRef{Metric: name, Direction: dirName, Dir: dir})
	}
	return nil
}

func parseWeighted(c *Criterion, m map[string]any, keys []string) error {
	w, ok := m["weights"].(map[string]any)
	if !ok {
		return invalid("%s: weights must be an object", c.ID)
	}
	known := map[string]bool{}
	for _, k := range keys {
		known[k] = true
	}
	for k := range w {
		if !known[k] {
			return invalid("%s: weights.%s is not a built-in criterion, a lexicographic criterion of this file or PREFERENCE", c.ID, k)
		}
	}
	c.Weights = map[string]int{}
	total := 0
	for _, k := range keys {
		v, present := w[k]
		if !present {
			continue
		}
		n, err := percent(v)
		if err != nil {
			return invalid("%s: weights.%s %v", c.ID, k, err)
		}
		c.Weights[k] = n
		c.WeightOrder = append(c.WeightOrder, k)
		total += n
	}
	if total == 0 {
		return invalid("%s: at least one weight must be above 0", c.ID)
	}
	c.ActionScores = map[string]int{}
	for _, f := range Families {
		c.ActionScores[f] = NeutralScore
	}
	if v, present := m["action_scores"]; present {
		as, ok := v.(map[string]any)
		if !ok {
			return invalid("%s: action_scores must be an object", c.ID)
		}
		for f, sv := range as {
			if FamilyLabels[f] == "" {
				return invalid("%s: action_scores has unknown family %q", c.ID, f)
			}
			n, err := percent(sv)
			if err != nil {
				return invalid("%s: action_scores.%s %v", c.ID, f, err)
			}
			c.ActionScores[f] = n
		}
	}
	return nil
}

func percent(v any) (int, error) {
	n, ok := wire.AsInt64(v)
	if !ok || n < 0 || n > 100 {
		return 0, fmt.Errorf("must be an integer 0..100")
	}
	return int(n), nil
}
