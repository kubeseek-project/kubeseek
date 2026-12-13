package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/cel"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// CustomFormat is the format of a user-defined custom posture checks file.
const CustomFormat = "kubeseek.custom-checks.v1"

// CustomSchema is the JSON schema for custom checks files (scenarios/schemas).
const CustomSchema = "custom-checks-v1.json"

// CustomError indicates an invalid user-supplied custom checks file or path
// (mapped to exit code 2 by scenario-engine check).
type CustomError struct{ Err error }

func (e *CustomError) Error() string { return e.Err.Error() }
func (e *CustomError) Unwrap() error { return e.Err }

// CustomRule is a compiled CEL rule of a user-defined check.
type CustomRule struct {
	Expr         *cel.Program
	Match        *cel.Program
	Field        string
	NeedsPosture bool // the expression references fields collected only with collector.posture_fields
	MatchPosture bool // the match references such fields
}

// customTargetCollections are the inventory collection keys supported by
// user-defined object checks (beyond targetCollections of built-in checks).
// Metadata-only collected kinds (e.g. ConfigMap, Ingress) are excluded because
// rules over their uncollected spec/data would produce false PASS verdicts.
var customTargetCollections = map[string]string{
	"Namespace":          namespaceCollection,
	"Service":            serviceCollection,
	"ServiceAccount":     "K8S::core::ServiceAccount",
	"Role":               "K8S::" + rbacGroup + "::Role",
	"ClusterRole":        "K8S::" + rbacGroup + "::ClusterRole",
	"RoleBinding":        "K8S::" + rbacGroup + "::RoleBinding",
	"ClusterRoleBinding": "K8S::" + rbacGroup + "::ClusterRoleBinding",
	"Deployment":         "K8S::apps::Deployment",
	"StatefulSet":        "K8S::apps::StatefulSet",
	"DaemonSet":          "K8S::apps::DaemonSet",
	"Job":                "K8S::batch::Job",
	"CronJob":            "K8S::batch::CronJob",
	"NetworkPolicy":      netpolCollection,
}

type customFile struct {
	Format string `json:"format"`
	Labels *struct {
		Groups map[string]ch.Text `json:"groups"`
	} `json:"labels"`
	Checks []customCheckDef `json:"checks"`
}

type customCheckDef struct {
	ID          string     `json:"id"`
	Aliases     []string   `json:"aliases"`
	Group       string     `json:"group"`
	Severity    string     `json:"severity"`
	Target      []string   `json:"target"`
	Title       ch.Text    `json:"title"`
	Description ch.Text    `json:"description"`
	Remediation ch.Text    `json:"remediation"`
	Basis       []ch.Basis `json:"basis"`
	Rule        struct {
		Language   string `json:"language"`
		Match      string `json:"match"`
		Expression string `json:"expression"`
		Field      string `json:"field"`
	} `json:"rule"`
}

// LoadCustom reads custom check files (or directories of *.yaml/*.yml files)
// and appends them to the catalog. Any validation error returns *CustomError.
func (c *Catalog) LoadCustom(paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	files, err := expandCustomPaths(paths)
	if err != nil {
		return &CustomError{Err: err}
	}
	// Ensure a default label exists for group "custom" if referenced.
	defaultCustomGroup := ch.Text{Ko: "사용자 정의", En: "Custom"}
	h := sha256.New()
	h.Write([]byte(c.SHA256))

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return &CustomError{Err: fmt.Errorf("custom checks %s: %w", f, err)}
		}
		if err := c.mergeCustomFile(f, raw, defaultCustomGroup); err != nil {
			return &CustomError{Err: err}
		}
		h.Write([]byte{0})
		h.Write([]byte(filepath.Base(f)))
		h.Write([]byte{0})
		h.Write(raw)
	}
	c.SHA256 = hex.EncodeToString(h.Sum(nil))
	return nil
}

func expandCustomPaths(paths []string) ([]string, error) {
	var files []string
	seen := map[string]bool{}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("custom checks %s: %w", p, err)
		}
		if !info.IsDir() {
			abs, err := filepath.Abs(p)
			if err != nil {
				return nil, fmt.Errorf("custom checks %s: %w", p, err)
			}
			if !seen[abs] {
				seen[abs] = true
				files = append(files, p)
			}
			continue
		}
		var dirFiles []string
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".yaml" || ext == ".yml" {
				dirFiles = append(dirFiles, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("custom checks %s: %w", p, err)
		}
		sort.Strings(dirFiles)
		if len(dirFiles) == 0 {
			return nil, fmt.Errorf("custom checks %s: directory contains no .yaml/.yml files", p)
		}
		for _, df := range dirFiles {
			abs, err := filepath.Abs(df)
			if err != nil {
				return nil, fmt.Errorf("custom checks %s: %w", df, err)
			}
			if !seen[abs] {
				seen[abs] = true
				files = append(files, df)
			}
		}
	}
	return files, nil
}

func (c *Catalog) mergeCustomFile(path string, raw []byte, defaultCustomGroup ch.Text) error {
	v, err := catalog.DecodeYAML(raw)
	if err != nil {
		return fmt.Errorf("custom checks %s: %w", path, err)
	}
	if err := contract.Validate(CustomSchema, v); err != nil {
		return fmt.Errorf("custom checks %s: %w", path, err)
	}
	b, err := wire.Canonical(v)
	if err != nil {
		return fmt.Errorf("custom checks %s: %w", path, err)
	}
	var cf customFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		return fmt.Errorf("custom checks %s: %w", path, err)
	}
	if cf.Labels != nil {
		if c.Labels.Groups == nil {
			c.Labels.Groups = map[string]ch.Text{}
		}
		for k, txt := range cf.Labels.Groups {
			if _, exists := c.Labels.Groups[k]; !exists {
				c.Labels.Groups[k] = txt
			}
		}
	}
	for _, cd := range cf.Checks {
		if c.byID[cd.ID] != nil {
			return fmt.Errorf("custom checks %s: check id %s is already defined", path, cd.ID)
		}
		for _, a := range cd.Aliases {
			if a == cd.ID || c.byID[a] != nil {
				return fmt.Errorf("custom checks %s: check %s alias %s collides with an existing id or alias", path, cd.ID, a)
			}
		}
		if _, ok := c.Labels.Groups[cd.Group]; !ok {
			if cd.Group == "custom" {
				c.Labels.Groups["custom"] = defaultCustomGroup
			} else {
				return fmt.Errorf("custom checks %s: check %s group %q has no label (define it under labels.groups)", path, cd.ID, cd.Group)
			}
		}
		hasPod := false
		for _, k := range cd.Target {
			if k == "Pod" {
				hasPod = true
			} else if customTargetCollections[k] == "" {
				return fmt.Errorf("custom checks %s: check %s target %q is not supported", path, cd.ID, k)
			}
		}
		if hasPod && len(cd.Target) > 1 {
			return fmt.Errorf("custom checks %s: check %s cannot combine Pod with other targets", path, cd.ID)
		}
		expr, err := cel.Parse(cd.Rule.Expression)
		if err != nil {
			return fmt.Errorf("custom checks %s: check %s rule.expression: %w", path, cd.ID, err)
		}
		var match *cel.Program
		if cd.Rule.Match != "" {
			match, err = cel.Parse(cd.Rule.Match)
			if err != nil {
				return fmt.Errorf("custom checks %s: check %s rule.match: %w", path, cd.ID, err)
			}
		}
		needsPosture, matchNeedsPosture := false, false
		for _, kind := range cd.Target {
			p, err := expr.ValidateFields(kind)
			if err != nil {
				return fmt.Errorf("custom checks %s: check %s rule.expression: %w", path, cd.ID, err)
			}
			needsPosture = needsPosture || p
			if match != nil {
				mp, err := match.ValidateFields(kind)
				if err != nil {
					return fmt.Errorf("custom checks %s: check %s rule.match: %w", path, cd.ID, err)
				}
				matchNeedsPosture = matchNeedsPosture || mp
			}
		}
		field := cd.Rule.Field
		if field == "" {
			field = "rule"
		}
		aliases := cd.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		c.Checks = append(c.Checks, Def{
			ID:          cd.ID,
			Aliases:     aliases,
			Group:       cd.Group,
			Level:       nil,
			Severity:    cd.Severity,
			Target:      cd.Target,
			Title:       cd.Title,
			Description: cd.Description,
			Remediation: cd.Remediation,
			Basis:       cd.Basis,
			Custom: &CustomRule{
				Expr:         expr,
				Match:        match,
				Field:        field,
				NeedsPosture: needsPosture,
				MatchPosture: matchNeedsPosture,
			},
		})
		// Register placeholder entries immediately so duplicate IDs/aliases
		// within the same file are caught; rebuildIndex refreshes all slice
		// pointers once appends finish.
		d := &c.Checks[len(c.Checks)-1]
		c.byID[d.ID] = d
		for _, a := range d.Aliases {
			c.byID[a] = d
		}
	}
	c.rebuildIndex()
	return nil
}

// rebuildIndex refreshes c.byID to point into the current c.Checks backing
// array after appends may have reallocated it.
func (c *Catalog) rebuildIndex() {
	c.byID = make(map[string]*Def, len(c.Checks))
	for i := range c.Checks {
		d := &c.Checks[i]
		c.byID[d.ID] = d
		for _, a := range d.Aliases {
			c.byID[a] = d
		}
	}
}

// evalCustomRule applies the match first, so objects it excludes are skipped
// even on a snapshot without posture fields; a match or expression that reads
// posture fields there is unknown.
func evalCustomRule(rule *CustomRule, obj map[string]any, posture bool) judgement {
	roots := map[string]any{"object": obj}
	if rule.Match != nil {
		if rule.MatchPosture && !posture {
			return customUnknown(rule.Field, false)
		}
		m := rule.Match.EvalBool(roots)
		if !m.Decided {
			return customUnknown(rule.Field, m.Withheld)
		}
		if !m.Value {
			return judgement{skip: true}
		}
	}
	if rule.NeedsPosture && !posture {
		return customUnknown(rule.Field, false)
	}
	out := rule.Expr.EvalBool(roots)
	if !out.Decided {
		return customUnknown(rule.Field, out.Withheld)
	}
	if out.Value {
		return judgement{result: ch.Pass}
	}
	return judgement{
		result: ch.Fail,
		evidence: []ch.Evidence{{
			Field:      rule.Field,
			Observed:   false,
			ValueState: ch.Observed,
		}},
	}
}

func customUnknown(field string, withheld bool) judgement {
	if withheld {
		return judgement{
			result: ch.Unknown,
			reason: reasonWithheld,
			evidence: []ch.Evidence{{
				Field:      field,
				ValueState: ch.Withheld,
			}},
		}
	}
	return judgement{
		result: ch.Unknown,
		reason: reasonNotCollected,
		evidence: []ch.Evidence{{
			Field:      field,
			ValueState: ch.NotCollected,
		}},
	}
}

func customPodJudge(rule *CustomRule) judge {
	return func(p *podView) judgement {
		return evalCustomRule(rule, cel.PodObject(p.res, p.spec), p.posture)
	}
}

func customObjectJudge(rule *CustomRule) objectJudge {
	return func(e *env, r *observation.Resource) judgement {
		return evalCustomRule(rule, cel.ResourceObject(r), e.posture)
	}
}
