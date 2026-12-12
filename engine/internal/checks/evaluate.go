package checks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// PostureFieldsMarker is the snapshot's collector.posture_fields value of a
// collector that keeps the posture-only fields (host ports, volume types,
// the Pod OS and probe hosts; engine/docs/input-contract.md 2.10). Without
// it their absence reads as not collected.
const PostureFieldsMarker = "kubeseek-posture-fields/v1"

// SelectionError is a --checks entry that names no check (an input error).
type SelectionError struct{ ID string }

func (e *SelectionError) Error() string { return "unknown check: " + e.ID }

// Input is one run of the checks.
type Input struct {
	Ctx     *observation.Context
	Catalog *Catalog
	// Only lists the check ids or aliases to run; empty runs every check
	Only []string
	// EngineVersion is engine_version (the report engine id)
	EngineVersion string
	// Links are the paths of a linked report (nil without --report)
	Links *Links
	// Frameworks are the framework ids whose controls to decide
	// (--frameworks). They need every check: a control decided from part
	// of its checks would read as decided.
	Frameworks []string
}

// Select resolves ids and aliases to catalog checks in catalog order,
// without repeats; empty selects every check.
func (c *Catalog) Select(only []string) ([]*Def, error) {
	want := map[string]bool{}
	for _, id := range only {
		d := c.Lookup(id)
		if d == nil {
			return nil, &SelectionError{ID: id}
		}
		want[d.ID] = true
	}
	var out []*Def
	for i := range c.Checks {
		if len(only) == 0 || want[c.Checks[i].ID] {
			out = append(out, &c.Checks[i])
		}
	}
	return out, nil
}

// ClusterVersion returns the API server gitVersion from the supplement
// (api_metadata.kubernetes_version), and the PSS minor version the rules
// use: 0 when the version is unknown or outside pssMinMinor..pssMaxMinor.
func ClusterVersion(ctx *observation.Context) (*string, int) {
	if ctx.Supplement == nil {
		return nil, 0
	}
	kv, _ := get(ctx.Supplement.Doc, "api_metadata", "kubernetes_version").(map[string]any)
	if kv["state"] != "PRESENT" {
		return nil, 0
	}
	git, _ := get(kv, "value", "gitVersion").(string)
	if git == "" {
		return nil, 0
	}
	v, err := versions.Parse(git)
	if err != nil || v.Major != 1 || v.Minor < pssMinMinor || v.Minor > pssMaxMinor {
		return &git, 0
	}
	return &git, v.Minor
}

// Evaluate judges the selected checks on the snapshot.
func Evaluate(in Input) (*ch.Results, error) {
	defs, err := in.Catalog.Select(in.Only)
	if err != nil {
		return nil, err
	}
	maps, err := in.Catalog.SelectFrameworks(in.Frameworks)
	if err != nil {
		return nil, err
	}
	if len(maps) > 0 && len(in.Only) > 0 {
		return nil, &FrameworkError{Msg: "--frameworks needs every check: it cannot be used with --checks"}
	}
	snap := in.Ctx.Snapshot
	clusterVersion, minor := ClusterVersion(in.Ctx)
	var pssVersion *string
	if minor != 0 {
		pssVersion = strp(fmt.Sprintf("v1.%d", minor))
	}
	posture := get(snap.Doc, "collector", "posture_fields") == PostureFieldsMarker
	e := newEnv(snap, posture, minor)

	res := &ch.Results{
		Schema:         ch.Format,
		EngineVersion:  in.EngineVersion,
		SnapshotSHA256: in.Ctx.SnapshotSHA,
		ClusterVersion: clusterVersion,
		PSSVersion:     pssVersion,
		CatalogSHA256:  in.Catalog.SHA256,
		Labels:         in.Catalog.Labels,
		Checks:         []ch.Check{},
		Frameworks:     []ch.Framework{},
	}
	if in.Ctx.SupplementSHA != "" {
		res.SupplementSHA256 = strp(in.Ctx.SupplementSHA)
	}
	if in.Links != nil {
		res.ReportSHA256 = strp(in.Links.SHA256)
	}
	var units []*unit
	podsComplete := false
	for _, d := range defs {
		var objects []ch.Object
		var complete bool
		podJudge := judges[d.ID]
		objJudge := objectJudges[d.ID]
		if d.Custom != nil {
			if len(d.Target) == 1 && d.Target[0] == "Pod" {
				podJudge = customPodJudge(d.Custom)
			} else {
				objJudge = customObjectJudge(d.Custom)
			}
		}
		if podJudge != nil {
			if units == nil {
				units, podsComplete = e.podUnits(), e.podTargetsComplete()
			}
			complete = podsComplete
			for _, u := range units {
				if obj, ok := judgeUnit(u, podJudge); ok {
					objects = append(objects, in.Links.link(obj, u.uids))
				}
			}
		} else {
			objects, complete = objectTargets(e, d, objJudge, in.Links)
		}
		c := checkOf(d, objects, complete)
		res.Checks = append(res.Checks, c)
		switch c.Result {
		case ch.Pass:
			res.Summary.Checks.Pass++
		case ch.Fail:
			res.Summary.Checks.Fail++
		case ch.Unknown:
			res.Summary.Checks.Unknown++
		case ch.NotApplicable:
			res.Summary.Checks.NotApplicable++
		}
		res.Summary.Objects.Pass += c.Counts.Pass
		res.Summary.Objects.Fail += c.Counts.Fail
		res.Summary.Objects.Unknown += c.Counts.Unknown
	}
	for _, m := range maps {
		res.Frameworks = append(res.Frameworks, frameworkOf(m, res.Checks))
	}
	return res, nil
}

// objectTargets judges every object of the check's target kinds. RBAC
// objects the API server reconciles (bootstrapRBAC) are not targets.
func objectTargets(e *env, d *Def, j objectJudge, links *Links) ([]ch.Object, bool) {
	var objects []ch.Object
	complete := true
	for _, kind := range d.Target {
		key := targetCollections[kind]
		if key == "" {
			key = customTargetCollections[kind]
		}
		complete = complete && e.complete(key)
		for _, r := range e.byKey[key] {
			if strings.HasPrefix(key, "K8S::"+rbacGroup+"::") && bootstrapRBAC(r) {
				continue
			}
			jd := j(e, r)
			if jd.skip {
				continue
			}
			o := resourceObject(r)
			o.Result, o.Evidence = jd.result, jd.evidence
			if o.Evidence == nil {
				o.Evidence = []ch.Evidence{}
			}
			if jd.result == ch.Unknown {
				o.Reason = strp(jd.reason)
			}
			objects = append(objects, links.link(o, []string{r.Ref.UID}))
		}
	}
	sort.SliceStable(objects, func(i, k int) bool { return lessObject(objects[i], objects[k]) })
	return objects, complete
}

// checkOf builds a check from its judged objects. complete says whether the
// objects are every target (the collections were complete).
func checkOf(d *Def, objects []ch.Object, complete bool) ch.Check {
	c := ch.Check{
		ID: d.ID, Aliases: append([]string{}, d.Aliases...),
		Title: d.Title, Description: d.Description, Remediation: d.Remediation,
		Group: d.Group, Level: d.Level, Severity: d.Severity,
		Basis: append([]ch.Basis{}, d.Basis...), Objects: []ch.Object{}, Mappings: map[string][]string{},
	}
	unknownReason := ""
	for _, o := range objects {
		switch o.Result {
		case ch.Pass:
			c.Counts.Pass++
		case ch.Fail:
			c.Counts.Fail++
		case ch.Unknown:
			c.Counts.Unknown++
			if unknownReason == "" || reasonRank[*o.Reason] < reasonRank[unknownReason] {
				unknownReason = *o.Reason
			}
		}
		c.Objects = append(c.Objects, o)
	}
	result, ok := ch.CheckResult(c.Objects)
	switch {
	case !ok && complete:
		c.Result, c.Reason = ch.NotApplicable, strp(reasonNoObjects)
	case !ok, result == ch.Pass && !complete:
		// a target the collection missed may fail
		c.Result, c.Reason = ch.Unknown, strp(reasonTargetsIncomplete)
	case result == ch.Unknown:
		c.Result, c.Reason = ch.Unknown, strp(unknownReason)
	default:
		c.Result = result
	}
	return c
}

// Encode returns the checks file bytes (indented JSON, newline) and checks
// them against the contract the readers use.
func Encode(r *ch.Results) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	if _, err := ch.Parse(data); err != nil {
		return nil, fmt.Errorf("checks output breaks the contract: %w", err)
	}
	return data, nil
}
