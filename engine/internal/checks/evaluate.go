package checks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// PostureFieldsMarker is the snapshot's collector.posture_fields value of a
// collector that keeps the posture-only fields (host ports, volume types,
// the Pod OS and probe hosts; engine/docs/input-contract.md 2.10). Without
// it their absence reads as not collected.
const PostureFieldsMarker = "kubeseek-posture-fields/v1"

// podCollection is the collection key of Pods.
const podCollection = "K8S::core::Pod"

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
	snap := in.Ctx.Snapshot
	clusterVersion, minor := ClusterVersion(in.Ctx)
	var pssVersion *string
	if minor != 0 {
		pssVersion = strp(fmt.Sprintf("v1.%d", minor))
	}
	posture := get(snap.Doc, "collector", "posture_fields") == PostureFieldsMarker

	var pods []*podView
	for _, r := range snap.Resources {
		if r.Ref.Kind == "Pod" && r.Ref.APIVersion == "v1" {
			pods = append(pods, newPodView(r, posture, minor))
		}
	}
	sort.Slice(pods, func(i, j int) bool {
		a, b := pods[i].res.Ref, pods[j].res.Ref
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.UID < b.UID
	})
	complete := false
	if col := snap.Collections[podCollection]; col != nil {
		complete, _ = col.Decided(func() int { return snap.ObjectsOf(podCollection) })
	}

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
	for _, d := range defs {
		c := checkOf(d, pods, judges[d.ID], complete)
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
	return res, nil
}

func checkOf(d *Def, pods []*podView, j judge, complete bool) ch.Check {
	c := ch.Check{
		ID: d.ID, Aliases: append([]string{}, d.Aliases...),
		Title: d.Title, Description: d.Description, Remediation: d.Remediation,
		Group: d.Group, Level: d.Level, Severity: d.Severity,
		Basis: append([]ch.Basis{}, d.Basis...), Objects: []ch.Object{}, Mappings: map[string][]string{},
	}
	unknownReason := ""
	for _, p := range pods {
		var jd judgement
		if p.blocked != "" {
			reason := reasonNotCollected
			if p.blockedState == ch.Withheld {
				reason = reasonWithheld
			}
			jd = judgement{result: ch.Unknown, reason: reason, evidence: []ch.Evidence{ev("", p.blocked, nil, p.blockedState)}}
		} else {
			jd = j(p)
		}
		o := ch.Object{
			UID: p.res.Ref.UID, Kind: "Pod", Name: p.res.Ref.Name, Result: jd.result,
			Evidence: jd.evidence, Paths: []string{},
		}
		if !p.res.Ref.NamespaceAbsent && p.res.Ref.Namespace != "" {
			o.Namespace = strp(p.res.Ref.Namespace)
		}
		if o.Evidence == nil {
			o.Evidence = []ch.Evidence{}
		}
		switch jd.result {
		case ch.Pass:
			c.Counts.Pass++
		case ch.Fail:
			c.Counts.Fail++
		case ch.Unknown:
			c.Counts.Unknown++
			o.Reason = strp(jd.reason)
			if unknownReason == "" || reasonRank[jd.reason] < reasonRank[unknownReason] {
				unknownReason = jd.reason
			}
		}
		c.Objects = append(c.Objects, o)
	}
	result, ok := ch.CheckResult(c.Objects)
	switch {
	case !ok && complete:
		c.Result, c.Reason = ch.NotApplicable, strp(reasonNoObjects)
	case !ok, result == ch.Pass && !complete:
		// a Pod the collection missed may fail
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
