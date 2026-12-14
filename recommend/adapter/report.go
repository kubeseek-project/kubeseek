// Package adapter reads a scenario report (kubeseek.scenario-report.v1)
// through the contracts wire decoder and keeps only what the recommender
// uses: the T paths and their witness_coverage.fix_points
// (contracts/report/fix-points-v1.json). It never imports the engine.
package adapter

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ReportLimits bound the report decoding. A full report of a large
// cluster is tens of MB with millions of values, so the limits are wider
// than the wire defaults.
var ReportLimits = wire.Limits{MaxBytes: 1 << 30, MaxDepth: 256, MaxVisits: 400_000_000}

// Ref is a Kubernetes object reference as the report writes it.
type Ref struct {
	ClusterID  string `json:"cluster_id,omitempty"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

// Label is "Kind ns/name" (or "Kind name" when cluster scoped).
func (r Ref) Label() string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

// Key identifies the object by API coordinates and UID.
func (r Ref) Key() string {
	return r.Kind + "/" + r.Namespace + "/" + r.Name + "/" + r.UID
}

// Rule is one RBAC policy rule.
type Rule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

// Grant is one (binding, role, rule) that allowed a request.
type Grant struct {
	Binding Ref  `json:"binding"`
	Role    Ref  `json:"role"`
	Rule    Rule `json:"rule"`
}

// Alternative is one way to remove a fix point; all Objects must change
// together (AND).
type Alternative struct {
	Kind     string   `json:"kind"`
	Fix      string   `json:"fix"`
	Objects  []Ref    `json:"objects"`
	Requests []string `json:"requests"`
	Grants   []Grant  `json:"grants,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	// WORKLOAD_SECURITY and NODE_SETTING (engine fix points stage 2): the
	// container, the settings that must all change, the node of a mirror
	// Pod, and the model plan assumption standing for an unobserved setting.
	Container       string   `json:"container,omitempty"`
	Settings        []string `json:"settings,omitempty"`
	StaticPodOfNode string   `json:"static_pod_of_node,omitempty"`
	Assumed         string   `json:"assumed,omitempty"`
	// TOKEN_EXPOSURE (engine fix points stage 3): the Pod of the first counted
	// witness, its ServiceAccount, the automounted token volume and where
	// automount is decided now (pod_spec, service_account, default).
	TokenPod       *Ref   `json:"token_pod,omitempty"`
	ServiceAccount *Ref   `json:"service_account,omitempty"`
	Volume         string `json:"volume,omitempty"`
	GovernedBy     string `json:"governed_by,omitempty"`
	// CLOUD_POD_IDENTITY_ASSOCIATION: the association whose ServiceAccount
	// does not exist.
	Association *PodIdentityAssociation `json:"association,omitempty"`
	// CLOUD_IAM_TRUST: the OIDC provider the role's trust policy trusts, the
	// token audience and the subjects meant to use the role (the
	// ServiceAccounts that name it; empty when none does).
	OIDCProviderARN  string   `json:"oidc_provider_arn,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	IntendedSubjects []string `json:"intended_subjects,omitempty"`
	// EngineKey is the enabler key when the engine reports it.
	EngineKey string `json:"engine_key,omitempty"`
}

// PodIdentityAssociation is an EKS Pod Identity association named by a
// CLOUD_POD_IDENTITY_ASSOCIATION fix point: its ID, the ServiceAccount it
// names (absent from the cluster), the role EKS assumes and, when set, the
// target role the Pod gets.
type PodIdentityAssociation struct {
	ID             string `json:"association_id"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"service_account"`
	RoleARN        string `json:"role_arn"`
	TargetRoleARN  string `json:"target_role_arn,omitempty"`
}

// Point is one fix point: its alternatives are OR.
type Point struct {
	// Covers is the number of witnesses the point removes among those the
	// greedy cut had not yet removed (0 when the cut did not pick it).
	Covers int64
	// CoversTotal is the number of witnesses resting on the point: changing
	// it alone removes them, whatever else is changed. A report before fix
	// points v1 has no such count; it is Covers there.
	CoversTotal int64
	// CutOrder is the place of the point in the greedy cut from 1, 0 when the
	// cut did not pick it.
	CutOrder     int
	Alternatives []Alternative
}

// Path is one T path of a scenario with its fix points.
type Path struct {
	ID                  string // "<scenario id>/<path id>"
	ScenarioID          string
	PathID              string
	ScenarioName        string
	DefinitionRef       string
	ScenarioSHA256      string
	EnumerationComplete bool
	HasFixPoints        bool
	Basis               string
	Witnesses           int64
	Untraced            int64
	WithoutEnabler      int64
	Omitted             int64
	// CutPoints is the number of points of the greedy cut, shown or not.
	CutPoints int64
	// Legacy: the fix points predate contracts/report/fix-points-v1.json
	// (no cut_points): every point is a greedy one and Covers counts only
	// the witnesses the earlier points left.
	Legacy bool
	Points []Point
	// Routes are the T witnesses (candidates) in report order, with what the
	// path likelihood reads from them. Empty when the report carries no
	// candidate detail.
	Routes []Route
}

// Route is one T witness of a path: where the attacker starts, how many
// steps the witness takes and which model assumptions it relies on.
type Route struct {
	LineageID   string
	Entry       Entry
	Steps       int
	Assumptions []string // distinct, sorted
}

// Entry is the starting position of a witness (choices.entry).
type Entry struct {
	Operator   bool   // an API identity acts (choices.entry.operator)
	AuthKind   string // operator.authentication.kind
	AuthState  string // operator.authentication.state
	SourceKind string // entry.source.kind (EXTERNAL, POD_NETWORK, ...)
	// Pod is the Pod the attacker starts in or takes the credential from;
	// nil when the entry names none.
	Pod *Ref
}

// Residual reports why the observed cut of this path is only a lower bound.
func (p *Path) Residual() []string {
	var out []string
	if !p.EnumerationComplete {
		out = append(out, "enumeration_incomplete")
	}
	if p.Untraced > 0 {
		out = append(out, "untraced_witnesses")
	}
	if p.WithoutEnabler > 0 {
		out = append(out, "witnesses_without_enabler")
	}
	if p.Omitted > 0 {
		out = append(out, "omitted_points")
	}
	return out
}

// Report is the part of a scenario report the recommender reads.
type Report struct {
	SHA256           string
	Format           string
	SnapshotSHA256   string
	SupplementSHA256 string // "" when the report has none
	Paths            []*Path
	// TPathsWithoutFixPoints are T paths with no fix_points object.
	TPathsWithoutFixPoints []string
}

// Load reads and decodes a report file.
func Load(path string) (*Report, error) {
	v, raw, err := wire.ReadFile(path, ReportLimits)
	if err != nil {
		return nil, fmt.Errorf("report_invalid: %w", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("report_invalid: document is not an object")
	}
	rep, err := Parse(doc)
	if err != nil {
		return nil, err
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	return rep, nil
}

// Parse extracts the T paths from a decoded report document.
func Parse(doc map[string]any) (*Report, error) {
	rep := &Report{Format: str(doc, "format")}
	if rep.Format != "kubeseek.scenario-report.v1" {
		return nil, fmt.Errorf("report_invalid: format %q, want kubeseek.scenario-report.v1", rep.Format)
	}
	rep.SnapshotSHA256 = str(doc, "snapshot_sha256")
	if rep.SnapshotSHA256 == "" {
		return nil, errors.New("report_invalid: snapshot_sha256 missing")
	}
	rep.SupplementSHA256 = str(doc, "supplement_sha256")
	results, ok := doc["results"].([]any)
	if !ok {
		return nil, errors.New("report_invalid: results must be an array")
	}
	seen := map[string]bool{}
	for i, rv := range results {
		r, ok := rv.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("report_invalid: results[%d] is not an object", i)
		}
		sid := str(r, "id")
		if sid == "" {
			return nil, fmt.Errorf("report_invalid: results[%d].id missing", i)
		}
		if s := str(r, "snapshot_sha256"); s != "" && s != rep.SnapshotSHA256 {
			return nil, fmt.Errorf("report_invalid: result %s snapshot_sha256 differs from the report", sid)
		}
		paths, _ := r["paths"].([]any)
		for j, pv := range paths {
			p, ok := pv.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("report_invalid: %s paths[%d] is not an object", sid, j)
			}
			if !isTrue(p["result"]) {
				continue
			}
			path, err := parsePath(sid, r, p)
			if err != nil {
				return nil, err
			}
			if seen[path.ID] {
				return nil, fmt.Errorf("report_invalid: duplicate path %s", path.ID)
			}
			seen[path.ID] = true
			if !path.HasFixPoints {
				rep.TPathsWithoutFixPoints = append(rep.TPathsWithoutFixPoints, path.ID)
			}
			rep.Paths = append(rep.Paths, path)
		}
	}
	sort.Strings(rep.TPathsWithoutFixPoints)
	return rep, nil
}

func isTrue(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	b, ok := m["value"].(bool)
	return ok && b
}

func parsePath(sid string, r, p map[string]any) (*Path, error) {
	pid := str(p, "id")
	if pid == "" {
		return nil, fmt.Errorf("report_invalid: %s has a path without id", sid)
	}
	path := &Path{
		ID: sid + "/" + pid, ScenarioID: sid, PathID: pid, ScenarioName: str(r, "name"),
		DefinitionRef: str(r, "definition_ref"), ScenarioSHA256: str(r, "scenario_sha256"),
	}
	path.EnumerationComplete, _ = p["enumeration_complete"].(bool)
	cands, _ := p["candidates"].([]any)
	for _, cv := range cands {
		c, ok := cv.(map[string]any)
		if !ok || !isTrue(c["result"]) {
			continue
		}
		path.Routes = append(path.Routes, parseRoute(c))
	}
	wc, _ := p["witness_coverage"].(map[string]any)
	fp, ok := wc["fix_points"].(map[string]any)
	if !ok {
		return path, nil
	}
	path.HasFixPoints = true
	path.Basis = str(fp, "basis")
	var err error
	if _, current := fp["cut_points"]; current {
		// fix points v1: the shape is the contract's
		if err := schema.Validate(schema.SchemaFixPoints, fp); err != nil {
			return nil, fmt.Errorf("report_invalid: %s fix_points: %w", path.ID, err)
		}
		if path.CutPoints, err = count(fp, "cut_points"); err != nil {
			return nil, fmt.Errorf("report_invalid: %s: %w", path.ID, err)
		}
	} else {
		path.Legacy = true
	}
	if path.Witnesses, err = count(fp, "witnesses"); err != nil {
		return nil, fmt.Errorf("report_invalid: %s: %w", path.ID, err)
	}
	if path.Untraced, err = count(fp, "untraced_witnesses"); err != nil {
		return nil, fmt.Errorf("report_invalid: %s: %w", path.ID, err)
	}
	if path.Omitted, err = count(fp, "omitted_points"); err != nil {
		return nil, fmt.Errorf("report_invalid: %s: %w", path.ID, err)
	}
	switch we := fp["without_enabler"].(type) {
	case nil:
	case map[string]any:
		if path.WithoutEnabler, err = count(we, "witnesses"); err != nil {
			return nil, fmt.Errorf("report_invalid: %s without_enabler: %w", path.ID, err)
		}
	default:
		n, ok := wire.AsInt64(we)
		if !ok {
			return nil, fmt.Errorf("report_invalid: %s without_enabler has type %T", path.ID, we)
		}
		path.WithoutEnabler = n
	}
	points, _ := fp["points"].([]any)
	for k, ptv := range points {
		pt, ok := ptv.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("report_invalid: %s points[%d] is not an object", path.ID, k)
		}
		point := Point{}
		if point.Covers, err = count(pt, "covers"); err != nil {
			return nil, fmt.Errorf("report_invalid: %s points[%d]: %w", path.ID, k, err)
		}
		if path.Legacy {
			point.CoversTotal, point.CutOrder = point.Covers, k+1
		} else {
			if point.CoversTotal, err = count(pt, "covers_total"); err != nil {
				return nil, fmt.Errorf("report_invalid: %s points[%d]: %w", path.ID, k, err)
			}
			if n, ok := wire.AsInt64(pt["cut_order"]); ok {
				point.CutOrder = int(n)
			}
		}
		alts, _ := pt["alternatives"].([]any)
		for a, av := range alts {
			am, ok := av.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("report_invalid: %s points[%d].alternatives[%d] is not an object", path.ID, k, a)
			}
			alt, err := parseAlternative(am)
			if err != nil {
				return nil, fmt.Errorf("report_invalid: %s points[%d].alternatives[%d]: %w", path.ID, k, a, err)
			}
			point.Alternatives = append(point.Alternatives, alt)
		}
		if len(point.Alternatives) == 0 {
			return nil, fmt.Errorf("report_invalid: %s points[%d] has no alternatives", path.ID, k)
		}
		path.Points = append(path.Points, point)
	}
	if path.Legacy {
		path.CutPoints = int64(len(path.Points)) + path.Omitted
	}
	return path, nil
}

// CutAlone reports whether changing the point alone removes every observed
// witness of the path, with no witness outside the fix points. A legacy
// report knows it only for a path's single point.
func (p *Path) CutAlone(pt Point) bool {
	if p.Untraced > 0 || p.WithoutEnabler > 0 || p.Witnesses == 0 {
		return false
	}
	if p.Legacy {
		return len(p.Points) == 1 && p.Omitted == 0 && pt.Covers >= p.Witnesses
	}
	return pt.CoversTotal >= p.Witnesses
}

// parseRoute reads one T witness. Steps are the distinct step scopes
// ("p001/s03") of its trace calculations.
func parseRoute(c map[string]any) Route {
	rt := Route{LineageID: str(c, "lineage_id")}
	ch, _ := c["choices"].(map[string]any)
	e, _ := ch["entry"].(map[string]any)
	op, hasOp := e["operator"].(map[string]any)
	auth, _ := op["authentication"].(map[string]any)
	src, _ := e["source"].(map[string]any)
	rt.Entry = Entry{Operator: hasOp, AuthKind: str(auth, "kind"), AuthState: str(auth, "state"), SourceKind: str(src, "kind")}
	ex, _ := e["execution"].(map[string]any)
	np, _ := ex["network_position"].(map[string]any)
	ctl, _ := e["control"].(map[string]any)
	csrc, _ := ctl["source"].(map[string]any)
	for _, pm := range []any{auth["source_pod_ref"], np["pod_ref"], csrc["pod_ref"], src["pod_ref"]} {
		if m, ok := pm.(map[string]any); ok {
			if r := refOf(m); r.Kind == "Pod" && r.Name != "" {
				rt.Entry.Pod = &r
				break
			}
		}
	}
	tr, _ := c["trace"].(map[string]any)
	calcs, _ := tr["calculations"].([]any)
	steps := map[string]bool{}
	for _, xv := range calcs {
		x, _ := xv.(map[string]any)
		scope := str(x, "scope")
		if i := strings.LastIndexByte(scope, '/'); i >= 0 && strings.HasPrefix(scope[i+1:], "s") {
			steps[scope[i+1:]] = true
		}
	}
	rt.Steps = len(steps)
	seen := map[string]bool{}
	uses, _ := c["assumption_uses"].([]any)
	for _, uv := range uses {
		u, _ := uv.(map[string]any)
		if a := str(u, "assumption"); a != "" && !seen[a] {
			seen[a] = true
			rt.Assumptions = append(rt.Assumptions, a)
		}
	}
	sort.Strings(rt.Assumptions)
	return rt
}

func parseAlternative(m map[string]any) (Alternative, error) {
	alt := Alternative{Kind: str(m, "kind"), Fix: str(m, "fix"), EngineKey: str(m, "key")}
	if alt.Kind == "" {
		return alt, errors.New("kind missing")
	}
	objs, _ := m["objects"].([]any)
	for _, ov := range objs {
		om, _ := ov.(map[string]any)
		ref := refOf(om)
		if ref.Kind == "" || ref.Name == "" {
			return alt, errors.New("object without kind/name")
		}
		alt.Objects = append(alt.Objects, ref)
	}
	if len(alt.Objects) == 0 {
		return alt, errors.New("no objects")
	}
	alt.Requests = strs(m["requests"])
	if d, ok := m["detail"].(map[string]any); ok {
		alt.Subject = str(d, "subject")
		gs, _ := d["grants"].([]any)
		for _, gv := range gs {
			gm, _ := gv.(map[string]any)
			bm, _ := gm["binding"].(map[string]any)
			rm, _ := gm["role"].(map[string]any)
			ru, _ := gm["rule"].(map[string]any)
			alt.Grants = append(alt.Grants, Grant{Binding: refOf(bm), Role: refOf(rm), Rule: RuleOf(ru)})
		}
		alt.Container = str(d, "container")
		alt.Settings = strs(d["settings"])
		alt.StaticPodOfNode = str(d, "static_pod_of_node")
		alt.Assumed = str(d, "assumed")
		if m, ok := d["pod"].(map[string]any); ok {
			r := refOf(m)
			alt.TokenPod = &r
		}
		if m, ok := d["service_account"].(map[string]any); ok {
			r := refOf(m)
			alt.ServiceAccount = &r
		}
		alt.Volume = str(d, "volume")
		alt.GovernedBy = str(d, "governed_by")
		alt.OIDCProviderARN = str(d, "oidc_provider_arn")
		alt.Audience = str(d, "audience")
		alt.IntendedSubjects = strs(d["intended_subjects"])
		if alt.Kind == "CLOUD_POD_IDENTITY_ASSOCIATION" {
			alt.Association = &PodIdentityAssociation{ID: str(d, "association_id"), Namespace: str(d, "namespace"),
				ServiceAccount: str(d, "service_account"), RoleARN: str(d, "role_arn"), TargetRoleARN: str(d, "target_role_arn")}
		}
	}
	if a := alt.Association; alt.Kind == "CLOUD_POD_IDENTITY_ASSOCIATION" && (a == nil || a.ID == "" || a.Namespace == "" || a.ServiceAccount == "" || a.RoleARN == "") {
		return alt, errors.New("pod identity association detail missing")
	}
	if alt.Kind == "CLOUD_IAM_TRUST" && (alt.OIDCProviderARN == "" || alt.Audience == "") {
		return alt, errors.New("iam trust detail missing")
	}
	if (alt.Kind == "WORKLOAD_SECURITY" || alt.Kind == "NODE_SETTING") && len(alt.Settings) == 0 {
		return alt, errors.New("settings missing")
	}
	if alt.Kind == "TOKEN_EXPOSURE" && (alt.ServiceAccount == nil || alt.Volume == "") {
		return alt, errors.New("token detail missing")
	}
	return alt, nil
}

// RuleOf reads an RBAC rule object.
func RuleOf(m map[string]any) Rule {
	return Rule{
		APIGroups: strs(m["apiGroups"]), Resources: strs(m["resources"]), ResourceNames: strs(m["resourceNames"]),
		Verbs: strs(m["verbs"]), NonResourceURLs: strs(m["nonResourceURLs"]),
	}
}

func refOf(m map[string]any) Ref {
	return Ref{ClusterID: str(m, "cluster_id"), APIVersion: str(m, "apiVersion"), Kind: str(m, "kind"),
		Namespace: str(m, "namespace"), Name: str(m, "name"), UID: str(m, "uid")}
}

func count(m map[string]any, k string) (int64, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return 0, nil
	}
	n, ok := wire.AsInt64(v)
	if !ok || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", k)
	}
	return n, nil
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Request is a parsed engine request label: "verb group/resource[/sub]
// [in namespace]" or "verb /non-resource-path" (engine requestLabel).
type Request struct {
	Verb            string
	APIGroup        string
	Resource        string // with "/subresource" when present
	Namespace       string
	NonResourcePath string
}

// ParseRequest parses one request label. ok is false for a label it does
// not understand.
func ParseRequest(s string) (Request, bool) {
	verb, rest, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok || verb == "" || rest == "" {
		return Request{}, false
	}
	if strings.HasPrefix(rest, "/") {
		return Request{Verb: verb, NonResourcePath: rest}, true
	}
	res, ns, _ := strings.Cut(rest, " in ")
	r := Request{Verb: verb, Namespace: strings.TrimSpace(ns)}
	// group/resource[/sub]: a core resource has no group, so "pods/exec" is
	// resource pods with subresource exec, and "apps/deployments" is group
	// apps. A group always contains a dot or is one of the well-known
	// dotless groups.
	parts := strings.Split(res, "/")
	switch {
	case len(parts) == 1:
		r.Resource = parts[0]
	case len(parts) == 3:
		r.APIGroup, r.Resource = parts[0], parts[1]+"/"+parts[2]
	case isGroup(parts[0]):
		r.APIGroup, r.Resource = parts[0], parts[1]
	default:
		r.Resource = parts[0] + "/" + parts[1]
	}
	return r, r.Resource != ""
}

var dotlessGroups = map[string]bool{"apps": true, "batch": true, "policy": true, "autoscaling": true, "extensions": true}

func isGroup(s string) bool { return strings.Contains(s, ".") || dotlessGroups[s] }
