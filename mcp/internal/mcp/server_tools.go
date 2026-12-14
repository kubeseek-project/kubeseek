package mcp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// The scan-result tools when the server reads a kubeseek-server (--server):
// the same questions as the local tools, answered from the server's API with
// the object names it resolves from each evaluation's snapshot, plus the risk
// acceptances and the progress of fixes that only the server keeps. The
// answers are the server's documents cut down to what a person asks about;
// nothing is judged here.

var (
	pEvaluation = str("Evaluation id, e.g. 20261214T025243Z-3d8dad. Default: the newest succeeded evaluation")
	pLimit      = func(def, max int) map[string]any {
		return map[string]any{"type": "integer", "minimum": 1, "maximum": max, "description": fmt.Sprintf("At most this many rows (default %d)", def)}
	}
)

var serverResultTools = []*tool{
	{
		Name: "kubeseek_list_results", Title: "Evaluations on the KubeSeek server", ReadOnly: true, group: groupResults,
		Description: "The evaluations the KubeSeek server in the cluster holds, newest first: state (SUCCEEDED, FAILED, RUNNING ...), when, path counts (TRUE = holds, UNKNOWN = undetermined, FALSE), posture check counts and warnings. The other scan-result tools take one of these ids as evaluation; without it they use the newest succeeded one.",
		Input:       obj(nil, map[string]any{"limit": pLimit(20, 200)}),
		handler:     sListResults,
	},
	{
		Name: "kubeseek_scan_summary", Title: "Attack paths of an evaluation, riskiest first", ReadOnly: true, group: groupResults,
		Description: "What an evaluation found: path counts, posture check counts, and one row per path (riskiest TRUE paths first, then UNKNOWN): name, effect, risk score = impact x likelihood, impact severity, where it starts and what it reaches (object names), why it is undetermined, and whether an approved exception accepts it. Filters narrow the rows. " +
			"TRUE means reachable with the collected settings and permissions; it does not mean an attack happened.",
		Input: obj(nil, map[string]any{
			"evaluation": pEvaluation, "scenario": strList("Only these scenario ids"),
			"namespace":     str("Only paths that touch an object of this namespace"),
			"severity":      map[string]any{"type": "array", "items": enum("", "critical", "high", "medium", "low"), "description": "Only paths of these impact severities"},
			"value":         map[string]any{"type": "array", "items": enum("", "true", "unknown", "false", "all"), "description": "Path verdicts to include (default true, unknown)"},
			"search":        str("Only paths whose id, name, effect, reason or object contains this text"),
			"include_infra": boolean("Also list TRUE paths that start only from node infrastructure (CNI, kube-proxy, monitoring DaemonSets with host access); left out and counted by default, as kubeseek report does"),
			"limit":         pLimit(50, 1000), "lang": pLang,
		}),
		handler: sScanSummary,
	},
	{
		Name: "kubeseek_explain_path", Title: "Explain one attack path and how to cut it", ReadOnly: true, group: groupResults,
		Description: "One path in detail: verdict and effect, the route (start, through, reaches) with object names, every observed connection, the assumptions it relies on, why it is undetermined when UNKNOWN, how completely the witnesses were kept, where it can be cut (fix points), whether an exception accepts it, " +
			"and the action recommendation: risk = impact x likelihood with their factors, residual limits, for each criterion (risk, service impact, blocking effect, ease) the first-ranked candidates and how sure the ranking is, each candidate's description, objects, settings, requests it cuts, limitations, kubectl commands to look at the objects, and the fix's progress if someone recorded it.",
		Input: obj([]string{"scenario_id", "path_id"}, map[string]any{
			"evaluation": pEvaluation, "scenario_id": pScenario, "path_id": pPath,
			"criterion": enum("Only this criterion, with its first three ranks", "risk", "service-impact", "blocking-effect", "ease"),
			"lang":      pLang,
		}),
		handler: sExplainPath,
	},
	{
		Name: "kubeseek_posture_checks", Title: "Posture checks of an evaluation", ReadOnly: true, group: groupResults,
		Description: "The configuration checks (Pod Security Standards, RBAC, network and other groups): counts, then the checks that fail or could not be decided with severity, the TRUE paths their failing objects lie on, remediation text and basis. With check_id: one check and its objects with the observed values. With framework: ISMS-P or NIST 800-53 control results (reference only, not a compliance verdict).",
		Input: obj(nil, map[string]any{
			"evaluation": pEvaluation, "check_id": str("One check (id or alias) with its objects"),
			"result": map[string]any{"type": "array", "items": enum("", "fail", "unknown", "pass", "na", "all"), "description": "Results to show (default fail, unknown)"},
			"group":  str("Check group, e.g. pod-security, rbac, network"), "level": enum("PSS level", "baseline", "restricted"),
			"severity":  map[string]any{"type": "array", "items": enum("", "high", "medium", "low")},
			"namespace": str("With check_id: objects of this namespace (- for cluster-scoped)"),
			"search":    str("With check_id: objects whose kind, namespace or name contains this text"),
			"framework": enum("Control results of this framework", "isms-p", "nist-800-53"),
			"limit":     pLimit(100, 1000), "lang": pLang,
		}),
		handler: sPostureChecks,
	},
	{
		Name: "kubeseek_compare_results", Title: "What changed between two evaluations", ReadOnly: true, group: groupResults,
		Description: "Compare two succeeded evaluations of the same cluster: paths that newly hold (NEW), no longer hold (RESOLVED), still hold (KEPT), got decided or became UNKNOWN, with the objects of their connections that changed; object changes; posture checks newly failing or resolved. Default: the newest succeeded evaluation against the one before it.",
		Input: obj(nil, map[string]any{
			"old": str("Older evaluation id (default: the one before new)"), "new": str("Newer evaluation id (default: the newest succeeded)"),
			"limit": pLimit(100, 1000), "lang": pLang,
		}),
		handler: sCompare,
	},
	{
		Name: "kubeseek_list_assets", Title: "Objects of an evaluation's snapshot", ReadOnly: true, group: groupResults,
		Description: "The Kubernetes objects the evaluation collected (kind, namespace, name, uid, labels, owners, node, service account) and which kinds were not read completely. With uid: that object and the posture checks it fails.",
		Input: obj(nil, map[string]any{
			"evaluation": pEvaluation, "uid": str("One object by uid"), "kind": str("Only these kinds, e.g. Pod,Deployment"),
			"namespace": str("Only this namespace (- for cluster-scoped)"), "search": str("Only objects whose kind, namespace, name, uid or label contains this text"),
			"limit": pLimit(100, 2000), "lang": pLang,
		}),
		handler: sAssets,
	},
	{
		Name: "kubeseek_list_exceptions", Title: "Risk acceptances", ReadOnly: true, group: groupResults,
		Description: "The risk acceptances (exceptions) recorded on the server: which path or posture check they accept, the conditions, reason, who state (PENDING, APPROVED, REVOKED, EXPIRED) and until when. An accepted path still holds; it is accepted, not fixed.",
		Input: obj(nil, map[string]any{
			"status": map[string]any{"type": "array", "items": enum("", "pending", "approved", "revoked", "expired"), "description": "Only these effective states (default all)"},
		}),
		handler: sExceptions,
	},
	{
		Name: "kubeseek_remediation_status", Title: "Progress of recommended fixes", ReadOnly: true, group: groupResults,
		Description: "The progress people recorded for recommended fixes (OPEN, IN_PROGRESS, REPORTED_DONE) with notes. Reported done is not a verdict: only the next evaluation shows whether the paths were cut.",
		Input: obj(nil, map[string]any{
			"status": map[string]any{"type": "array", "items": enum("", "open", "in_progress", "reported_done")},
		}),
		handler: sRemediations,
	},
}

// ---- helpers ----

type nameRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

func sstr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func short(uid string) string {
	if len(uid) > 8 {
		return uid[:8]
	}
	return uid
}

// loc picks one language of a {ko, en} text.
func loc(v any, lang string) string {
	m, ok := v.(map[string]any)
	if !ok {
		return sstr(v)
	}
	other := "en"
	if lang == "en" {
		other = "ko"
	}
	if s := sstr(m[lang]); s != "" {
		return s
	}
	return sstr(m[other])
}

func (a *App) langFor(l string) (string, error) {
	if l == "" {
		l = a.cfg.Lang
	}
	if l == "" {
		return "ko", nil
	}
	return l, oneOf("lang", l, "ko", "en")
}

// endLabel names a connection end: Kind namespace/name from the snapshot,
// else its own fields.
func endLabel(e map[string]any, names map[string]nameRef) string {
	kind, uid := sstr(e["kind"]), sstr(e["uid"])
	s := ""
	if n, ok := names[uid]; ok && n.Name != "" {
		k := n.Kind
		if k == "" {
			k = kind
		}
		s = k + " " + n.Name
		if n.Namespace != "" {
			s = k + " " + n.Namespace + "/" + n.Name
		}
	} else if uid != "" {
		s = kind + " uid:" + short(uid)
	} else {
		var parts []string
		for k, v := range e {
			if k != "kind" && k != "assumed" {
				parts = append(parts, k+"="+sstr(v))
			}
		}
		sort.Strings(parts)
		s = strings.TrimSpace(kind + " " + strings.Join(parts, ","))
	}
	if c := sstr(e["container"]); c != "" && s != "" {
		s += " (container " + c + ")"
	}
	if as := sstr(e["assumed"]); as != "" {
		s += " (assumed: " + as + ")"
	}
	return s
}

func refLabel(v any, names map[string]nameRef) string {
	switch x := v.(type) {
	case map[string]any:
		return endLabel(x, names)
	case string:
		if n, ok := names[x]; ok && n.Name != "" {
			if n.Namespace != "" {
				return n.Kind + " " + n.Namespace + "/" + n.Name
			}
			return n.Kind + " " + n.Name
		}
		return x
	}
	return sstr(v)
}

func endNamespace(v any, names map[string]nameRef) string {
	switch x := v.(type) {
	case map[string]any:
		if n, ok := names[sstr(x["uid"])]; ok {
			return n.Namespace
		}
		return sstr(x["namespace"])
	case string:
		return names[x].Namespace
	}
	return ""
}

func addUnique(list []string, s string) []string {
	if s == "" { // an end the connection does not have (HOST_ROOT has no target)
		return list
	}
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

func capList(list []string, n int) []string {
	if len(list) > n {
		return append(list[:n:n], fmt.Sprintf("... %d more", len(list)-n))
	}
	return list
}

func lowerSet(vals []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range vals {
		m[strings.ToLower(v)] = true
	}
	return m
}

func asMaps(v any) []map[string]any {
	arr, _ := v.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func asStrings(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, sstr(x))
	}
	return out
}

// recDoc is the action recommendation of an evaluation, indexed.
type recDoc struct {
	paths map[string]map[string]any // path_id -> path_result
	cands map[string]map[string]any // key -> candidate
	notes map[string]any            // limitation_notes
}

func (a *App) recommendations(eval string) (*recDoc, error) {
	var doc map[string]any
	if err := a.api.getJSON("/evaluations/"+eval+"/recommendations", nil, true, &doc); err != nil {
		var te *toolError
		if asToolError(err, &te) && te.Code == "E-NOT-FOUND" {
			return nil, nil // an evaluation without recommendation
		}
		return nil, err
	}
	r := &recDoc{paths: map[string]map[string]any{}, cands: map[string]map[string]any{}}
	for _, p := range asMaps(doc["path_results"]) {
		r.paths[sstr(p["path_id"])] = p
	}
	for _, c := range asMaps(doc["candidates"]) {
		r.cands[sstr(c["key"])] = c
	}
	r.notes, _ = doc["limitation_notes"].(map[string]any)
	return r, nil
}

func asToolError(err error, te **toolError) bool {
	t, ok := err.(*toolError)
	if ok {
		*te = t
	}
	return ok
}

func riskOf(pr map[string]any) (int, string) {
	risk, _ := pr["risk"].(map[string]any)
	imp, _ := pr["impact"].(map[string]any)
	score := -1
	if f, ok := risk["score"].(float64); ok {
		score = int(f)
	}
	return score, sstr(imp["severity"])
}

// ---- handlers ----

func sListResults(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Limit int `json:"limit"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Limit == 0 {
		in.Limit = 20
	}
	evs, err := a.api.evaluations(in.Limit)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range evs {
		row := map[string]any{}
		for _, k := range []string{"id", "state", "trigger", "phase", "progress", "created_at", "finished_at", "collected_at", "cluster_id", "error", "summary", "warnings"} {
			if v, ok := e[k]; ok && v != nil && v != "" {
				row[k] = v
			}
		}
		out = append(out, row)
	}
	return map[string]any{"source": "kubeseek-server", "evaluations": out}, nil
}

type pathRow struct {
	Scenario   string   `json:"scenario"`
	Path       string   `json:"path"`
	Name       string   `json:"name"`
	Value      string   `json:"value"`
	Effect     string   `json:"effect,omitempty"`
	Risk       *int     `json:"risk_score,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	Starts     []string `json:"starts,omitempty"`
	Targets    []string `json:"targets,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	Acceptance string   `json:"acceptance,omitempty"`
	StartScope string   `json:"start_scope,omitempty"` // node_infrastructure when every start is
}

func sScanSummary(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Evaluation   string   `json:"evaluation"`
		Scenario     []string `json:"scenario"`
		Namespace    string   `json:"namespace"`
		Severity     []string `json:"severity"`
		Value        []string `json:"value"`
		Search       string   `json:"search"`
		IncludeInfra bool     `json:"include_infra"`
		Limit        int      `json:"limit"`
		Lang         string   `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	for _, s := range in.Severity {
		if err := oneOf("severity", s, "critical", "high", "medium", "low"); err != nil {
			return nil, err
		}
	}
	for _, v := range in.Value {
		if err := oneOf("value", v, "true", "unknown", "false", "all"); err != nil {
			return nil, err
		}
	}
	if _, err := a.langFor(in.Lang); err != nil {
		return nil, err
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	if len(in.Value) == 0 {
		in.Value = []string{"true", "unknown"}
	}
	values, sevs, scens := lowerSet(in.Value), lowerSet(in.Severity), lowerSet(in.Scenario)
	eval, err := a.api.evaluation(in.Evaluation)
	if err != nil {
		return nil, err
	}
	var head map[string]any
	if err := a.api.getJSON("/evaluations/"+eval, nil, false, &head); err != nil {
		return nil, err
	}
	var list struct {
		Paths      []map[string]any          `json:"paths"`
		Names      map[string]nameRef        `json:"names"`
		Acceptance map[string]map[string]any `json:"acceptance"`
	}
	if err := a.api.getJSON("/evaluations/"+eval+"/paths", nil, true, &list); err != nil {
		return nil, err
	}
	rec, err := a.recommendations(eval)
	if err != nil {
		return nil, err
	}
	search := strings.ToLower(in.Search)
	var rows []pathRow
	infraHidden := 0
	for _, p := range list.Paths {
		v := strings.ToLower(sstr(p["value"]))
		if !values["all"] && !values[v] {
			continue
		}
		if len(scens) > 0 && !scens[strings.ToLower(sstr(p["scenario"]))] {
			continue
		}
		key := sstr(p["scenario"]) + "/" + sstr(p["path"])
		row := pathRow{Scenario: sstr(p["scenario"]), Path: sstr(p["path"]), Name: sstr(p["name"]), Value: sstr(p["value"]),
			Effect: sstr(p["effect"]), Reasons: asStrings(p["reasons"])}
		if rec != nil {
			if pr, ok := rec.paths[key]; ok {
				score, sev := riskOf(pr)
				if score >= 0 {
					row.Risk = &score
				}
				row.Severity = sev
				if ss, ok := pr["start_scope"].(map[string]any); ok && ss["scope"] == "node_infrastructure" {
					row.StartScope = "node_infrastructure"
				}
			}
		}
		if row.StartScope != "" && !in.IncludeInfra {
			infraHidden++
			continue
		}
		if len(sevs) > 0 && !sevs[strings.ToLower(row.Severity)] {
			continue
		}
		touches := false
		for _, c := range asMaps(p["connections"]) {
			row.Starts = addUnique(row.Starts, refLabel(c["source"], list.Names))
			row.Targets = addUnique(row.Targets, refLabel(c["target"], list.Names))
			ends := append([]any{c["source"], c["target"]}, asAny(c["via"])...)
			for _, e := range ends {
				if in.Namespace != "" && endNamespace(e, list.Names) == in.Namespace {
					touches = true
				}
			}
		}
		if in.Namespace != "" && !touches {
			continue
		}
		if acc, ok := list.Acceptance[key]; ok {
			row.Acceptance = sstr(acc["state"])
		}
		if search != "" {
			hay := strings.ToLower(strings.Join(append(append(append([]string{key, row.Name, row.Effect}, row.Reasons...), row.Starts...), row.Targets...), " "))
			if !strings.Contains(hay, search) {
				continue
			}
		}
		row.Starts, row.Targets = capList(row.Starts, 5), capList(row.Targets, 5)
		rows = append(rows, row)
	}
	order := map[string]int{"TRUE": 0, "UNKNOWN": 1, "FALSE": 2}
	sort.SliceStable(rows, func(i, j int) bool {
		if order[rows[i].Value] != order[rows[j].Value] {
			return order[rows[i].Value] < order[rows[j].Value]
		}
		ri, rj := -1, -1
		if rows[i].Risk != nil {
			ri = *rows[i].Risk
		}
		if rows[j].Risk != nil {
			rj = *rows[j].Risk
		}
		if ri != rj {
			return ri > rj
		}
		return rows[i].Scenario+"/"+rows[i].Path < rows[j].Scenario+"/"+rows[j].Path
	})
	total := len(rows)
	if len(rows) > in.Limit {
		rows = rows[:in.Limit]
	}
	if rows == nil {
		rows = []pathRow{}
	}
	out := map[string]any{"source": "kubeseek-server", "evaluation": eval, "collected_at": head["collected_at"], "cluster_id": head["cluster_id"],
		"summary": head["summary"], "paths": rows, "total": total, "truncated": total > len(rows)}
	if rec == nil {
		out["note"] = "this evaluation has no action recommendation: no risk scores"
	}
	if infraHidden > 0 {
		out["node_infrastructure_paths_left_out"] = infraHidden
		out["node_infrastructure_note"] = "TRUE paths that start only from node infrastructure components (they need host access to work); include_infra lists them"
	}
	if w, ok := head["warnings"]; ok {
		out["warnings"] = w
	}
	return out, nil
}

func asAny(v any) []any {
	arr, _ := v.([]any)
	return arr
}

var criterionIDs = map[string]string{"risk": "RISK", "service-impact": "SERVICE_IMPACT", "blocking-effect": "BLOCKING_EFFECT", "ease": "EASE"}

func sExplainPath(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Evaluation string `json:"evaluation"`
		ScenarioID string `json:"scenario_id"`
		PathID     string `json:"path_id"`
		Criterion  string `json:"criterion"`
		Lang       string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if !reScenario.MatchString(in.ScenarioID) || !reScenario.MatchString(in.PathID) {
		return nil, &invalidParams{msg: "scenario_id and path_id are required, e.g. KubeSeek-015 and p002"}
	}
	if in.Criterion != "" {
		if err := oneOf("criterion", in.Criterion, "risk", "service-impact", "blocking-effect", "ease"); err != nil {
			return nil, err
		}
	}
	lang, err := a.langFor(in.Lang)
	if err != nil {
		return nil, err
	}
	eval, err := a.api.evaluation(in.Evaluation)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Path       map[string]any     `json:"path"`
		Names      map[string]nameRef `json:"names"`
		Acceptance map[string]any     `json:"acceptance"`
	}
	if err := a.api.getJSON("/evaluations/"+eval+"/paths/"+url.PathEscape(in.ScenarioID)+"/"+url.PathEscape(in.PathID), nil, true, &doc); err != nil {
		return nil, err
	}
	p := doc.Path
	key := sstr(p["scenario"]) + "/" + sstr(p["path"])
	out := map[string]any{"source": "kubeseek-server", "evaluation": eval, "scenario": p["scenario"], "path": p["path"], "name": p["name"],
		"value": p["value"], "effect": p["effect"], "definition_ref": p["definition_ref"]}
	if v, ok := p["assumptions"]; ok {
		out["assumptions"] = v
	}
	if r := asStrings(p["reasons"]); len(r) > 0 {
		out["unknown_reasons"] = r
	}
	if v, ok := p["witness_retention"]; ok {
		out["witness_retention"] = v
	}
	var starts, vias, targets []string
	var conns []map[string]any
	all := asMaps(p["connections"])
	for i, c := range all {
		src, dst := refLabel(c["source"], doc.Names), refLabel(c["target"], doc.Names)
		starts, targets = addUnique(starts, src), addUnique(targets, dst)
		var via []string
		for _, v := range asAny(c["via"]) {
			l := refLabel(v, doc.Names)
			via = append(via, l)
			vias = addUnique(vias, l)
		}
		if i < 40 {
			row := map[string]any{"source": src, "target": dst, "effect": c["effect"]}
			if len(via) > 0 {
				row["via"] = via
			}
			if as := asStrings(c["assumptions"]); len(as) > 0 {
				row["assumptions"] = as
			}
			conns = append(conns, row)
		}
	}
	out["route"] = map[string]any{"starts": capList(starts, 10), "through": capList(vias, 10), "reaches": capList(targets, 10)}
	out["connections"] = conns
	if len(all) > len(conns) {
		out["connections_total"] = len(all)
	}
	if fp, ok := p["fix_points"]; ok {
		if b, _ := json.Marshal(fp); len(b) <= 60<<10 {
			out["fix_points"] = fp
		} else {
			out["fix_points_note"] = fmt.Sprintf("fix points are %d KiB; the recommendation candidates below name the same cuts", len(b)>>10)
		}
	}
	if doc.Acceptance != nil {
		out["acceptance"] = doc.Acceptance
	}
	rec, err := a.recommendations(eval)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		out["recommendation_note"] = "this evaluation has no action recommendation"
		return out, nil
	}
	pr, ok := rec.paths[key]
	if !ok {
		out["recommendation_note"] = "no action recommendation for this path (only TRUE paths get one)"
		return out, nil
	}
	recOut := map[string]any{}
	for _, k := range []string{"risk", "impact", "likelihood", "witnesses", "points", "cut_points", "residual", "start_scope"} {
		if v, ok := pr[k]; ok {
			recOut[k] = v
		}
	}
	keys := []string{}
	var crits []map[string]any
	for _, c := range asMaps(pr["criteria"]) {
		id := sstr(c["criterion"])
		if in.Criterion != "" && id != criterionIDs[in.Criterion] {
			continue
		}
		row := map[string]any{"criterion": id, "label": c["label"], "top_candidates": c["top_candidates"]}
		if sr, ok := c["selection_reason"].(map[string]any); ok {
			row["status"] = sr["status"]
		}
		if l := asStrings(c["limitations"]); len(l) > 0 {
			row["limitations"] = l
		}
		if in.Criterion != "" {
			ranked := asAny(c["ranked"])
			if len(ranked) > 3 {
				ranked = ranked[:3]
			}
			row["ranked"] = ranked
			row["metric_order"], row["metric_values"] = c["metric_order"], c["metric_values"]
			for _, r := range ranked {
				for _, k := range asStrings(r) {
					keys = addUnique(keys, k)
				}
			}
		}
		for _, k := range asStrings(c["top_candidates"]) {
			keys = addUnique(keys, k)
		}
		crits = append(crits, row)
	}
	recOut["criteria"] = crits
	var progress map[string]map[string]any
	var rems struct {
		Remediations []map[string]any `json:"remediations"`
	}
	if err := a.api.getJSON("/remediations", nil, false, &rems); err == nil {
		progress = map[string]map[string]any{}
		for _, r := range rems.Remediations {
			progress[sstr(r["key"])] = r
		}
	}
	var cands []map[string]any
	used := map[string]bool{}
	for _, k := range keys {
		c, ok := rec.cands[k]
		if !ok {
			continue
		}
		cs := candidateSummary(c)
		if r, ok := progress[k]; ok {
			cs["progress"] = map[string]any{"status": r["status"], "note": r["note"], "updated_at": r["updated_at"]}
		}
		for _, l := range asStrings(c["limitations"]) {
			used[l] = true
		}
		cands = append(cands, cs)
	}
	recOut["candidates"] = cands
	for _, l := range asStrings(pr["residual"]) {
		used[l] = true
	}
	notes := map[string]string{}
	for l := range used {
		if n, ok := rec.notes[l]; ok {
			notes[l] = loc(n, lang)
		}
	}
	if len(notes) > 0 {
		recOut["limitation_notes"] = notes
	}
	out["recommendation"] = recOut
	return out, nil
}

// candidateSummary keeps what a person acts on and adds the kubectl lines
// to look at the objects concerned.
func candidateSummary(c map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"key", "family", "fix_kind", "fix", "description", "requests", "identities", "limitations", "assumed"} {
		if v, ok := c[k]; ok && v != nil && v != "" {
			out[k] = v
		}
	}
	var objs, cmds []string
	for _, t := range append(asMaps(c["targets"]), asMaps(c["alternative"])...) {
		kind, ns, name := sstr(t["kind"]), sstr(t["namespace"]), sstr(t["name"])
		if kind == "" || name == "" {
			continue
		}
		label := kind + " " + name
		cmd := "kubectl get " + strings.ToLower(kind) + " " + name
		if ns != "" {
			label = kind + " " + ns + "/" + name
			cmd += " -n " + ns
		}
		if len(objs) < 10 {
			objs = addUnique(objs, label)
			cmds = addUnique(cmds, cmd+" -o yaml")
		}
	}
	if len(objs) > 0 {
		out["objects"], out["check_commands"] = objs, cmds
	}
	var changes []map[string]any
	for _, ch := range asMaps(c["changes"]) {
		row := map[string]any{"mode": ch["mode"]}
		if o, ok := ch["object"].(map[string]any); ok {
			row["object"] = strings.TrimSpace(sstr(o["kind"]) + " " + strings.Trim(sstr(o["namespace"])+"/"+sstr(o["name"]), "/"))
		}
		for _, k := range []string{"settings", "node", "observed", "limitations"} {
			if v, ok := ch[k]; ok {
				row[k] = v
			}
		}
		if len(changes) < 10 {
			changes = append(changes, row)
		}
	}
	if len(changes) > 0 {
		out["changes"] = changes
	}
	if ps := asMaps(c["paths"]); len(ps) > 0 {
		out["paths_affected"] = len(ps)
	}
	return out
}

func sPostureChecks(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Evaluation string   `json:"evaluation"`
		CheckID    string   `json:"check_id"`
		Result     []string `json:"result"`
		Group      string   `json:"group"`
		Level      string   `json:"level"`
		Severity   []string `json:"severity"`
		Namespace  string   `json:"namespace"`
		Search     string   `json:"search"`
		Framework  string   `json:"framework"`
		Limit      int      `json:"limit"`
		Lang       string   `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	lang, err := a.langFor(in.Lang)
	if err != nil {
		return nil, err
	}
	for _, r := range in.Result {
		if err := oneOf("result", r, "fail", "unknown", "pass", "na", "all"); err != nil {
			return nil, err
		}
	}
	for _, s := range in.Severity {
		if err := oneOf("severity", s, "high", "medium", "low"); err != nil {
			return nil, err
		}
	}
	if in.Level != "" {
		if err := oneOf("level", in.Level, "baseline", "restricted"); err != nil {
			return nil, err
		}
	}
	if (in.Namespace != "" || in.Search != "") && in.CheckID == "" {
		return nil, &invalidParams{msg: "namespace and search apply with check_id"}
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	eval, err := a.api.evaluation(in.Evaluation)
	if err != nil {
		return nil, err
	}
	results := lowerSet(in.Result)
	if len(results) == 0 {
		results = map[string]bool{"fail": true, "unknown": true}
	}
	if results["na"] {
		results["not_applicable"] = true
	}
	base := "/evaluations/" + eval + "/checks"
	switch {
	case in.CheckID != "":
		if err := flagValue("check_id", in.CheckID, false); err != nil {
			return nil, err
		}
		q := url.Values{"limit": {fmt.Sprint(in.Limit)}}
		if len(in.Result) == 1 && in.Result[0] != "all" && in.Result[0] != "na" {
			q.Set("result", strings.ToUpper(in.Result[0]))
		}
		if in.Namespace != "" {
			ns := in.Namespace
			if ns == "-" {
				ns = ""
			}
			q.Set("ns", ns)
		}
		if in.Search != "" {
			q.Set("q", in.Search)
		}
		var doc map[string]any
		if err := a.api.getJSON(base+"/"+url.PathEscape(in.CheckID), q, true, &doc); err != nil {
			return nil, err
		}
		out := map[string]any{"source": "kubeseek-server", "evaluation": eval, "total": doc["total"], "objects": doc["objects"],
			"namespaces": doc["namespaces"], "controls": doc["controls"]}
		if row, ok := doc["check"].(map[string]any); ok {
			out["check"] = checkRow(row, lang, doc, true)
		}
		return out, nil
	case in.Framework != "":
		if err := oneOf("framework", in.Framework, "isms-p", "nist-800-53"); err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := a.api.getJSON(base+"/frameworks/"+in.Framework, nil, true, &doc); err != nil {
			return nil, err
		}
		fw, _ := doc["framework"].(map[string]any)
		var ctrls []map[string]any
		for _, c := range asMaps(fw["controls"]) {
			r := strings.ToLower(sstr(c["result"]))
			if !results["all"] && !results[r] {
				continue
			}
			ctrls = append(ctrls, map[string]any{"id": c["id"], "title": loc(c["title"], lang), "result": c["result"], "checks": c["checks"]})
		}
		total := len(ctrls)
		if len(ctrls) > in.Limit {
			ctrls = ctrls[:in.Limit]
		}
		return map[string]any{"source": "kubeseek-server", "evaluation": eval, "framework": fw["id"], "version": fw["version"],
			"title": loc(fw["title"], lang), "summary": fw["summary"], "controls": ctrls, "total": total,
			"note": "reference mapping of the engine's check results; not a compliance verdict"}, nil
	}
	var doc map[string]any
	if err := a.api.getJSON(base, nil, true, &doc); err != nil {
		return nil, err
	}
	sevs := lowerSet(in.Severity)
	var rows []map[string]any
	for _, c := range asMaps(doc["checks"]) {
		if !results["all"] && !results[strings.ToLower(sstr(c["result"]))] {
			continue
		}
		if in.Group != "" && sstr(c["group"]) != in.Group {
			continue
		}
		if in.Level != "" && sstr(c["level"]) != in.Level {
			continue
		}
		if len(sevs) > 0 && !sevs[strings.ToLower(sstr(c["severity"]))] {
			continue
		}
		rows = append(rows, checkRow(c, lang, doc, false))
	}
	sevOrder := map[string]int{"HIGH": 0, "MEDIUM": 1, "LOW": 2}
	sort.SliceStable(rows, func(i, j int) bool {
		return sevOrder[sstr(rows[i]["severity"])] < sevOrder[sstr(rows[j]["severity"])]
	})
	total := len(rows)
	if len(rows) > in.Limit {
		rows = rows[:in.Limit]
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	return map[string]any{"source": "kubeseek-server", "evaluation": eval, "summary": doc["summary"], "tallies": doc["tallies"],
		"acceptance": doc["acceptance"], "checks": rows, "total": total, "truncated": total > len(rows)}, nil
}

// checkRow is one check in the asked language.
func checkRow(c map[string]any, lang string, doc map[string]any, full bool) map[string]any {
	row := map[string]any{"id": c["id"], "title": loc(c["title"], lang), "group": c["group"], "severity": c["severity"],
		"result": c["result"], "counts": c["counts"], "remediation": loc(c["remediation"], lang)}
	if l := sstr(c["level"]); l != "" {
		row["level"] = l
	}
	if r := sstr(c["reason"]); r != "" {
		row["reason"] = r
		if labels, ok := doc["labels"].(map[string]any); ok {
			if rs, ok := labels["reasons"].(map[string]any); ok {
				if t := loc(rs[r], lang); t != "" {
					row["reason_text"] = t
				}
			}
		}
	}
	paths := asStrings(c["paths"])
	if len(paths) > 0 {
		row["true_paths"] = capList(paths, 10)
	}
	if n, ok := c["infrastructure"].(float64); ok && n > 0 {
		row["infrastructure_objects"] = n
	}
	if v, ok := c["acceptance"]; ok {
		row["acceptance"] = v
	}
	var basis []string
	for _, b := range asMaps(c["basis"]) {
		basis = append(basis, strings.TrimSpace(sstr(b["source"])+" "+sstr(b["control"])+" "+sstr(b["section"])))
	}
	if len(basis) > 0 {
		row["basis"] = basis
	}
	if full {
		row["description"] = loc(c["description"], lang)
		row["aliases"] = c["aliases"]
		row["mappings"] = c["mappings"]
	}
	return row
}

func sCompare(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Old   string `json:"old"`
		New   string `json:"new"`
		Limit int    `json:"limit"`
		Lang  string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	lang, err := a.langFor(in.Lang)
	if err != nil {
		return nil, err
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	for _, id := range []string{in.Old, in.New} {
		if id != "" && !reEvalID.MatchString(id) {
			return nil, &invalidParams{msg: fmt.Sprintf("%q is not an evaluation id", id)}
		}
	}
	if in.Old == "" || in.New == "" {
		ids, err := a.api.succeeded(100)
		if err != nil {
			return nil, err
		}
		if in.New == "" && len(ids) > 0 {
			in.New = ids[0]
		}
		if in.Old == "" {
			for i, id := range ids {
				if id == in.New && i+1 < len(ids) {
					in.Old = ids[i+1]
				}
			}
		}
		if in.Old == "" || in.New == "" {
			return nil, &toolError{Code: "E-NOT-FOUND", Message: "fewer than two succeeded evaluations to compare"}
		}
	}
	var doc map[string]any
	if err := a.api.getJSON("/comparisons", url.Values{"base": {in.Old}, "head": {in.New}}, true, &doc); err != nil {
		return nil, err
	}
	paths := asMaps(doc["paths"])
	order := map[string]int{"NEW": 0, "BECAME_UNKNOWN": 1, "KEPT": 2, "RESOLVED": 3, "DECIDED": 4, "OUT_OF_SCOPE": 5}
	sort.SliceStable(paths, func(i, j int) bool { return order[sstr(paths[i]["change"])] < order[sstr(paths[j]["change"])] })
	total := len(paths)
	if len(paths) > in.Limit {
		paths = paths[:in.Limit]
	}
	out := map[string]any{"source": "kubeseek-server", "old": doc["base"], "new": doc["head"], "counts": doc["counts"], "paths": paths,
		"paths_total": total, "warnings": doc["warnings"]}
	if as, ok := doc["assets"].(map[string]any); ok {
		ch := asAny(as["changes"])
		if len(ch) > in.Limit {
			ch = ch[:in.Limit]
		}
		out["objects"] = map[string]any{"counts": as["counts"], "changes": ch}
	}
	if cs, ok := doc["checks"].(map[string]any); ok {
		titles, _ := cs["titles"].(map[string]any)
		chk := map[string]any{"counts": cs["counts"], "catalog_changed": cs["catalog_changed"]}
		for _, k := range []string{"newly_failing", "resolved", "became_unknown", "decided", "gone"} {
			rows := asMaps(cs[k])
			for _, r := range rows {
				r["title"] = loc(titles[sstr(r["check"])], lang)
			}
			if len(rows) > in.Limit {
				rows = rows[:in.Limit]
			}
			if len(rows) > 0 {
				chk[k] = rows
			}
		}
		out["checks"] = chk
	}
	return out, nil
}

func sAssets(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Evaluation string `json:"evaluation"`
		UID        string `json:"uid"`
		Kind       string `json:"kind"`
		Namespace  string `json:"namespace"`
		Search     string `json:"search"`
		Limit      int    `json:"limit"`
		Lang       string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	lang, err := a.langFor(in.Lang)
	if err != nil {
		return nil, err
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	eval, err := a.api.evaluation(in.Evaluation)
	if err != nil {
		return nil, err
	}
	if in.UID != "" {
		if err := flagValue("uid", in.UID, false); err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := a.api.getJSON("/evaluations/"+eval+"/assets/"+url.PathEscape(in.UID), nil, true, &doc); err != nil {
			return nil, err
		}
		out := map[string]any{"source": "kubeseek-server", "evaluation": eval, "asset": doc["asset"]}
		var fails []map[string]any
		for _, f := range asMaps(doc["check_failures"]) {
			f["title"] = loc(f["title"], lang)
			fails = append(fails, f)
		}
		if fails != nil {
			out["check_failures"] = fails
		}
		return out, nil
	}
	var doc struct {
		CollectedAt string           `json:"collected_at"`
		Kinds       []map[string]any `json:"kinds"`
		Assets      []map[string]any `json:"assets"`
	}
	if err := a.api.getJSON("/evaluations/"+eval+"/assets", nil, true, &doc); err != nil {
		return nil, err
	}
	kinds := map[string]bool{}
	for _, k := range strings.Split(in.Kind, ",") {
		if k = strings.TrimSpace(k); k != "" {
			kinds[strings.ToLower(k)] = true
		}
	}
	search := strings.ToLower(in.Search)
	var rows []map[string]any
	total := 0
	for _, as := range doc.Assets {
		if len(kinds) > 0 && !kinds[strings.ToLower(sstr(as["kind"]))] {
			continue
		}
		ns := sstr(as["namespace"])
		if in.Namespace != "" && !(in.Namespace == "-" && ns == "") && ns != in.Namespace {
			continue
		}
		if search != "" {
			b, _ := json.Marshal(as)
			if !strings.Contains(strings.ToLower(string(b)), search) {
				continue
			}
		}
		total++
		if len(rows) < in.Limit {
			rows = append(rows, as)
		}
	}
	var partial []map[string]any
	for _, k := range doc.Kinds {
		if st := sstr(k["status"]); st != "" && st != "COMPLETE" {
			partial = append(partial, k)
		}
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	out := map[string]any{"source": "kubeseek-server", "evaluation": eval, "collected_at": doc.CollectedAt, "assets": rows, "total": total, "truncated": total > len(rows)}
	if len(partial) > 0 {
		out["kinds_not_complete"] = partial
	}
	return out, nil
}

func sExceptions(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Status []string `json:"status"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	for _, s := range in.Status {
		if err := oneOf("status", s, "pending", "approved", "revoked", "expired"); err != nil {
			return nil, err
		}
	}
	want := lowerSet(in.Status)
	var doc struct {
		Exceptions []map[string]any `json:"exceptions"`
	}
	if err := a.api.getJSON("/exceptions", nil, false, &doc); err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	for _, e := range doc.Exceptions {
		if len(want) > 0 && !want[strings.ToLower(sstr(e["effective_status"]))] {
			continue
		}
		rows = append(rows, e)
	}
	return map[string]any{"source": "kubeseek-server", "exceptions": rows,
		"note": "an accepted path still holds: an exception records accepted risk until it expires, it does not cut the path"}, nil
}

func sRemediations(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Status []string `json:"status"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	for _, s := range in.Status {
		if err := oneOf("status", s, "open", "in_progress", "reported_done"); err != nil {
			return nil, err
		}
	}
	want := lowerSet(in.Status)
	var doc struct {
		Remediations []map[string]any `json:"remediations"`
	}
	if err := a.api.getJSON("/remediations", nil, false, &doc); err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	for _, r := range doc.Remediations {
		if len(want) > 0 && !want[strings.ToLower(sstr(r["status"]))] {
			continue
		}
		rows = append(rows, r)
	}
	return map[string]any{"source": "kubeseek-server", "remediations": rows,
		"note": "REPORTED_DONE is what someone reported; the next evaluation shows whether the paths were cut"}, nil
}
