package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
)

// The action recommendation: action-recommendation ranks, for every path
// that holds, the fix candidates of its fix points by each criterion. scan
// runs it after the report (on by default, --no-recommend turns it off);
// a failure keeps the report and is a warning, except a bad --criteria file
// the user gave, which fails the scan with a usage error.

const recommendFile = "action-recommendations.json"

// builtinCriteria are the criteria every recommendation has, in their
// order. --criterion also takes them in lower case with "-".
var builtinCriteria = []string{"RISK", "SERVICE_IMPACT", "BLOCKING_EFFECT", "EASE"}

// criteriaIDs reads the criterion ids of a user criteria file, refusing a
// file that is missing or not JSON before anything is collected. The rest
// of the file is checked by action-recommendation.
func criteriaIDs(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Criteria []struct {
			ID string `json:"id"`
		} `json:"criteria"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range doc.Criteria {
		if c.ID != "" {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

// checkRecommendFlags refuses, before anything is collected, --criteria or
// --criterion with --no-recommend, a criteria file that cannot be read and
// a criterion that is neither built in nor in the criteria file. It keeps
// the chosen criterion as its id.
func (a *app) checkRecommendFlags(o *evalFlags) error {
	if o.noRecommend {
		for _, f := range []struct{ name, v string }{{"--criteria", o.criteria}, {"--criterion", o.criterion}} {
			if f.v != "" {
				return usageErr(errors.New(a.tf("e_no_recommend_with", f.name)))
			}
		}
		return nil
	}
	ids := append([]string{}, builtinCriteria...)
	if o.criteria != "" {
		user, err := criteriaIDs(o.criteria)
		if err != nil {
			return usageErr(errors.New(a.tf("e_criteria_invalid", o.criteria, err)))
		}
		ids = append(ids, user...)
	}
	if o.criterion != "" {
		id, ok := pickCriterion(o.criterion, ids, nil)
		if !ok {
			return withHints(usageErr(errors.New(a.tf("e_unknown_criterion", o.criterion))), a.hint("h_values", criterionValues(ids)))
		}
		o.criterion = id
	}
	if o.criteria != "" {
		return a.checkCriteria(o.criteria, o.criterion, ids)
	}
	return nil
}

// checkCriteria has action-recommendation check the criteria file (and the
// chosen criterion) before anything is collected: --check-criteria writes
// nothing and exits 2 on a bad file or an unknown criterion. Without the
// tool, or when the check itself fails otherwise, the scan goes on: the
// recommendation after the report then warns.
func (a *app) checkCriteria(criteria, selected string, ids []string) error {
	if p, err := a.toolPath(recommendTool); err != nil || !exists(p) {
		return nil
	}
	args := []string{"--check-criteria", criteria}
	if selected != "" {
		args = append(args, "--select", selected)
	}
	// an older tool without --check-criteria prints the flag error and its
	// usage and exits 2 with no prefix: not a refusal, and not shown
	quiet := func(string) bool { return true }
	err := a.runTool(&toolRun{tool: recommendTool, args: args, line: quiet})
	if err == nil {
		return nil
	}
	if a.ctx.Err() != nil {
		return err
	}
	var te *toolError
	if !errors.As(err, &te) || te.code != 2 {
		return nil
	}
	switch {
	case strings.HasPrefix(te.msg, "criteria_invalid"):
		msg := strings.TrimSpace(strings.TrimPrefix(te.msg, "criteria_invalid:"))
		return usageErr(errors.New(a.tf("e_criteria_invalid", criteria, msg)))
	case strings.HasPrefix(te.msg, "unknown_criterion"):
		return withHints(usageErr(errors.New(a.tf("e_unknown_criterion", selected))), a.hint("h_values", criterionValues(ids)))
	}
	return nil
}

// pickCriterion is the criterion id named by want: an id, case ignored and
// "-" taken for "_", or a label.
func pickCriterion(want string, ids []string, labels map[string]string) (string, bool) {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "-")) }
	for _, id := range ids {
		if norm(id) == norm(want) || (labels[id] != "" && labels[id] == want) {
			return id, true
		}
	}
	return "", false
}

// criterionValues lists the --criterion values for a hint.
func criterionValues(ids []string) string {
	vals := make([]string, len(ids))
	for i, id := range ids {
		vals[i] = strings.ToLower(strings.ReplaceAll(id, "_", "-"))
	}
	return strings.Join(vals, ", ")
}

// recommend runs action-recommendation on the report of this run. wrote
// tells whether action-recommendations.json was written, warn is a warning
// to print, err ends the scan (a bad --criteria or --criterion, an
// interruption). The chosen criterion goes to the tool as --select: the
// output records it, and report DIR shows it without --criterion.
func (a *app) recommend(snapshot, supplement, report, out, criteria, selected string) (wrote bool, warn string, err error) {
	if p, err := a.toolPath(recommendTool); err != nil || !exists(p) {
		exe := recommendTool
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		return false, a.tf("w_rec_missing", exe, toolEnv[recommendTool]), nil
	}
	args := []string{"--report", report, "--snapshot", snapshot, "--out", filepath.Join(out, recommendFile)}
	if supplement != "" {
		args = append(args, "--supplement", supplement)
	}
	if criteria != "" {
		args = append(args, "--criteria", criteria)
	}
	if selected != "" {
		args = append(args, "--select", selected)
	}
	err = a.runTool(&toolRun{tool: recommendTool, args: args})
	if err == nil {
		return true, "", nil
	}
	if a.ctx.Err() != nil {
		return false, "", err
	}
	var te *toolError
	if !errors.As(err, &te) {
		return false, a.tf("w_rec_failed", err), nil
	}
	if te.code == 2 && criteria != "" && strings.HasPrefix(te.msg, "criteria_invalid") {
		msg := strings.TrimSpace(strings.TrimPrefix(te.msg, "criteria_invalid:"))
		return false, "", withHints(usageErr(errors.New(a.tf("e_criteria_invalid", criteria, msg))), a.hint("h_report_kept", report))
	}
	if te.code == 2 && selected != "" && strings.HasPrefix(te.msg, "unknown_criterion") {
		return false, "", withHints(usageErr(errors.New(a.tf("e_unknown_criterion", selected))), a.hint("h_report_kept", report))
	}
	if te.code == 2 {
		return false, a.tf("w_rec_input", te.msg), nil
	}
	return false, a.tf("w_rec_defect", te.code, te.msg), nil
}

// ---- what kubeseek reads from action-recommendations.json ----

type recRef struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type recCriterion struct {
	Criterion string     `json:"criterion"`
	Label     string     `json:"label"`
	Source    string     `json:"source"`
	Ranked    [][]string `json:"ranked"`
	Top       []string   `json:"top_candidates"`
	// candidates left out of the ranks, each with why (RISK:
	// setting_unclassified, settings not in the setting impact table)
	Unknown []struct {
		Key    string `json:"key"`
		Reason string `json:"reason"`
	} `json:"unknown"`
	Reason struct {
		Status   string `json:"status"`
		Deciding string `json:"deciding_metric"`
	} `json:"selection_reason"`
}

type recDoc struct {
	Criteria []struct {
		Criterion string `json:"criterion"`
		Label     string `json:"label"`
		Source    string `json:"source"`
	} `json:"criteria"`
	Selected string `json:"selected_criterion"`
	Metrics  []struct {
		Name        string `json:"name"`
		Criterion   string `json:"criterion"`
		Description string `json:"description"`
	} `json:"metric_catalog"`
	Candidates []struct {
		Key     string   `json:"key"`
		Family  string   `json:"family"`
		Targets []recRef `json:"targets"`
		Assumed string   `json:"assumed"`
		Metrics struct {
			Risk *riskMetrics `json:"RISK"`
		} `json:"metrics"`
		// daemonset_host_access | control_plane: the target is a node
		// infrastructure component (not used in the ranks)
		Infrastructure string   `json:"infrastructure"`
		Limitations    []string `json:"limitations"`
		// the paths it touches; cut: it alone cuts every observed case
		Paths []struct {
			PathID string `json:"path_id"`
			Cut    bool   `json:"cut"`
		} `json:"paths"`
	} `json:"candidates"`
	Summary struct {
		// paths that hold and start from node infrastructure only,
		// those without candidates included
		NodeInfra []string `json:"node_infrastructure_paths"`
	} `json:"summary"`
	Paths          []recPath         `json:"path_results"`
	CriteriaLabels map[string]string `json:"criteria_labels"`
	FamilyLabels   map[string]string `json:"family_labels"`
	// what the setting table's rows rest on; absent before setting table 1.1
	SettingBasis *settingBasis `json:"setting_basis"`
	// the text of each limitation code
	LimitationNotes map[string]string `json:"limitation_notes"`
}

// riskMetrics is what the RISK criterion read of a candidate: the setting
// table rows its removed settings match, highest score and widest scope
// first, and the settings no row scores.
type riskMetrics struct {
	Settings []struct {
		Row     string `json:"row"`
		Class   string `json:"class"`
		Score   int    `json:"score"`
		Scope   int    `json:"scope"`
		Setting string `json:"setting"`
	} `json:"settings"`
	Unclassified []string `json:"unclassified_settings"`
}

// settingBasis is what each setting table row rests on: a Kubernetes
// documentation section (source RBAC, PSS) or the table's own (OWN), and
// the CIS Kubernetes Benchmark recommendations on the same risk.
type settingBasis struct {
	Rows map[string]struct {
		Doc    string   `json:"doc"`
		Source string   `json:"source"`
		Title  string   `json:"title"`
		URL    string   `json:"url"`
		CIS    []string `json:"cis"`
	} `json:"rows"`
	Benchmark   string            `json:"cis_benchmark"`
	CIS         map[string]string `json:"cis"`
	ClassLabels map[string]string `json:"class_labels"`
}

// recPath is one path that holds, with its risk and candidates.
type recPath struct {
	PathID    string         `json:"path_id"`
	Scenario  string         `json:"scenario_id"`
	Name      string         `json:"scenario_name"`
	Keys      []string       `json:"candidate_keys"`
	Criteria  []recCriterion `json:"criteria"`
	Witnesses int64          `json:"witnesses"`
	// the scenario's grade in the approved impact table; no score:
	// not graded
	Impact *struct {
		Score    *int   `json:"score"`
		Severity string `json:"severity"`
		Class    string `json:"class"`
		Label    string `json:"label"`
	} `json:"impact"`
	Likelihood *struct {
		Score *int   `json:"score"`
		Level string `json:"level"`
	} `json:"likelihood"`
	// limitation codes left after the fixes
	Residual []string `json:"residual"`
	// the path's risk: impact x likelihood (IMPACT_X_LIKELIHOOD), or
	// the impact alone while the likelihood table is not approved
	// (APPROVED_IMPACT_TABLE); no score: a part is missing. Outputs
	// from before it have only impact.
	Risk *struct {
		Score      *int   `json:"score"`
		Basis      string `json:"basis"`
		Impact     *int   `json:"impact"`
		Likelihood *int   `json:"likelihood"`
	} `json:"risk"`
	// where the path's observed witnesses start; absent in older outputs
	// (then workload)
	StartScope *startScope `json:"start_scope"`
}

// score is the path's risk.score, or the scenario's impact.score in older
// outputs; -1: not graded.
func (p recPath) score() int {
	if r := p.Risk; r != nil {
		if r.Score != nil {
			return *r.Score
		}
		return -1
	}
	if im := p.Impact; im != nil && im.Score != nil {
		return *im.Score
	}
	return -1
}

// recQuiet is the action recommendation of file, nil without a readable
// one (recSection reports a bad file).
func recQuiet(file string) *recDoc {
	if file == "" || !exists(file) {
		return nil
	}
	d, err := readRecommend(file)
	if err != nil {
		return nil
	}
	return d
}

// pathRisks is the score of every path that holds, keyed by path id
// ("KubeSeek-015/p001"); nil without a recommendation.
func (d *recDoc) pathRisks() map[string]int {
	if d == nil {
		return nil
	}
	m := make(map[string]int, len(d.Paths))
	for _, p := range d.Paths {
		m[p.PathID] = p.score()
	}
	return m
}

func readRecommend(path string) (*recDoc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d recDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return &d, nil
}

// unclassified counts the candidates a criterion left unranked because
// their settings are not in the setting impact table: not low risk but
// not graded.
func (cr recCriterion) unclassified() int {
	n := 0
	for _, u := range cr.Unknown {
		if u.Reason == "setting_unclassified" {
			n++
		}
	}
	return n
}

// criterionIDs are the criteria of a recommendation, in its order.
func (d *recDoc) criterionIDs() []string {
	var ids []string
	seen := map[string]bool{}
	for _, c := range d.Criteria {
		if !seen[c.Criterion] {
			seen[c.Criterion] = true
			ids = append(ids, c.Criterion)
		}
	}
	for _, p := range d.Paths {
		for _, c := range p.Criteria {
			if !seen[c.Criterion] {
				seen[c.Criterion] = true
				ids = append(ids, c.Criterion)
			}
		}
	}
	if len(ids) == 0 {
		ids = append(ids, builtinCriteria...)
	}
	return ids
}

// recIn is what the recommendation section is made from.
type recIn struct {
	file      string // action-recommendations.json; "" or missing: no section
	criterion string // a criterion id: only it, with its ranks
	limit     int    // most paths shown, 0: all
	shown     string // the results directory as the user named it
	infra     bool   // --include-infra: also the node infrastructure paths
	keep      map[string]bool
}

// recSection prints, for every path that holds, the top candidate by each
// criterion, or with a criterion chosen its first ranks:
//
//	조치 추천  성립 경로 2개 · 기준별 1순위
//	  KubeSeek-015/p002  Secret 값 접근
//	    위험도 우선        RBAC 바인딩 제거  RoleBinding demo/edit  외 동순위 1개
//	    조치 용이성 우선   RBAC 규칙 축소  Role demo/edit
func (a *app) recSection(w io.Writer, in recIn, only []string, c func(string, string) string) error {
	if in.file == "" || !exists(in.file) {
		return nil
	}
	d, err := readRecommend(in.file)
	if err != nil {
		return runtimeErr(err)
	}
	cands := map[string]int{}
	for i, x := range d.Candidates {
		cands[x.Key] = i
	}
	name := func(key string) string {
		i, ok := cands[key]
		if !ok {
			return key
		}
		return a.candName(d, i, c)
	}
	source := map[string]string{}
	for _, cr := range d.Criteria {
		source[cr.Criterion] = cr.Source
	}
	if in.criterion == "" {
		in.criterion = d.Selected // chosen at scan --criterion
	}
	label := func(cr recCriterion) string {
		if cr.Source == "" {
			cr.Source = source[cr.Criterion]
		}
		if cr.Source == "user" {
			l := cr.Label
			if l == "" {
				l = cr.Criterion
			}
			return l + " " + c(cDim, "("+a.t("rec_user")+")")
		}
		l := a.t("crit_" + cr.Criterion)
		if strings.HasPrefix(l, "crit_") {
			l = cr.Label
		}
		return l
	}
	// why is the 위험한 이유 of the first of keys under the risk criterion
	why := func(cr recCriterion, keys []string) string {
		if cr.Criterion != "RISK" || len(keys) == 0 {
			return ""
		}
		i, ok := cands[keys[0]]
		if !ok {
			return ""
		}
		return a.riskWhy(d, i)
	}
	// pick is the text of one rank layer of a criterion
	pick := func(cr recCriterion, keys []string) string {
		if len(keys) == 0 {
			if len(cr.Ranked) == 0 && cr.unclassified() > 0 {
				return c(cDim, a.t("rec_unclassified"))
			}
			return c(cDim, a.t("rec_unknown"))
		}
		s := name(keys[0])
		if len(keys) > 1 {
			s += "  " + c(cDim, a.tf("rec_tied", len(keys)-1))
		}
		return s
	}

	// the paths from node infrastructure go in a group of their own, only
	// with --include-infra; the summary says how many
	infra := d.infraPaths()
	var paths, infraPaths []recPath
	for _, p := range d.Paths {
		switch {
		case len(only) > 0 && !matchAny(p.Scenario, only):
		case in.keep != nil && !in.keep[p.PathID]:
		case infra[p.PathID]:
			if in.infra {
				infraPaths = append(infraPaths, p)
			}
		default:
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 && len(infraPaths) == 0 {
		return nil
	}
	a.recPaths(w, d, in, paths, "", c, name, label, why, pick)
	if len(infraPaths) > 0 {
		a.recPaths(w, d, in, infraPaths, a.t("infra_title"), c, name, label, why, pick)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+c(cDim, a.t("rec_note")))
	return nil
}

// recPaths prints the recommendation of a group of paths: the paths that
// hold (title ""), or those from node infrastructure.
func (a *app) recPaths(w io.Writer, d *recDoc, in recIn, paths []recPath, title string, c func(string, string) string,
	name func(string) string, label func(recCriterion) string, why func(recCriterion, []string) string,
	pick func(recCriterion, []string) string) {
	if len(paths) == 0 {
		return
	}
	cands := map[string]int{}
	for i, x := range d.Candidates {
		cands[x.Key] = i
	}
	// highest risk first (the path's risk.score, or the scenario's
	// impact.score in older outputs), the same score by more observed
	// witnesses, then by path id; paths
	// without a score last
	score := func(i int) int { return paths[i].score() }
	riskText := func(i int) string {
		p := paths[i]
		s := score(i)
		switch {
		case s < 0:
			return a.t("rec_risk_none")
		case p.Risk != nil && p.Risk.Basis == "IMPACT_X_LIKELIHOOD" && p.Risk.Impact != nil && p.Risk.Likelihood != nil:
			return a.tf("rec_risk_x", s, *p.Risk.Impact, *p.Risk.Likelihood)
		case p.Impact != nil && p.Impact.Severity != "":
			return a.tf("rec_risk", s, p.Impact.Severity)
		}
		return a.tf("rec_risk_n", s)
	}
	graded := false
	for i := range paths {
		graded = graded || score(i) >= 0
	}
	if graded {
		sort.SliceStable(paths, func(i, j int) bool {
			if score(i) != score(j) {
				return score(i) > score(j)
			}
			if paths[i].Witnesses != paths[j].Witnesses {
				return paths[i].Witnesses > paths[j].Witnesses
			}
			return paths[i].PathID < paths[j].PathID
		})
	}
	head := a.tf("rec_counts", len(paths))
	if in.criterion != "" {
		head = a.tf("rec_counts_one", len(paths), a.criterionLabel(d, in.criterion))
	}
	if graded {
		head += " · " + a.t("rec_by_risk")
	}
	fmt.Fprintln(w)
	if title == "" {
		fmt.Fprintln(w, c(cBold, a.t("rec_title"))+"  "+c(cDim, head))
	} else {
		fmt.Fprintln(w, c(cBold, a.t("rec_title")+" · "+title)+"  "+c(cDim, head))
	}
	for i, p := range paths {
		// a shown candidate that is a node infrastructure component: say
		// once under the path what that means
		infraNote := false
		name := func(k string) string {
			if i, ok := cands[k]; ok && slices.Contains(d.Candidates[i].Limitations, limNodeInfra) {
				infraNote = true
			}
			return name(k)
		}
		pick := func(cr recCriterion, keys []string) string {
			if len(keys) > 0 {
				name(keys[0])
			}
			return pick(cr, keys)
		}
		if in.limit > 0 && i == in.limit {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  "+c(cDim, a.tf("rec_more_paths", len(paths)-in.limit, in.shown)))
			break
		}
		fmt.Fprintln(w)
		line := "  " + c(cRed, p.PathID) + "  " + p.Name
		if graded {
			line += "  " + c(cDim, riskText(i))
		}
		fmt.Fprintln(w, line)
		if len(p.Keys) == 0 {
			fmt.Fprintln(w, "    "+c(cDim, a.t("rec_no_candidate")))
			continue
		}
		t := &table{}
		more, unclassified, deciding := 0, 0, ""
		for _, cr := range p.Criteria {
			if in.criterion != "" && cr.Criterion != in.criterion {
				continue
			}
			if in.criterion == "" {
				top := cr.Top
				if cr.Reason.Status == "UNKNOWN" {
					top = nil
				}
				t.add(label(cr), pick(cr, top))
				if w := why(cr, top); w != "" {
					t.add("", c(cDim, w))
				}
				continue
			}
			// one criterion: its candidates by rank, tied ones each on a line
			const most = 5
			n, all := 0, 0
			for _, layer := range cr.Ranked {
				all += len(layer)
			}
			for r, layer := range cr.Ranked {
				for _, k := range layer {
					if n < most {
						t.add(fmt.Sprintf("%d.", r+1), name(k))
						if w := why(cr, []string{k}); w != "" {
							t.add("", c(cDim, w))
						}
					}
					n++
				}
			}
			if all > most {
				more = all - most
			}
			switch u := cr.unclassified(); {
			case all == 0 && u > 0:
				t.add("", c(cDim, a.t("rec_unclassified")))
			case all == 0:
				t.add("", c(cDim, a.t("rec_unknown")))
			case u > 0:
				unclassified = u
			}
			if cr.Reason.Deciding != "" && len(cr.Ranked) > 1 {
				deciding = a.metricLabel(d, cr.Criterion, cr.Reason.Deciding)
			}
		}
		t.print(w, "    ")
		if more > 0 {
			fmt.Fprintln(w, "    "+c(cDim, a.tf("rec_more_cands", more)))
		}
		if unclassified > 0 {
			fmt.Fprintln(w, "    "+c(cDim, a.tf("rec_unclassified_n", unclassified)))
		}
		if deciding != "" {
			fmt.Fprintln(w, "    "+c(cDim, a.tf("rec_deciding", deciding)))
		}
		if infraNote {
			fmt.Fprintln(w, "    "+c(cDim, a.limitationNote(d, limNodeInfra)))
		}
	}
}

// candName names candidate i: its family and first target
// ("RBAC 바인딩 제거  RoleBinding demo/edit"), and whether it assumes a
// node setting.
func (a *app) candName(d *recDoc, i int, c func(string, string) string) string {
	x := d.Candidates[i]
	fam := a.t("fam_" + x.Family)
	if strings.HasPrefix(fam, "fam_") {
		fam = d.FamilyLabels[x.Family]
		if fam == "" {
			fam = x.Family
		}
	}
	s := c(cBold, fam)
	if len(x.Targets) > 0 {
		t := x.Targets[0]
		obj := t.Name
		if t.Namespace != "" {
			obj = t.Namespace + "/" + t.Name
		}
		s += "  " + t.Kind + " " + obj
		if len(x.Targets) > 1 {
			s += " " + a.tf("sum_more_ids", len(x.Targets)-1)
		}
	}
	if x.Assumed != "" {
		s += "  " + c(cDim, a.t("rec_assumed"))
	}
	if l := a.infraKind(x.Infrastructure); l != "" {
		s += "  " + c(cYellow, l)
	}
	return s
}

// metricLabel is the shown name of the metric that decided a criterion's
// ranks: a built-in criterion names it without its prefix ("grade" of
// EASE is ease.grade), a user criterion in full, a weighted one "score".
func (a *app) metricLabel(d *recDoc, criterion, name string) string {
	if name == "score" {
		return a.t("met_score")
	}
	full, desc := name, ""
	for _, m := range d.Metrics {
		if m.Name == name || (m.Criterion == criterion && strings.HasSuffix(m.Name, "."+name)) {
			full, desc = m.Name, m.Description
			break
		}
	}
	if l := a.t("met_" + full); !strings.HasPrefix(l, "met_") {
		return l
	}
	if desc != "" {
		return desc
	}
	return name
}

// criterionLabel is the shown name of a criterion id.
func (a *app) criterionLabel(d *recDoc, id string) string {
	if l := a.t("crit_" + id); !strings.HasPrefix(l, "crit_") {
		return l
	}
	if l := d.CriteriaLabels[id]; l != "" {
		return l
	}
	return id
}
