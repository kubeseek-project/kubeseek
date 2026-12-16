package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// One path in detail (report DIR --path KubeSeek-015/p002): the dashboard's
// 경로 요약 and 분석 근거 of a path in words (dashboard/frontend/src/lib/
// story.ts, graph.ts pathGraph and routeOf, components/path-evidence.tsx):
//
//   - what the path is and how it stands, one route from a start to what it
//     reaches, and how wide it is;
//   - the connections it holds on, each once with its witnesses;
//   - the fix points: any one alternative of a point cuts the witnesses
//     through it;
//   - the action recommendation of the path: its risk, and by each
//     criterion the first candidates, the risk criterion with 위험한 이유
//     and its official bases.
//
// Everything is read back from the digest and action-recommendations.json;
// nothing is judged or ranked again.

func init() {
	for k, v := range pathMessages {
		messages[k] = v
	}
	ownArgs["f_path"] = "SCENARIO/PATH"
}

var pathMessages = map[string][2]string{
	"f_path":        {"show one path in detail: SCENARIO/PATH, e.g. KubeSeek-015/p002 (text or json)", "경로 하나 자세히: 시나리오/경로, 예: KubeSeek-015/p002 (text·json)"},
	"e_path_id":     {"--path %q: give SCENARIO/PATH, e.g. KubeSeek-015/p002", "--path %q: 시나리오/경로로 주세요. 예: KubeSeek-015/p002"},
	"e_path_none":   {"no path %s in this report", "이 보고서에 없는 경로: %s"},
	"h_path_ids":    {"Paths of %s:\t%s", "%s의 경로:\t%s"},
	"h_path_list":   {"Path ids are on the path lines of:\tkubeseek report %s", "경로 id는 다음 출력의 경로 줄에 있습니다:\tkubeseek report %s"},
	"e_path_with":   {"--path cannot be used with %s", "--path는 %s와 함께 쓸 수 없습니다"},
	"sum_next_path": {"one path in detail (the first one above)", "경로 하나 자세히 (위 목록의 첫 경로)"},

	"pd_true":               {"holds", "성립"},
	"pd_unknown":            {"undetermined", "판단 불가"},
	"pd_false":              {"does not hold", "불성립"},
	"pd_this_effect":        {"this effect", "이 효과"},
	"pd_how":                {" through “%s”", "「%s」 단계를 거쳐 "},
	"pd_lead_true":          {"A path to “%[1]s”%[2]s holds with the settings and permissions of this cluster.", "%[2]s「%[1]s」에 이르는 경로가 이 클러스터의 설정과 권한으로 성립합니다."},
	"pd_lead_unknown":       {"Whether a path to “%[1]s”%[2]s holds was not determined: data it needs was not collected, or the engine cannot evaluate a condition.", "%[2]s「%[1]s」에 이르는 경로가 성립하는지 판단하지 못했습니다. 필요한 정보를 수집하지 못했거나 엔진이 판정할 수 없는 조건입니다."},
	"pd_lead_false":         {"A path to “%[1]s”%[2]s does not hold according to this scan.", "%[2]s「%[1]s」에 이르는 경로가 이번 스캔 결과로는 성립하지 않습니다."},
	"pd_impact":             {"The risk model grades its final impact as “%[2]s” (%[1]s).", "이 경로의 최종 영향은 %[1]s 등급 「%[2]s」입니다."},
	"pd_accepted":           {"Risk accepted: %s (until %s)", "위험 수용: %s (%s까지)"},
	"pd_partial":            {"Partially accepted: %s; counts as open", "일부 수용: %s · 아직 열린 경로로 셉니다"},
	"pd_route":              {"Route", "경로"},
	"pd_start":              {"start", "시작"},
	"pd_via":                {"through", "경유"},
	"pd_end":                {"reaches", "도달"},
	"pd_more_places":        {"and %d more", "외 %d곳"},
	"pd_effect_node":        {"effect %s", "효과 %s"},
	"pd_reach_effect":       {"from %d starts to the effect in up to %d steps · %d observed cases", "시작 %d곳에서 효과까지 최대 %d단계 · 관측 사례 %d개"},
	"pd_reach":              {"from %d starts to %d targets in up to %d steps · %d observed cases", "시작 %d곳에서 대상 %d곳까지 최대 %d단계 · 관측 사례 %d개"},
	"pd_evidence":           {"Why it holds", "성립 근거"},
	"pd_evidence_head":      {"effect %s · %d distinct connections", "경로 효과 %s · 서로 다른 연결 %d개"},
	"pd_witnesses":          {"%d observed cases", "관측 사례 %d개"},
	"pd_more_conns":         {"... and %d more connections: kubeseek report %s --path %s --format json", "... 외 연결 %d개: kubeseek report %s --path %s --format json"},
	"pd_fixes":              {"Where it can be cut", "끊을 수 있는 지점"},
	"pd_fixes_note":         {"From the observed cases%s. Any one alternative of a point cuts the cases through it.", "관측 사례 기준입니다%s. 지점마다 대안 하나만 적용해도 그 지점을 지나는 사례가 끊깁니다."},
	"pd_fixes_basis":        {" (%d observed cases)", " (관측 사례 %d개)"},
	"pd_no_fix":             {"No fix point was found.", "찾은 지점이 없습니다."},
	"pd_point":              {"Point %d", "지점 %d"},
	"pd_point_covers":       {"cuts %d observed cases", "관측 사례 %d개 차단"},
	"pd_point_alts":         {"one of %d alternatives", "대안 %d개 중 하나"},
	"pd_assumed":            {"assumes: %s", "가정: %s"},
	"pd_objects":            {"objects", "대상"},
	"pd_settings":           {"settings", "설정"},
	"pd_requests":           {"requests cut", "차단되는 요청"},
	"pd_more":               {"and %d more", "외 %d개"},
	"pd_rel":                {"Relations that hold (start → target)", "성립 관계 (시작 → 목표)"},
	"pd_rel_complete":       {"%d pairs, all of them", "%d쌍, 빠짐없음"},
	"pd_rel_incomplete":     {"%d pairs or more; some may be missing: %s", "%d쌍 이상, 빠졌을 수 있음: %s"},
	"pd_rel_listed":         {"the report lists %d of them", "보고서에는 %d쌍만 나열"},
	"pd_rel_none":           {"The report has no start and target list for this path.", "이 보고서에는 이 경로의 시작·목표 목록이 없습니다."},
	"pd_rel_no_start":       {"(no start choice)", "(시작 선택 없음)"},
	"pd_rel_no_target":      {"(target not determined)", "(목표를 정하지 못함)"},
	"pd_rel_points":         {"cut at point %s", "지점 %s에서 끊김"},
	"pd_rel_models":         {"models %s", "모델 %s"},
	"pd_more_rels":          {"... and %d more pairs: kubeseek report %s --path %s --format json", "... 외 %d쌍: kubeseek report %s --path %s --format json"},
	"pd_ex":                 {"Example route (one observed case, model %s)", "경로 예시 (관측 사례 하나, 모델 %s)"},
	"pd_ex_entry":           {"start", "시작"},
	"pd_ex_path":            {"on the path", "경로 대상"},
	"pd_ex_step":            {"step %d", "%d단계"},
	"pd_ex_omitted":         {"%d choices that name no object are left out", "대상 객체가 없는 선택 %d개는 뺐습니다"},
	"pd_ex_more":            {"route examples for the first %d pairs only: kubeseek report %s --path %s --format json", "경로 예시는 위 %d쌍만 보였습니다: kubeseek report %s --path %s --format json"},
	"pd_ex_bound":           {"%d pairs have no route example (the engine keeps a limited amount)", "%d쌍은 경로 예시가 없습니다 (엔진이 저장하는 양에 한도가 있음)"},
	"pd_rel_infra_folded":   {"%d pairs that start from node infrastructure are folded: kubeseek report %s --path %s --include-infra", "노드 인프라에서 출발하는 %d쌍은 접었습니다: kubeseek report %s --path %s --include-infra"},
	"pd_rel_infra":          {"start: node infrastructure", "시작이 노드 인프라"},
	"pd_rel_variants":       {"(%d actual targets)", "(실제 목표 %d개)"},
	"pd_rec":                {"Action recommendation", "조치 추천"},
	"pd_no_rec":             {"This result has no action recommendation.", "이 결과에는 조치 추천이 없습니다."},
	"pd_no_rec_path":        {"The action recommendation has no result for this path.", "이 경로에 대한 조치 추천이 없습니다."},
	"pd_risk":               {"risk", "위험도"},
	"pd_impact_k":           {"impact", "영향"},
	"pd_likelihood":         {"likelihood", "가능성"},
	"pd_residual":           {"limits left", "남는 한계"},
	"pd_official":           {"Official bases", "공식 근거"},
	"pd_kubectl":            {"Check / edit commands", "확인·수정 명령"},
	"pd_status_UNIQUE_TOP":  {"single first", "단독 1순위"},
	"pd_status_TIED_TOP":    {"tied first", "동순위"},
	"pd_status_ONLY_RANKED": {"the only comparable candidate", "비교 가능한 단일 후보"},
	"pd_rec_same":           {"All %d criteria pick the same fix", "기준 %d개 모두 같은 조치"},
	"pd_status_UNKNOWN":     {"no grounds to decide", "판정할 근거 없음"},
	"pd_why_unknown":        {"Why it is undetermined", "판단하지 못한 이유"},
	"pd_no_reason":          {"The engine gave no reason.", "기록된 이유가 없습니다."},
	"pd_definition":         {"definition %s", "정의 %s"},
	"pd_codes":              {"engine codes: %s", "엔진 코드: %s"},
}

// pathDetailIn is what the detail of one path is made from.
type pathDetailIn struct {
	report, snapshot string
	dirs             []string
	id               string // SCENARIO/PATH as the user gave it
	shown            string // the results directory as the user named it
	format           string // text | json
	rec              recIn
	exc              *excIn
	color            bool
}

// splitPathID reads SCENARIO/PATH.
func splitPathID(id string) (scenario, path string, ok bool) {
	scenario, path, ok = strings.Cut(strings.TrimSpace(id), "/")
	return scenario, path, ok && scenario != "" && path != "" && !strings.Contains(path, "/")
}

// pathDetail writes one path of a report in detail.
func (a *app) pathDetail(w io.Writer, in pathDetailIn) error {
	scen, pid, ok := splitPathID(in.id)
	if !ok {
		return usageErr(errors.New(a.tf("e_path_id", in.id)))
	}
	d, err := a.digest(in.report, in.snapshot, in.dirs)
	if err != nil {
		return err
	}
	var p *digestPath
	var same []string
	for i := range d.Paths {
		x := &d.Paths[i]
		if !strings.EqualFold(x.Scenario, scen) {
			continue
		}
		same = append(same, x.Scenario+"/"+x.Path)
		if strings.EqualFold(x.Path, pid) {
			p = x
		}
	}
	if p == nil {
		h := a.hint("h_path_list", in.shown)
		if len(same) > 0 {
			if len(same) > 8 {
				same = append(same[:8], a.tf("pd_more", len(same)-8))
			}
			h = a.hint("h_path_ids", scen, strings.Join(same, " "))
		}
		return withHints(usageErr(errors.New(a.tf("e_path_none", in.id))), h)
	}
	var rd *recDoc
	if in.rec.file != "" && exists(in.rec.file) {
		if rd, err = readRecommend(in.rec.file); err != nil {
			return runtimeErr(err)
		}
	}
	if in.format == "json" {
		return a.pathJSON(w, d, p, rd, in.rec.file)
	}
	c := func(code, s string) string { return paint(in.color, code, s) }
	a.writePathDetail(w, d, p, rd, in, c)
	return nil
}

// pathJSON writes the path as the engine's digest gives it, with the
// recommendation's result for it and the candidates that result names, as
// action-recommendations.json has them, and its setting bases.
func (a *app) pathJSON(w io.Writer, d *digestDoc, p *digestPath, rd *recDoc, recFile string) error {
	var raw struct {
		Paths []json.RawMessage `json:"paths"`
		Names json.RawMessage   `json:"names"`
	}
	if err := json.Unmarshal(d.raw, &raw); err != nil {
		return runtimeErr(err)
	}
	out := map[string]any{"format": "kubeseek.path-detail.v1", "cluster_id": d.ClusterID, "collected_at": d.CollectedAt}
	for i, rp := range raw.Paths {
		if i < len(d.Paths) && &d.Paths[i] == p {
			out["path"] = rp
		}
	}
	if len(raw.Names) > 0 {
		out["names"] = raw.Names
	}
	if rp := rd.pathResultOrNil(p.Scenario + "/" + p.Path); rp != nil {
		b, err := os.ReadFile(recFile)
		if err != nil {
			return runtimeErr(err)
		}
		var rraw struct {
			Paths        []json.RawMessage `json:"path_results"`
			Candidates   []json.RawMessage `json:"candidates"`
			SettingBasis json.RawMessage   `json:"setting_basis"`
		}
		if err := json.Unmarshal(b, &rraw); err != nil {
			return runtimeErr(err)
		}
		for i := range rd.Paths {
			if &rd.Paths[i] == rp && i < len(rraw.Paths) {
				out["recommendation"] = rraw.Paths[i]
			}
		}
		cands := []json.RawMessage{}
		for _, k := range rp.Keys {
			for i := range rd.Candidates {
				if rd.Candidates[i].Key == k && i < len(rraw.Candidates) {
					cands = append(cands, rraw.Candidates[i])
				}
			}
		}
		out["candidates"] = cands
		if len(rraw.SettingBasis) > 0 && string(rraw.SettingBasis) != "null" {
			out["setting_basis"] = rraw.SettingBasis
		}
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return runtimeErr(err)
	}
	_, err = fmt.Fprintln(w, string(b))
	return runtimeErr(err)
}

// pathResultOrNil is pathResult of a document that may be missing.
func (d *recDoc) pathResultOrNil(id string) *recPath {
	if d == nil {
		return nil
	}
	return d.pathResult(id)
}

// pathResult is the recommendation's result for a path id, case ignored.
func (d *recDoc) pathResult(id string) *recPath {
	for i := range d.Paths {
		if strings.EqualFold(d.Paths[i].PathID, id) {
			return &d.Paths[i]
		}
	}
	return nil
}

func (a *app) writePathDetail(w io.Writer, d *digestDoc, p *digestPath, rd *recDoc, in pathDetailIn, c func(string, string) string) {
	id := p.Scenario + "/" + p.Path
	var rp *recPath
	if rd != nil {
		rp = rd.pathResult(id)
	}
	value, color := a.t("pd_false"), cGreen
	switch p.Value {
	case "TRUE":
		value, color = a.t("pd_true"), cRed
	case "UNKNOWN":
		value, color = a.t("pd_unknown"), cYellow
	}
	head := c(cBold, id) + "  " + p.Name + "  " + c(color, value)
	if rp != nil && rp.score() >= 0 {
		head += "  " + c(cDim, a.pathRiskText(*rp))
	}
	fmt.Fprintln(w, head)

	// what the path is, as the scenario names it ("method → outcome")
	method, outcome := scenarioParts(p.Name)
	goal := outcome
	if goal == "" {
		goal = a.effectLabel(p.Effect)
	}
	if goal == "" {
		goal = a.t("pd_this_effect")
	}
	how := ""
	if method != "" {
		how = a.tf("pd_how", method)
	}
	lead := map[string]string{"TRUE": "pd_lead_true", "UNKNOWN": "pd_lead_unknown"}[p.Value]
	if lead == "" {
		lead = "pd_lead_false"
	}
	fmt.Fprintln(w, "  "+a.tf(lead, goal, how))
	if p.Value == "TRUE" && rp != nil && rp.Impact != nil && rp.Impact.Label != "" && rp.Impact.Severity != "" {
		s := rp.Impact.Severity
		fmt.Fprintln(w, "  "+a.tf("pd_impact", s[:1]+strings.ToLower(s[1:]), rp.Impact.Label))
	}
	if line := a.pathAcceptance(d, p, in.exc); line != "" {
		fmt.Fprintln(w, "  "+c(cYellow, line))
	}
	if p.Value == "TRUE" && rd.infraPaths()[id] {
		starts := a.infraStarts([]*recPath{rp})
		if starts == "" {
			starts = "-"
		}
		fmt.Fprintln(w, "  "+c(cYellow, a.tf("pd_infra", starts)))
		if observedOnly([]*recPath{rp}) {
			fmt.Fprintln(w, "  "+c(cDim, a.t("infra_observed")))
		}
	}

	switch p.Value {
	case "FALSE":
		fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_definition", p.Ref)))
		return
	case "UNKNOWN":
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("pd_why_unknown")))
		if len(p.Reasons) == 0 {
			fmt.Fprintln(w, "  "+a.t("pd_no_reason"))
		}
		for _, r := range p.Reasons {
			fmt.Fprintln(w, "  "+a.whyLabel(r))
		}
		fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_definition", p.Ref)))
		// the engine's own codes, last, for a bug report or a search
		if len(p.Reasons) > 0 {
			fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_codes", strings.Join(p.Reasons, ", "))))
		}
		return
	}

	// one route from a start to what it reaches
	g := a.pathGraph(d, p)
	if stops := g.route(); len(stops) > 1 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("pd_route")))
		t := &table{}
		for i, s := range stops {
			role := a.t("pd_via")
			switch {
			case i == 0:
				role = a.t("pd_start")
			case i == len(stops)-1:
				role = a.t("pd_end")
			}
			text := s.node.label
			if s.more > 0 {
				text += "  " + c(cDim, a.tf("pd_more_places", s.more))
			}
			t.add(c(cDim, role), text)
		}
		t.print(w, "  ")
		if len(g.starts) > 0 && len(g.ends) > 0 {
			effectOnly := true
			for _, n := range g.ends {
				effectOnly = effectOnly && n.effect
			}
			if effectOnly {
				fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_reach_effect", len(g.starts), g.steps, g.witnesses)))
			} else {
				fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_reach", len(g.starts), len(g.ends), g.steps, g.witnesses)))
			}
		}
	}

	// the connections it holds on, each once
	conns := uniqueConns(p.Connections)
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("pd_evidence"))+"  "+c(cDim, a.tf("pd_evidence_head", a.effectLabel(p.Effect), len(conns))))
	const mostConns = 10
	for i, u := range conns {
		if i == mostConns {
			fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_more_conns", len(conns)-mostConns, in.shown, id)))
			break
		}
		line := "  " + a.connLine(d, u.conn.Source, u.conn.Via, u.conn.Target, c)
		tail := a.effectLabel(u.conn.Effect)
		if u.count > 1 {
			tail += " · " + a.tf("pd_witnesses", u.count)
		}
		if u.conn.Self {
			tail += "  " + a.t("sum_self_tag")
		}
		fmt.Fprintln(w, line+"   "+c(cDim, tail))
	}

	a.writeFixPoints(w, d, p, c)
	a.writeRelations(w, p, in.shown, id, in.rec.infra, c)
	a.writePathRec(w, rd, rp, in.rec.criterion, c)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_definition", p.Ref)))
}

// pathRiskText is the path's risk as the summary shows it.
func (a *app) pathRiskText(p recPath) string {
	s := p.score()
	switch {
	case s < 0:
		return a.t("rec_risk_none")
	case p.Risk != nil && p.Risk.Basis == "IMPACT_X_LIKELIHOOD" && p.Risk.Impact != nil && p.Risk.Likelihood != nil:
		return a.tf("rec_risk_x", s, *p.Risk.Impact, *p.Risk.Likelihood)
	case p.Risk == nil && p.Impact != nil && p.Impact.Severity != "":
		return a.tf("rec_risk", s, p.Impact.Severity)
	}
	return a.tf("rec_risk_n", s)
}

// effectLabel is the shown name of an effect code, else the code.
func (a *app) effectLabel(effect string) string {
	return a.codeLabel("eff_", effect)
}

// codeLabel is the shown name of an engine code under a message key
// prefix, else the code itself.
func (a *app) codeLabel(prefix, code string) string {
	if code == "" {
		return ""
	}
	if l := a.t(prefix + code); l != prefix+code {
		return l
	}
	return code
}

// scenarioParts is "method → outcome" as the scenario names it; a name
// without an arrow is all outcome.
func scenarioParts(name string) (method, outcome string) {
	name = strings.TrimSpace(name)
	m, o, ok := strings.Cut(name, "→")
	if !ok {
		return "", name
	}
	return strings.TrimSpace(m), strings.TrimSpace(o)
}

// pathAcceptance is the risk acceptance line of a path, "" when no
// exception covers it.
func (a *app) pathAcceptance(d *digestDoc, p *digestPath, x *excIn) string {
	res := a.applyExceptions(x, d)
	if res == nil {
		return ""
	}
	pr := res.Path(p.Scenario, p.Path)
	if pr == nil || len(pr.Exceptions) == 0 {
		return ""
	}
	ids := append([]string(nil), pr.Exceptions...)
	sort.Strings(ids)
	if acc := x.accepted(pr); acc != nil {
		return a.tf("pd_accepted", strings.Join(ids, ", "), acc.until.Local().Format(time.DateOnly))
	}
	if pr.State == exceptions.PartiallyAccepted {
		return a.tf("pd_partial", strings.Join(ids, ", "))
	}
	return ""
}

// ---- the path graph (dashboard lib/graph.ts pathGraph, routeOf) ----

type pgNode struct {
	id, label string
	effect    bool
}

type pathGraphDoc struct {
	nodes     []*pgNode
	byID      map[string]*pgNode
	edges     [][2]string // in first-seen order
	starts    []*pgNode
	ends      []*pgNode
	steps     int
	witnesses int
}

type uniqueConn struct {
	conn  digestConn
	count int
}

// uniqueConns are the connections of a path once each (the same edge seen
// by several witnesses), with how many times, in first-seen order.
func uniqueConns(conns []digestConn) []uniqueConn {
	var out []uniqueConn
	at := map[string]int{}
	for _, c := range conns {
		b, _ := json.Marshal(c)
		k := string(b)
		if i, ok := at[k]; ok {
			out[i].count++
			continue
		}
		at[k] = len(out)
		out = append(out, uniqueConn{conn: c, count: 1})
	}
	return out
}

// pathGraph merges a path's connections, source → the ServiceAccounts of
// its identity chain → target (or its effect), into one graph.
func (a *app) pathGraph(d *digestDoc, p *digestPath) *pathGraphDoc {
	g := &pathGraphDoc{byID: map[string]*pgNode{}}
	add := func(n *pgNode) *pgNode {
		if had, ok := g.byID[n.id]; ok {
			return had
		}
		g.byID[n.id] = n
		g.nodes = append(g.nodes, n)
		return n
	}
	refID := func(ref map[string]any) string {
		x := make(map[string]any, len(ref))
		for k, v := range ref {
			if k != "assumed" { // the same object whether or not this connection assumed it
				x[k] = v
			}
		}
		b, _ := json.Marshal(x) // map keys sorted
		return "ref:" + string(b)
	}
	seenEdge := map[[2]string]bool{}
	in, out := map[string]bool{}, map[string]bool{}
	for _, u := range uniqueConns(p.Connections) {
		cn := u.conn
		var chain []*pgNode
		if cn.Source != nil {
			chain = append(chain, add(&pgNode{id: refID(cn.Source), label: a.objText(d, cn.Source)}))
		}
		for _, v := range cn.Via {
			if v != "" {
				chain = append(chain, add(&pgNode{id: "uid:" + v, label: a.tf("obj_sa", a.objName(d, v))}))
			}
		}
		effect := cn.Effect
		if effect == "" {
			effect = p.Effect
		}
		if cn.Target != nil {
			chain = append(chain, add(&pgNode{id: refID(cn.Target), label: a.objText(d, cn.Target)}))
		} else if effect != "" {
			chain = append(chain, add(&pgNode{id: "effect:" + effect, label: a.tf("pd_effect_node", a.effectLabel(effect)), effect: true}))
		}
		g.witnesses += u.count
		if len(chain) < 2 {
			continue
		}
		g.steps = max(g.steps, len(chain)-1)
		for i := 1; i < len(chain); i++ {
			e := [2]string{chain[i-1].id, chain[i].id}
			if e[0] == e[1] {
				continue
			}
			if !seenEdge[e] {
				seenEdge[e] = true
				g.edges = append(g.edges, e)
			}
			out[e[0]], in[e[1]] = true, true
		}
	}
	for _, n := range g.nodes {
		if !in[n.id] {
			g.starts = append(g.starts, n)
		}
		if !out[n.id] && in[n.id] {
			g.ends = append(g.ends, n)
		}
	}
	return g
}

type routeStop struct {
	node *pgNode
	more int // the other starts or ends this stop stands for
}

// route is one line through the graph: from the first start along the first
// edge out of each node to an end.
func (g *pathGraphDoc) route() []routeStop {
	if len(g.starts) == 0 {
		return nil
	}
	next := map[string]string{}
	for _, e := range g.edges {
		if _, ok := next[e[0]]; !ok {
			next[e[0]] = e[1]
		}
	}
	start := g.starts[0]
	stops := []routeStop{{node: start, more: len(g.starts) - 1}}
	seen := map[string]bool{start.id: true}
	for id, ok := next[start.id]; ok && !seen[id]; id, ok = next[id] {
		seen[id] = true
		if n := g.byID[id]; n != nil {
			stops = append(stops, routeStop{node: n})
		}
	}
	if last := &stops[len(stops)-1]; len(stops) > 1 {
		for _, n := range g.ends {
			if n.id == last.node.id {
				last.more = len(g.ends) - 1
			}
		}
	}
	return stops
}

// ---- fix points ----

// fixPointsDoc is the stored witness_coverage.fix_points as the dashboard
// reads it (lib/paths.ts fixPoints); anything else in it is left out.
type fixPointsDoc struct {
	Basis     string   `json:"basis"`
	Witnesses looseInt `json:"witnesses"`
	Points    []struct {
		Covers       looseInt `json:"covers"`
		Alternatives []struct {
			Fix     string           `json:"fix"`
			Kind    string           `json:"kind"`
			Objects []map[string]any `json:"objects"`
			Detail  struct {
				Settings []any `json:"settings"`
				Assumed  any   `json:"assumed"`
			} `json:"detail"`
			Requests []any `json:"requests"`
		} `json:"alternatives"`
	} `json:"points"`
}

// looseInt is a count that may be missing or not a number (the digest can
// write a stored count as {}): only a number sets it, as the dashboard
// reads it (typeof === "number").
type looseInt struct {
	n  int64
	ok bool
}

func (x *looseInt) UnmarshalJSON(b []byte) error {
	var n json.Number
	if json.Unmarshal(b, &n) == nil {
		if v, err := n.Int64(); err == nil {
			x.n, x.ok = v, true
		}
	}
	return nil
}

func strs(v []any) []string {
	var out []string
	for _, x := range v {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (a *app) writeFixPoints(w io.Writer, d *digestDoc, p *digestPath, c func(string, string) string) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("pd_fixes")))
	var fp fixPointsDoc
	if len(p.FixPoints) > 0 && json.Unmarshal(p.FixPoints, &fp) != nil {
		fp = fixPointsDoc{}
	}
	basis := ""
	if fp.Witnesses.ok {
		basis = a.tf("pd_fixes_basis", fp.Witnesses.n)
	}
	fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_fixes_note", basis)))
	if len(fp.Points) == 0 {
		fmt.Fprintln(w, "  "+a.t("pd_no_fix"))
		return
	}
	for i, pt := range fp.Points {
		head := a.tf("pd_point", i+1)
		var tail []string
		if pt.Covers.ok {
			tail = append(tail, a.tf("pd_point_covers", pt.Covers.n))
		}
		if len(pt.Alternatives) > 1 {
			tail = append(tail, a.tf("pd_point_alts", len(pt.Alternatives)))
		}
		if len(tail) > 0 {
			head += "  " + c(cDim, strings.Join(tail, " · "))
		}
		fmt.Fprintln(w, "  "+c(cBold, head))
		for _, alt := range pt.Alternatives {
			line := "    " + c(cBold, a.codeLabel("fix_", alt.Fix)) + "  " + c(cDim, a.codeLabel("fixkind_", alt.Kind))
			if s, ok := alt.Detail.Assumed.(string); ok && s != "" {
				line += "  " + c(cYellow, a.tf("pd_assumed", s))
			}
			fmt.Fprintln(w, line)
			t := &table{}
			var objs []string
			for _, o := range alt.Objects {
				objs = append(objs, a.objText(d, o))
			}
			for k, list := range [][]string{objs, strs(alt.Detail.Settings), strs(alt.Requests)} {
				label := []string{"pd_objects", "pd_settings", "pd_requests"}[k]
				for j, s := range list {
					if j == 4 && len(list) > 5 {
						t.add("", c(cDim, a.tf("pd_more", len(list)-4)))
						break
					}
					l := ""
					if j == 0 {
						l = c(cDim, a.t(label))
					}
					t.add(l, s)
				}
			}
			t.print(w, "      ")
		}
	}
}

// ---- starts and targets ----

// relationsDoc is the digest's relations of a path (the stored
// witness_coverage.relations, points in the digest's fix points).
type relationsDoc struct {
	Complete bool      `json:"complete"`
	Reasons  []string  `json:"incomplete_reasons"`
	Total    looseInt  `json:"total"`
	Listed   looseInt  `json:"listed"`
	Items    []relItem `json:"items"`
	// ExOmitted: listed pairs whose example route the engine left out
	ExOmitted looseInt `json:"example_paths_omitted"`
}

// relItem is one start and target pair.
type relItem struct {
	Source    *relEnd  `json:"source"`
	Target    *relEnd  `json:"target"`
	Models    []string `json:"models"`
	Witnesses looseInt `json:"witnesses"`
	Points    []int    `json:"points"`
	Example   *exPath  `json:"example_path"`
}

// exPath is one witness of a pair step by step (the engine's example_path):
// the start (entry), bindings no step reads (path), then the steps in
// order, each with the objects it chose by name only.
type exPath struct {
	Model string `json:"model"`
	Steps []struct {
		Step    string `json:"step"`
		Action  string `json:"action"`
		Request string `json:"request"`
		Objects []struct {
			Label string `json:"label"`
		} `json:"objects"`
	} `json:"steps"`
	Omitted looseInt `json:"omitted"`
}

// relEnd is an end of a pair; infrastructure is the engine's mark of a
// node infrastructure end (daemonset_host_access, control_plane).
type relEnd struct {
	Label          string `json:"label"`
	Infrastructure string `json:"infrastructure"`
	// Variants: a target folded from several (attacker-made Pods of one
	// controller, one host file on every node): how many it stands for
	Variants looseInt `json:"variants"`
}

// infraStart: the pair starts from node infrastructure, so views fold it
// unless --include-infra.
func (it relItem) infraStart() bool {
	return it.Source != nil && it.Source.Infrastructure != ""
}

// writeRelations lists every start and target the path holds from, as the
// report has them: the first few, each with the fix points that cut it.
// The pairs that start from node infrastructure are folded into one line
// unless infra (--include-infra).
func (a *app) writeRelations(w io.Writer, p *digestPath, shown, id string, infra bool, c func(string, string) string) {
	if p.Value != "TRUE" {
		return
	}
	fmt.Fprintln(w)
	var rel relationsDoc
	if len(p.Relations) == 0 || json.Unmarshal(p.Relations, &rel) != nil || !rel.Total.ok {
		fmt.Fprintln(w, c(cBold, a.t("pd_rel")))
		fmt.Fprintln(w, "  "+a.t("pd_rel_none"))
		return
	}
	head := a.tf("pd_rel_complete", rel.Total.n)
	if !rel.Complete {
		var why []string
		for _, r := range rel.Reasons {
			why = append(why, a.codeLabel("relwhy_", r))
		}
		head = a.tf("pd_rel_incomplete", rel.Total.n, strings.Join(why, ", "))
	}
	if rel.Listed.ok && rel.Listed.n < rel.Total.n {
		head += " · " + a.tf("pd_rel_listed", rel.Listed.n)
	}
	fmt.Fprintln(w, c(cBold, a.t("pd_rel"))+"  "+c(cDim, head))
	items, folded := rel.Items, 0
	if !infra {
		items = nil
		for _, it := range rel.Items {
			if it.infraStart() {
				folded++
			} else {
				items = append(items, it)
			}
		}
	}
	const mostRels = 10
	// a route example takes a few lines a pair: the first pairs only
	const mostExamples = 3
	exShown := 0
	for i, it := range items {
		if i == mostRels {
			fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_more_rels", len(items)-mostRels, shown, id)))
			break
		}
		src, dst := a.t("pd_rel_no_start"), a.t("pd_rel_no_target")
		if it.Source != nil {
			src = it.Source.Label
		}
		if it.Target != nil {
			dst = c(cBold, shortHostLabel(it.Target.Label))
			if v := it.Target.Variants; v.ok && v.n > 1 {
				dst += " " + c(cDim, a.tf("pd_rel_variants", v.n))
			}
		}
		var tail []string
		if it.infraStart() {
			tail = append(tail, a.t("pd_rel_infra"))
		}
		if it.Witnesses.ok {
			tail = append(tail, a.tf("pd_witnesses", it.Witnesses.n))
		}
		if len(it.Models) > 0 {
			tail = append(tail, a.tf("pd_rel_models", strings.Join(it.Models, ", ")))
		}
		if len(it.Points) > 0 {
			var ns []string
			for _, n := range it.Points {
				ns = append(ns, fmt.Sprint(n+1))
			}
			tail = append(tail, a.tf("pd_rel_points", strings.Join(ns, ", ")))
		}
		fmt.Fprintln(w, "  "+src+" → "+dst+"   "+c(cDim, strings.Join(tail, " · ")))
		if it.Example != nil && len(it.Example.Steps) > 0 {
			if exShown < mostExamples {
				a.writeExample(w, it.Example, c)
			}
			exShown++
		}
	}
	if exShown > mostExamples {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_ex_more", mostExamples, shown, id)))
	}
	if rel.ExOmitted.ok && rel.ExOmitted.n > 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_ex_bound", rel.ExOmitted.n)))
	}
	if folded > 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("pd_rel_infra_folded", folded, shown, id)))
	}
}

// ---- the path's action recommendation ----

func (a *app) writePathRec(w io.Writer, rd *recDoc, rp *recPath, only string, c func(string, string) string) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("pd_rec")))
	switch {
	case rd == nil:
		fmt.Fprintln(w, "  "+a.t("pd_no_rec"))
		return
	case rp == nil:
		fmt.Fprintln(w, "  "+a.t("pd_no_rec_path"))
		return
	}
	t := &table{}
	risk := "—"
	if rp.score() >= 0 {
		risk = a.pathRiskText(*rp)
	}
	t.add(c(cDim, a.t("pd_risk")), risk)
	if im := rp.Impact; im != nil && (im.Label != "" || im.Severity != "") {
		s := im.Label
		if im.Severity != "" {
			s += "  " + c(cDim, im.Severity)
		}
		t.add(c(cDim, a.t("pd_impact_k")), s)
	}
	if lk := rp.Likelihood; lk != nil && lk.Level != "" {
		s := lk.Level
		if lk.Score != nil {
			s += "  " + c(cDim, fmt.Sprint(*lk.Score))
		}
		t.add(c(cDim, a.t("pd_likelihood")), s)
	}
	if len(rp.Residual) > 0 {
		var notes []string
		for _, r := range rp.Residual {
			if n := rd.LimitationNotes[r]; n != "" {
				r = n
			}
			notes = append(notes, r)
		}
		t.add(c(cDim, a.t("pd_residual")), strings.Join(notes, " · "))
	}
	t.print(w, "  ")
	if len(rp.Keys) == 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.t("rec_no_candidate")))
		return
	}
	idx := map[string]int{}
	for i, x := range rd.Candidates {
		idx[x.Key] = i
	}
	// every criterion picks the same fix: it is written once
	if keys, names, ok := sameTop(rp.Criteria); ok && only == "" {
		var labels []string
		for _, n := range names {
			labels = append(labels, a.criterionLabel(rd, n))
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  "+c(cBold, a.tf("pd_rec_same", len(names)))+"  "+c(cDim, strings.Join(labels, " · ")))
		for _, k := range keys {
			i, ok := idx[k]
			if !ok {
				fmt.Fprintln(w, "    "+k)
				continue
			}
			fmt.Fprintln(w, "    "+a.candName(rd, i, c))
			a.writeRiskBases(w, rd, i, c)
			a.writeCandCommands(w, rd.Candidates[i].Targets, c)
		}
		return
	}
	for _, cr := range rp.Criteria {
		if only != "" && cr.Criterion != only {
			continue
		}
		fmt.Fprintln(w)
		status := a.t("pd_status_" + cr.Reason.Status)
		if strings.HasPrefix(status, "pd_status_") {
			status = cr.Reason.Status
		}
		line := "  " + c(cBold, a.criterionLabel(rd, cr.Criterion))
		if status != "" {
			line += "  " + c(cDim, status)
		}
		if cr.Reason.Deciding != "" && len(cr.Ranked) > 1 {
			line += "  " + c(cDim, a.tf("rec_deciding", a.metricLabel(rd, cr.Criterion, cr.Reason.Deciding)))
		}
		fmt.Fprintln(w, line)
		top := cr.Top
		if cr.Reason.Status == "UNKNOWN" {
			top = nil
		}
		if len(top) == 0 {
			if len(cr.Ranked) == 0 && cr.unclassified() > 0 {
				fmt.Fprintln(w, "    "+c(cDim, a.t("rec_unclassified")))
			} else {
				fmt.Fprintln(w, "    "+c(cDim, a.t("rec_unknown")))
			}
			continue
		}
		for _, k := range top {
			i, ok := idx[k]
			if !ok {
				fmt.Fprintln(w, "    "+k)
				continue
			}
			fmt.Fprintln(w, "    "+a.candName(rd, i, c))
			if cr.Criterion == "RISK" {
				a.writeRiskBases(w, rd, i, c)
			}
			a.writeCandCommands(w, rd.Candidates[i].Targets, c)
		}
	}
}

// sameTop: two or more criteria, each with a decided top, all the same
// candidates; keys are those, names the criteria.
func sameTop(crs []recCriterion) (keys, names []string, ok bool) {
	if len(crs) < 2 {
		return nil, nil, false
	}
	for _, cr := range crs {
		if cr.Reason.Status == "UNKNOWN" || len(cr.Top) == 0 {
			return nil, nil, false
		}
		if keys == nil {
			keys = cr.Top
		} else if !slices.Equal(keys, cr.Top) {
			return nil, nil, false
		}
		names = append(names, cr.Criterion)
	}
	return keys, names, true
}

var (
	kubectlNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	kubectlKindRE = regexp.MustCompile(`^[A-Za-z]+$`)
)

// kubectlCommands returns safe `kubectl get/edit` commands for a candidate
// target (matching dashboard/frontend/src/components/manage.tsx). Targets
// with non-Kubernetes or unsafe names return nil.
func kubectlCommands(t recRef) []string {
	if !kubectlKindRE.MatchString(t.Kind) || !kubectlNameRE.MatchString(t.Name) {
		return nil
	}
	if t.Namespace != "" && !kubectlNameRE.MatchString(t.Namespace) {
		return nil
	}
	ref := strings.ToLower(t.Kind) + " " + t.Name
	if t.Namespace != "" {
		ref += " -n " + t.Namespace
	}
	return []string{"kubectl get " + ref + " -o yaml", "kubectl edit " + ref}
}

func (a *app) writeCandCommands(w io.Writer, targets []recRef, c func(string, string) string) {
	seen := map[string]bool{}
	var groups [][]string
	for _, t := range targets {
		cmds := kubectlCommands(t)
		if len(cmds) == 0 || seen[cmds[0]] {
			continue
		}
		seen[cmds[0]] = true
		groups = append(groups, cmds)
	}
	if len(groups) == 0 {
		return
	}
	fmt.Fprintln(w, "      "+c(cDim, a.t("pd_kubectl")))
	const maxTargets = 4
	for idx, cmds := range groups {
		if idx == maxTargets && len(groups) > maxTargets+1 {
			fmt.Fprintln(w, "        "+c(cDim, a.tf("pd_more", len(groups)-maxTargets)))
			break
		}
		for _, cmd := range cmds {
			fmt.Fprintln(w, "        "+c(cCyan, cmd))
		}
	}
}

// writeRiskBases is the 위험한 이유 of a candidate with its official rows
// each on a line: the documentation section, its link and CIS numbers.
func (a *app) writeRiskBases(w io.Writer, d *recDoc, i int, c func(string, string) string) {
	why := a.riskWhy(d, i)
	if why == "" {
		return
	}
	fmt.Fprintln(w, "      "+c(cDim, why))
	reasons, _, _ := a.riskReasons(d, i)
	official, _, _ := riskTop(reasons)
	if len(official) == 0 {
		return
	}
	fmt.Fprintln(w, "      "+c(cDim, a.t("pd_official")))
	for _, r := range official {
		line := "        " + r.Doc
		if r.Title != "" {
			line += "  " + c(cDim, r.Title)
		}
		if len(r.CIS) > 0 {
			line += "  " + c(cDim, "CIS "+strings.Join(r.CIS, ", "))
		}
		fmt.Fprintln(w, line)
		if r.URL != "" {
			fmt.Fprintln(w, "          "+c(cCyan, r.URL))
		}
	}
}

// writeExample is a pair's example route under its line: one line a step,
// the step's action and request, then the objects it chose.
func (a *app) writeExample(w io.Writer, e *exPath, c func(string, string) string) {
	fmt.Fprintln(w, "      "+c(cDim, a.tf("pd_ex", e.Model)))
	t := &table{}
	for _, s := range e.Steps {
		name := s.Step
		switch {
		case s.Step == "entry":
			name = a.t("pd_ex_entry")
		case s.Step == "path":
			name = a.t("pd_ex_path")
		case len(s.Step) > 1 && s.Step[0] == 's':
			if n, err := strconv.Atoi(s.Step[1:]); err == nil {
				name = a.tf("pd_ex_step", n)
			}
		}
		var line []string
		if s.Action != "" {
			act := s.Action
			if s.Request != "" && s.Request != s.Action { // an operation named as its action
				act += " " + c(cDim, "("+s.Request+")")
			}
			line = append(line, act)
		}
		var objs []string
		for _, o := range s.Objects {
			if o.Label != "" {
				objs = append(objs, o.Label)
			}
		}
		const mostObjs = 4
		if len(objs) > mostObjs {
			objs = append(objs[:mostObjs], a.tf("pd_more", len(objs)-mostObjs))
		}
		if len(objs) > 0 {
			line = append(line, strings.Join(objs, ", "))
		}
		t.add(c(cDim, name), strings.Join(line, ": "))
	}
	t.print(w, "        ")
	if e.Omitted.ok && e.Omitted.n > 0 {
		fmt.Fprintln(w, "        "+c(cDim, a.tf("pd_ex_omitted", e.Omitted.n)))
	}
}
