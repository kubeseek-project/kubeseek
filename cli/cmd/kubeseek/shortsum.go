package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// The short summary: one count line, the fixes that cut
// the most paths that hold, grouped by what they change, and where to look
// next. `--full` gives the whole summary (writeSummary).

func init() {
	for k, v := range shortMessages {
		messages[k] = v
	}
}

var shortMessages = map[string][2]string{
	"short_hold":      {"paths that hold: %d", "성립 경로 %d개"},
	"short_unknown":   {"undetermined: %d", "판단 불가 %d개"},
	"short_false":     {"do not hold: %d", "불성립 %d개"},
	"short_chk_fail":  {"failing posture checks: %d", "설정 점검 취약 %d개"},
	"short_infra":     {"%d of the paths that hold start only from node infrastructure and are left out of the fixes (--include-infra shows them).", "성립 경로 중 %d개는 노드 인프라에서만 시작해 조치 목록에서 뺐습니다(--include-infra로 보기)."},
	"short_fix_title": {"Fix first", "먼저 고칠 것"},
	"short_fix_note":  {"paths that hold each fix cuts on its own, estimated from the observed cases", "이것만 고쳐도 끊기는 성립 경로 수 · 관측 사례 기준 추정"},
	"short_or":        {" or ", " 또는 "},
	"short_fix_more":  {"... and %d more fixes", "... 외 조치 %d개"},
	"short_uncut":     {"%d paths that hold are not cut by any single fix: their points are in the full summary and the path detail.", "조치 하나로 끊기지 않는 성립 경로 %d개: 끊을 지점은 전체 요약과 경로 상세에 있습니다."},
	"short_no_cut":    {"No single fix cuts a path that holds: the points are in the full summary and the path detail.", "하나만으로 성립 경로를 끊는 조치가 없습니다. 끊을 지점은 전체 요약과 경로 상세에 있습니다."},
	"short_more":      {"More", "자세히 보기"},
	"f_full_summary":  {"print the whole summary (every path that holds, why paths are undetermined, the posture checks, notes) instead of the short one", "짧은 요약 대신 전체 요약 출력(성립 경로 전부, 판단 불가 이유, 설정 점검, 참고)"},
	"short_full":      {"full summary: paths, why undetermined, posture checks, notes", "전체 요약: 경로, 판단 불가 이유, 설정 점검, 참고"},
	"sum_rel":         {"start → target pairs the paths hold from: %d (over %d paths that hold)", "성립 관계(시작 → 목표) %d쌍 (성립 경로 %d개)"},
	"sum_rel_partial": {" · the lists of %d paths may miss some (the path detail says why)", " · 그중 %d개 경로는 목록이 빠졌을 수 있음 (이유는 경로 상세)"},
	"sum_rel_infra":   {" · %d more pairs start from node infrastructure, folded (path detail with --include-infra)", " · 노드 인프라 출발 %d쌍은 접음 (경로 상세에서 --include-infra로 보기)"},
}

// shortIn is what writeShort reads from writeSummary's pass over the paths.
type shortIn struct {
	nTrue, nUnknown, nFalse int
	nAcc, nPart, nInfra     int
	firstTrue               string
	exc                     *exceptions.Result
	rd                      *recDoc
	rels                    relTally
}

// relTally counts the starts and targets of the paths that hold, from
// their relations in the digest; a report without them counts none.
type relTally struct {
	paths, partial int   // paths with a list, those whose list may miss some
	pairs          int64 // their pairs, each path's counted on its own
	infra          int64 // of the listed pairs, those whose start is node infrastructure
}

func (r *relTally) add(p digestPath) {
	if len(p.Relations) == 0 {
		return
	}
	var rel relationsDoc
	if json.Unmarshal(p.Relations, &rel) != nil || !rel.Total.ok {
		return
	}
	r.paths++
	r.pairs += rel.Total.n
	if !rel.Complete || (rel.Listed.ok && rel.Listed.n < rel.Total.n) {
		r.partial++ // an unlisted pair may start anywhere
	}
	for _, it := range rel.Items {
		if it.infraStart() {
			r.infra++
		}
	}
}

// relLine is the one line on the starts and targets; "" without any list.
func (a *app) relLine(r relTally) string {
	if r.paths == 0 {
		return ""
	}
	s := a.tf("sum_rel", r.pairs-r.infra, r.paths)
	if r.infra > 0 {
		s += a.tf("sum_rel_infra", r.infra)
	}
	if r.partial > 0 {
		s += a.tf("sum_rel_partial", r.partial)
	}
	return s
}

// shortFix is the fixes of one target, in the short summary.
type shortFix struct {
	families []string
	target   string
	assumed  bool
	cut      map[string]bool
	risk     int   // the highest risk of the paths it cuts, -1: none graded
	cands    []int // its candidates in the recommendation
}

// cutIDs are the paths the fix cuts, sorted.
func (f *shortFix) cutIDs() []string {
	ids := make([]string, 0, len(f.cut))
	for id := range f.cut {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// writeShort prints the short summary and returns the paths that hold and
// no exception accepts, as writeSummary does.
//
//	KubeSeek 공격 경로  클러스터 k8s:… · 수집 2026-12-09 20:31
//
//	  성립 경로 19개 · 판단 불가 12개 · 불성립 351개 · 설정 점검 실패 20개
//
//	먼저 고칠 것  고치면 혼자 끊는 성립 경로 수 · 관측 사례 기준 추정
//	  1.  RBAC 바인딩 제거 또는 RBAC 규칙 축소  RoleBinding lab-batch/x   경로 8개
//
//	자세히 보기
//	  kubeseek report DIR --full   전체 요약: …
func (a *app) writeShort(w io.Writer, d *digestDoc, in summaryIn, s shortIn, c func(string, string) string) int {
	head := c(cBold, a.t("sum_title"))
	if d.ClusterID != "" {
		head += "  " + c(cDim, a.tf("sum_cluster", d.ClusterID, localTime(d.CollectedAt)))
	}
	fmt.Fprintln(w, head)
	if d.Mismatch {
		fmt.Fprintln(w, c(cYellow, a.t("sum_mismatch")))
	}

	// the one count line
	fmt.Fprintln(w)
	if v := in.chk.view; v != nil {
		a.accept(v, in.exc, d.ClusterID)
	}
	fmt.Fprintln(w, a.headLine(s.nTrue, s.nUnknown, s.nFalse, in.chk.view, c))
	if s.exc != nil && in.exc != nil {
		fmt.Fprintln(w, "  "+a.tf("sum_exc", s.nAcc, s.nPart, s.nTrue-s.nAcc-s.nPart, filepath.Base(in.exc.file)))
		// exceptions that do nothing here are worth a look now
		if ids := s.exc.OtherCluster; len(ids) > 0 {
			fmt.Fprintln(w, "  "+c(cYellow, a.tf("sum_exc_other", strings.Join(ids, ", "))))
		}
		if ids := s.exc.Unused; len(ids) > 0 {
			fmt.Fprintln(w, "  "+c(cYellow, a.tf("sum_exc_unused", strings.Join(ids, ", "))))
		}
	}
	if s.nInfra > 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("short_infra", s.nInfra)))
	}
	if l := a.relLine(s.rels); l != "" {
		fmt.Fprintln(w, "  "+c(cDim, l))
	}

	// fix first
	if s.nTrue > s.nAcc+s.nInfra {
		a.writeFixFirst(w, d, in, s, c)
	}

	// warnings the full summary would give in its notes
	if in.chk.note != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  "+c(cDim, in.chk.note))
	}
	if aw := d.AWSSupplement; aw != nil {
		for _, st := range aw.Collections {
			if st.Reason == "cluster_endpoint_unverified" {
				fmt.Fprintln(w, "  "+c(cYellow, a.t("warning")+":")+" "+a.t("sum_aws_endpoint_unverified"))
				break
			}
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("short_more")))
	next := &table{}
	next.add(c(cCyan, "kubeseek report "+in.shown+" --full"), a.t("short_full"))
	if s.firstTrue != "" {
		next.add(c(cCyan, "kubeseek report "+in.shown+" --path "+s.firstTrue), a.t("sum_next_path"))
	}
	if in.chk.view != nil {
		next.add(c(cCyan, "kubeseek checks "+in.shown), a.t("sum_next_checks"))
	}
	if in.html != "" {
		next.add(c(cCyan, in.html), a.t("sum_next_open"))
	} else {
		next.add(c(cCyan, "kubeseek report "+in.shown+" --format html"), a.t("sum_next_html"))
	}
	next.print(w, "  ")
	return s.nTrue - s.nAcc
}

// writeFixFirst lists the targets whose fixes cut the most paths that
// hold on their own: the fixes of one target are one line, their cut paths
// counted once.
func (a *app) writeFixFirst(w io.Writer, d *digestDoc, in summaryIn, s shortIn, c func(string, string) string) {
	if s.rd == nil {
		return
	}
	fixes, uncut := a.fixGroups(d, s.rd, s.exc, in.rec.infra)
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("short_fix_title"))+"  "+c(cDim, a.t("short_fix_note")))
	if len(fixes) == 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.t("short_no_cut")))
		return
	}
	const shown = 5
	t := &table{right: map[int]bool{3: true}}
	for i, f := range fixes {
		if i == shown {
			break
		}
		t.add(a.fixRow(i, f, c)...)
	}
	t.print(w, "  ")
	if len(fixes) > shown {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("short_fix_more", len(fixes)-shown)))
	}
	if uncut > 0 {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("short_uncut", uncut)))
	}
}

// fixRow is the line of fix i: number, what, target, paths it cuts.
func (a *app) fixRow(i int, f *shortFix, c func(string, string) string) []string {
	target := f.target
	if f.assumed {
		target += "  " + c(cDim, a.t("rec_assumed"))
	}
	return []string{fmt.Sprintf("%d.", i+1), c(cBold, strings.Join(f.families, a.t("short_or"))), target, c(cDim, a.tf("sum_paths", len(f.cut)))}
}

// fixGroups are the fixes of the recommendation by target, those that cut
// the most paths first, and how many open paths no single fix cuts. The
// paths a fix may count hold, no exception accepts them, and they do not
// start from node infrastructure only (unless infraShown).
func (a *app) fixGroups(d *digestDoc, rd *recDoc, exc *exceptions.Result, infraShown bool) (fixes []*shortFix, uncut int) {
	if rd == nil {
		return nil, 0
	}
	open := map[string]bool{}
	infra := rd.infraPaths()
	for _, p := range d.Paths {
		id := p.Scenario + "/" + p.Path
		if p.Value != "TRUE" || (infra[id] && !infraShown) {
			continue
		}
		if exc != nil {
			if pr := exc.Path(p.Scenario, p.Path); pr != nil && pr.State == exceptions.Accepted {
				continue
			}
		}
		open[id] = true
	}
	risks := rd.pathRisks()
	byTarget := map[string]*shortFix{}
	cutAny := map[string]bool{}
	for i, x := range rd.Candidates {
		if x.Infrastructure != "" && !infraShown {
			continue
		}
		var cut []string
		for _, p := range x.Paths {
			if p.Cut && open[p.PathID] {
				cut = append(cut, p.PathID)
			}
		}
		if len(cut) == 0 {
			continue
		}
		key, target := fixObject(x.Key)
		if key == "" {
			key, target = x.Key, a.targetText(rd, i)
		}
		f := byTarget[key]
		if f == nil {
			f = &shortFix{target: target, cut: map[string]bool{}, risk: -1}
			byTarget[key] = f
			fixes = append(fixes, f)
		}
		if fam := a.familyLabel(rd, x.Family); !contains(f.families, fam) {
			f.families = append(f.families, fam)
		}
		f.assumed = f.assumed || x.Assumed != ""
		f.cands = append(f.cands, i)
		for _, id := range cut {
			f.cut[id] = true
			cutAny[id] = true
			if r, ok := risks[id]; ok {
				f.risk = max(f.risk, r)
			}
		}
	}
	sort.SliceStable(fixes, func(i, j int) bool {
		if len(fixes[i].cut) != len(fixes[j].cut) {
			return len(fixes[i].cut) > len(fixes[j].cut)
		}
		if fixes[i].risk != fixes[j].risk {
			return fixes[i].risk > fixes[j].risk
		}
		return fixes[i].target < fixes[j].target
	})
	return fixes, len(open) - len(cutAny)
}

// fixObject is the object a candidate key fixes ("family|KIND|Kind/ns/name
// |…"): the fixes of one object are one line (removing a RoleBinding or
// narrowing its Role; each host access setting of one DaemonSet). "": a
// key of another shape.
func fixObject(key string) (id, text string) {
	parts := strings.Split(key, "|")
	if len(parts) < 3 {
		return "", ""
	}
	obj := strings.Split(parts[2], "/")
	if len(obj) != 3 || obj[0] == "" || obj[2] == "" {
		return "", ""
	}
	text = obj[0] + " " + obj[2]
	if obj[1] != "" {
		text = obj[0] + " " + obj[1] + "/" + obj[2]
	}
	return parts[2], text
}

// familyLabel is the shown name of a candidate family.
func (a *app) familyLabel(d *recDoc, family string) string {
	if l := a.t("fam_" + family); l != "fam_"+family {
		return l
	}
	if l := d.FamilyLabels[family]; l != "" {
		return l
	}
	return family
}

// targetText names the targets of candidate i: the first, and how many
// more.
func (a *app) targetText(d *recDoc, i int) string {
	x := d.Candidates[i]
	if len(x.Targets) == 0 {
		return ""
	}
	t := x.Targets[0]
	obj := t.Name
	if t.Namespace != "" {
		obj = t.Namespace + "/" + t.Name
	}
	s := t.Kind + " " + obj
	if len(x.Targets) > 1 {
		s += " " + a.tf("sum_more_ids", len(x.Targets)-1)
	}
	return s
}
