package main

import (
	"fmt"
	"sort"
	"strings"
)

// Why the risk criterion grades a candidate as it does (setting table
// 1.1): the setting table rows its removed settings
// match, each with the Kubernetes documentation section it is taken from
// and the CIS Kubernetes Benchmark recommendations on the same risk. The
// same reading as the dashboard's 위험한 이유 (dashboard/frontend/src/lib/
// recommend.ts riskReasons, components/recommendation-parts.tsx RiskReasons):
// the class and scope of the highest grade, its official rows, and the
// table's own rows, lower grades and unclassified settings as counts. The
// score is not shown. Nothing is graded again here.

func init() {
	for k, v := range riskWhyMessages {
		messages[k] = v
	}
}

var riskWhyMessages = map[string][2]string{
	"rw_title":        {"Why risky", "위험한 이유"},
	"rw_token":        {"token permissions", "토큰 권한"},
	"rw_more_classes": {"and %d more", "외 %d"},
	"rw_official":     {"official bases: %d", "공식 근거 %d개"},
	"rw_own":          {"the table's own rows: %d", "자체 분류 %d개"},
	"rw_lower":        {"lower grades: %d", "낮은 등급 %d개"},
	"rw_unclassified": {"settings outside the table: %d", "표 밖 설정 %d개"},
	"rw_scope_rbac_1": {"named objects", "이름 지정 객체"},
	"rw_scope_rbac_2": {"a whole namespace", "네임스페이스 전체"},
	"rw_scope_rbac_3": {"the whole cluster", "클러스터 전체"},
	"rw_scope_host_1": {"one node", "노드 하나"},
	"rw_scope_host_2": {"several nodes", "여러 노드"},
	"rw_scope_host_3": {"every node", "모든 노드"},
	// the impact classes of the approved impact table (recommend
	// policy/impact.yaml); a Korean summary takes the document's own
	// class_labels first, an unknown class shows its key
	"cls_cluster_control":      {"control of the whole cluster", "클러스터 전체 관리 권한 확보"},
	"cls_node_control":         {"control of a node's operating system", "노드 운영체제 제어"},
	"cls_workload_execution":   {"running new code in the target workloads", "대상 워크로드의 새 코드 실행 통제"},
	"cls_credential_access":    {"key permissions through usable credentials", "사용 가능한 자격증명으로 중요 권한 확보"},
	"cls_cross_boundary_read":  {"reading Secrets across a permission boundary", "권한 경계를 넘는 Secret 읽기"},
	"cls_service_control":      {"control of service traffic or availability", "서비스 요청 흐름 또는 가용성 통제"},
	"cls_resource_consumption": {"unlimited resource creation and use", "제한 없는 자원 생성과 소비"},
	"cls_limited_read":         {"limited Secret, file or traffic reads", "제한된 Secret·파일·트래픽 읽기"},
	"cls_limited_write":        {"changes to host files of a known scope", "범위가 확인된 호스트 파일 수정"},
	"cls_evidence_deletion":    {"fewer traces by deleting Events", "Event 삭제로 조사 단서 감소"},
	"cls_internal_reach":       {"probing or reaching internal targets", "내부 대상 탐색 또는 도달"},
}

// riskReason is one setting table row a candidate's removed settings match.
type riskReason struct {
	Row      string
	Doc      string // the documentation section, or the table's own wording
	Source   string // RBAC, PSS, or OWN
	Title    string
	URL      string
	CIS      []string
	Class    string // the impact class's shown name
	Score    int
	Scope    string
	Settings []string // the removed settings this row matched
}

// riskReasons are the rows a candidate's removed settings match, highest
// score first; token tells whether one came through a token's permissions
// (a T-01/R-09 row is read as R-09); unclassified counts the settings no
// row scores. Empty for a document without setting_basis.
func (a *app) riskReasons(d *recDoc, i int) (reasons []riskReason, token bool, unclassified int) {
	m, basis := d.Candidates[i].Metrics.Risk, d.SettingBasis
	if m == nil || basis == nil {
		return nil, false, 0
	}
	byRow := map[string]int{}
	for _, s := range m.Settings {
		parts := strings.Split(s.Row, "/")
		row := parts[len(parts)-1]
		if len(parts) > 1 {
			token = true
		}
		b, ok := basis.Rows[row]
		if !ok {
			continue
		}
		setting := strings.TrimPrefix(s.Setting, "T-01/")
		// the matches come highest score and widest scope first: a row's
		// first match is its grade
		if j, ok := byRow[row]; ok {
			if !contains(reasons[j].Settings, setting) {
				reasons[j].Settings = append(reasons[j].Settings, setting)
			}
			continue
		}
		byRow[row] = len(reasons)
		doc := b.Doc
		if v, ok := strings.CutPrefix(doc, "(자체 분류: "); ok && strings.HasSuffix(v, ")") {
			doc = strings.TrimSuffix(v, ")")
		}
		reasons = append(reasons, riskReason{
			Row: row, Doc: doc, Source: b.Source, Title: b.Title, URL: b.URL, CIS: b.CIS,
			Class: a.classLabel(d, s.Class), Score: s.Score, Scope: a.scopeLabel(row, s.Scope), Settings: []string{setting},
		})
	}
	sort.SliceStable(reasons, func(x, y int) bool {
		if reasons[x].Score != reasons[y].Score {
			return reasons[x].Score > reasons[y].Score
		}
		return naturalLess(reasons[x].Row, reasons[y].Row)
	})
	return reasons, token, len(m.Unclassified)
}

// classLabel is the shown name of an impact class: in Korean the
// document's own, else the CLI's, else the key.
func (a *app) classLabel(d *recDoc, class string) string {
	if l := d.SettingBasis.ClassLabels[class]; l != "" && a.lang == "ko" {
		return l
	}
	if l := a.t("cls_" + class); !strings.HasPrefix(l, "cls_") {
		return l
	}
	if l := d.SettingBasis.ClassLabels[class]; l != "" {
		return l
	}
	return class
}

// scopeLabel names a scope: a workload or node row (W-, N-) by nodes, an
// RBAC row by objects.
func (a *app) scopeLabel(row string, scope int) string {
	kind := "rbac"
	if strings.HasPrefix(row, "W-") || strings.HasPrefix(row, "N-") {
		kind = "host"
	}
	if l := a.t(fmt.Sprintf("rw_scope_%s_%d", kind, scope)); !strings.HasPrefix(l, "rw_") {
		return l
	}
	return fmt.Sprint(scope)
}

// riskTop splits the reasons into the highest grade's official rows, its
// rows of the table's own, and the rest.
func riskTop(reasons []riskReason) (official, own, rest []riskReason) {
	for _, r := range reasons {
		switch {
		case r.Score != reasons[0].Score:
			rest = append(rest, r)
		case r.Source == "OWN":
			own = append(own, r)
		default:
			official = append(official, r)
		}
	}
	return official, own, rest
}

// riskCIS are the CIS numbers of the rows, once each, in number order.
func riskCIS(rows []riskReason) []string {
	var out []string
	for _, r := range rows {
		for _, id := range r.CIS {
			if !contains(out, id) {
				out = append(out, id)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return naturalLess(out[i], out[j]) })
	return out
}

// riskWhy is the one-line 위험한 이유 of candidate i:
//
//	위험한 이유: 클러스터 전체 관리 권한 확보 · 클러스터 전체 · 공식 근거 2개 (CIS 5.1.1, 5.1.3) · 표 밖 설정 1개
//
// "" when the document has no setting bases or the candidate no row.
func (a *app) riskWhy(d *recDoc, i int) string {
	reasons, token, unclassified := a.riskReasons(d, i)
	if len(reasons) == 0 {
		return ""
	}
	official, own, rest := riskTop(reasons)
	var classes []string
	for _, r := range reasons {
		if r.Score == reasons[0].Score && !contains(classes, r.Class) {
			classes = append(classes, r.Class)
		}
	}
	grade := classes[0]
	if len(classes) > 1 {
		grade += " " + a.tf("rw_more_classes", len(classes)-1)
	}
	if token {
		grade = a.t("rw_token") + " · " + grade
	}
	parts := []string{grade, reasons[0].Scope}
	if len(official) > 0 {
		s := a.tf("rw_official", len(official))
		if cis := riskCIS(official); len(cis) > 0 {
			s += " (CIS " + strings.Join(cis, ", ") + ")"
		}
		parts = append(parts, s)
	}
	if len(own) > 0 {
		parts = append(parts, a.tf("rw_own", len(own)))
	}
	if len(rest) > 0 {
		parts = append(parts, a.tf("rw_lower", len(rest)))
	}
	if unclassified > 0 {
		parts = append(parts, a.tf("rw_unclassified", unclassified))
	}
	return a.t("rw_title") + ": " + strings.Join(parts, " · ")
}

// naturalLess orders "R-2" before "R-10" and "5.1.3" before "5.1.10":
// digit runs by value, the rest as text.
func naturalLess(x, y string) bool {
	for x != "" && y != "" {
		dx, dy := digitRun(x), digitRun(y)
		if dx > 0 && dy > 0 {
			nx, ny := strings.TrimLeft(x[:dx], "0"), strings.TrimLeft(y[:dy], "0")
			if len(nx) != len(ny) {
				return len(nx) < len(ny)
			}
			if nx != ny {
				return nx < ny
			}
			x, y = x[dx:], y[dy:]
			continue
		}
		if x[0] != y[0] {
			return x[0] < y[0]
		}
		x, y = x[1:], y[1:]
	}
	return len(x) < len(y)
}

func digitRun(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}
