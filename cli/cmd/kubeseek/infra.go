package main

import (
	"fmt"
	"sort"
	"strings"
)

// Paths from node infrastructure:
// a path all of whose observed witnesses start in a DaemonSet Pod with
// host access (CNI, kube-proxy, a runtime security agent) or a control
// plane Pod is node_infrastructure in the action recommendation's
// start_scope. Its score and grade stay as they are, but it is not what
// the user can fix in their own workloads, so the summary's path list and
// recommendations show the workload paths only and say in one line how
// many were left out; --include-infra shows them as a group of their own.
// The verdict counts and --fail-on-paths still count every path.

func init() {
	for k, v := range infraMessages {
		messages[k] = v
	}
}

const limNodeInfra = "node_infrastructure_component"

var infraMessages = map[string][2]string{
	"f_include_infra": {"also show the paths that start from node infrastructure components (DaemonSets with host access, control plane Pods), as a group of their own; with --path, the start → target pairs that start from them",
		"노드 인프라 구성 요소(호스트 접근 DaemonSet, 컨트롤 플레인 Pod)에서 시작하는 경로도 따로 묶어 보이기; --path와 함께면 거기서 출발하는 시작 → 목표 쌍도 보이기"},
	"infra_hidden": {"%d paths that hold start from node infrastructure components only%s: left out of the list and the recommendations above.",
		"노드 인프라 구성 요소에서만 시작하는 성립 경로 %d개%s는 위 목록과 조치 추천에서 뺐습니다."},
	"infra_show": {"See them:", "보기:"},
	"infra_none_workload": {"No path that holds starts outside node infrastructure components.",
		"노드 인프라 구성 요소 밖에서 시작하는 성립 경로는 없습니다."},
	"infra_title":    {"Paths from node infrastructure components", "노드 인프라 구성 요소에서 시작하는 경로"},
	"infra_why":      {"Every observed case starts in a DaemonSet Pod with host access or a control plane Pod. Scores and grades are as they are.", "관측 사례가 모두 호스트 접근 DaemonSet Pod나 컨트롤 플레인 Pod에서 시작합니다. 점수와 등급은 그대로입니다."},
	"infra_observed": {"Judged by the observed cases: the path enumeration did not finish, so cases from app Pods may remain.", "관측 사례 기준입니다. 경로 열거가 끝나지 않아 앱 Pod에서 시작하는 사례가 남았을 수 있습니다."},
	"infra_starts":   {"starts in: %s", "시작: %s"},
	"infra_cp":       {"control plane Pods", "컨트롤 플레인 Pod"},
	"infra_ds":       {"node infrastructure component (vendor setting)", "노드 인프라 구성 요소(벤더 설정)"},
	"infra_cpc":      {"control plane component", "컨트롤 플레인 구성 요소"},
	"lim_" + limNodeInfra: {"This is a setting of a node infrastructure component (a DaemonSet with host access): it may not work without it, so check whether the vendor documents an alternative (a mode with fewer privileges, another component).",
		"노드 인프라 구성 요소(호스트 접근 설정을 가진 DaemonSet)의 설정이다. 이 설정 없이는 구성 요소가 동작하지 않을 수 있으니 벤더가 문서화한 대안(권한을 줄인 모드, 대체 구성 요소)이 있는지 확인한다"},
	"pd_infra": {"Starts from node infrastructure components only: %s. The summary leaves it out unless --include-infra.",
		"노드 인프라 구성 요소에서만 시작하는 경로입니다: %s. 요약은 --include-infra일 때만 보입니다."},
}

// startScope is where the observed witnesses of a path start.
type startScope struct {
	Scope  string `json:"scope"` // node_infrastructure | workload
	Basis  string `json:"basis"`
	Reason string `json:"reason"`
	Starts []struct {
		Start          string   `json:"start"` // namespace/pod
		Class          string   `json:"class"`
		Infrastructure string   `json:"infrastructure"`
		Owner          *recRef  `json:"owner"`
		Settings       []string `json:"settings"`
		Witnesses      int64    `json:"witnesses"`
	} `json:"starts"`
	Limitations []string `json:"limitations"`
}

// infraPaths are the paths from node infrastructure: the summary's list
// (paths without candidates included) and every path result that says
// so. An output from before start_scope has none.
func (d *recDoc) infraPaths() map[string]bool {
	m := map[string]bool{}
	if d == nil {
		return m
	}
	for _, id := range d.Summary.NodeInfra {
		m[id] = true
	}
	for _, p := range d.Paths {
		if p.StartScope != nil && p.StartScope.Scope == "node_infrastructure" {
			m[p.PathID] = true
		}
	}
	return m
}

// infraKind is the tag of a candidate on a node infrastructure component.
func (a *app) infraKind(kind string) string {
	switch kind {
	case "daemonset_host_access":
		return a.t("infra_ds")
	case "control_plane":
		return a.t("infra_cpc")
	case "":
		return ""
	}
	return kind
}

// limitationNote is the text of a limitation code: the output's own in
// Korean, the CLI's in English (or when the output has none), else the code.
func (a *app) limitationNote(d *recDoc, code string) string {
	if a.lang == "ko" && d != nil && d.LimitationNotes[code] != "" {
		return d.LimitationNotes[code]
	}
	if s := a.t("lim_" + code); !strings.HasPrefix(s, "lim_") {
		return s
	}
	if d != nil && d.LimitationNotes[code] != "" {
		return d.LimitationNotes[code]
	}
	return code
}

// infraStarts names where paths from node infrastructure start: the
// DaemonSets, then control plane Pods, then other Pods, at most four.
func (a *app) infraStarts(ps []*recPath) string {
	seen := map[string]bool{}
	var ds, other []string
	cp := false
	for _, p := range ps {
		if p == nil || p.StartScope == nil {
			continue
		}
		for _, s := range p.StartScope.Starts {
			switch {
			case s.Owner != nil && s.Owner.Name != "":
				n := s.Owner.Kind + " " + s.Owner.Namespace + "/" + s.Owner.Name
				if s.Owner.Namespace == "" {
					n = s.Owner.Kind + " " + s.Owner.Name
				}
				if !seen[n] {
					seen[n] = true
					ds = append(ds, n)
				}
			case s.Infrastructure == "control_plane":
				cp = true
			case s.Start != "" && !seen[s.Start]:
				seen[s.Start] = true
				other = append(other, "Pod "+s.Start)
			}
		}
	}
	sort.Strings(ds)
	sort.Strings(other)
	all := ds
	if cp {
		all = append(all, a.t("infra_cp"))
	}
	all = append(all, other...)
	const most = 4
	if len(all) > most {
		return strings.Join(all[:most], ", ") + " " + a.tf("sum_more_ids", len(all)-most)
	}
	return strings.Join(all, ", ")
}

// severityOrder ranks the impact grades for the counts.
var severityOrder = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

// infraGrades is " (CRITICAL 3, MEDIUM 1)": the paths by impact grade,
// "" when none is graded.
func infraGrades(ps []*recPath) string {
	n := map[string]int{}
	for _, p := range ps {
		if p != nil && p.Impact != nil && p.Impact.Severity != "" {
			n[p.Impact.Severity]++
		}
	}
	if len(n) == 0 {
		return ""
	}
	keys := make([]string, 0, len(n))
	for k := range n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		oi, iok := severityOrder[keys[i]]
		oj, jok := severityOrder[keys[j]]
		switch {
		case iok && jok:
			return oi < oj
		case iok != jok:
			return iok
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, n[k])
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// observedOnly: some path's start scope rests on an unfinished enumeration.
func observedOnly(ps []*recPath) bool {
	for _, p := range ps {
		if p != nil && p.StartScope != nil {
			for _, l := range p.StartScope.Limitations {
				if l == "start_scope_from_observed_witnesses" {
					return true
				}
			}
		}
	}
	return false
}
