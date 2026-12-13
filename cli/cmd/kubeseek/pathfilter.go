package main

import (
	"fmt"
	"strings"
)

// Path filtering for `kubeseek report` (text, csv, ocsf, asff):
// narrows paths by scenario, verdict value, impact severity, namespace, or
// free-text search, matching the security graph filters in the dashboard.

func init() {
	for k, v := range pathFilterMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{
		"f_report_namespace": "NAMESPACE",
		"f_report_value":     "VALUE",
		"f_report_severity":  "LEVEL",
		"f_report_search":    "TEXT",
	} {
		ownArgs[k] = v
	}
}

var pathFilterMessages = map[string][2]string{
	"f_report_namespace": {"keep only paths touching this namespace", "이 네임스페이스를 지나는 경로만 보기"},
	"f_report_value":     {"path verdicts to include: true, unknown, false, all", "보일 경로 판정: true, unknown, false, all"},
	"f_report_severity":  {"path impact severities to include: critical, high, medium, low (requires action-recommendations.json)", "보일 경로 심각도: critical, high, medium, low (action-recommendations.json 필요)"},
	"f_report_search":    {"keep only paths matching this text (id, name, effect, reason, or object)", "이 문구가 들어간 경로만 보기 (ID·이름·효과·사유·객체)"},
	"rep_cond_scenario":  {"scenario %s", "시나리오 %s"},
	"rep_cond_value":     {"verdict %s", "판정 %s"},
	"rep_cond_search":    {"search %q", "검색 %q"},
	"sum_filtered_none":  {"No paths match the filter.", "조건에 맞는 경로가 없습니다."},
}

var (
	pathValues     = []string{"true", "unknown", "false", "all"}
	pathSeverities = []string{"critical", "high", "medium", "low"}
)

type pathFilter struct {
	scenarios  []string
	values     []string // lower-case: true, unknown, false, all
	severities []string // lower-case: critical, high, medium, low
	namespace  string
	search     string
}

func (f pathFilter) withOnly(only []string) pathFilter {
	if len(f.scenarios) == 0 && len(only) > 0 {
		f.scenarios = only
	}
	return f
}

func (f pathFilter) extra() bool {
	return len(f.values) > 0 || len(f.severities) > 0 || f.namespace != "" || f.search != ""
}

func (f pathFilter) active() bool {
	return len(f.scenarios) > 0 || f.extra()
}

func (f pathFilter) firstExtraFlag() string {
	switch {
	case f.namespace != "":
		return "--namespace"
	case len(f.values) > 0:
		return "--value"
	case len(f.severities) > 0:
		return "--severity"
	case f.search != "":
		return "--search"
	}
	return ""
}

func (f pathFilter) matches(d *digestDoc, p digestPath, severity string) bool {
	if len(f.scenarios) > 0 && !matchAny(p.Scenario, f.scenarios) {
		return false
	}
	if len(f.values) > 0 && !contains(f.values, "all") && !contains(f.values, strings.ToLower(p.Value)) {
		return false
	}
	if len(f.severities) > 0 {
		if severity == "" || !contains(f.severities, strings.ToLower(severity)) {
			return false
		}
	}
	if f.namespace != "" && !pathInNamespace(d, p, f.namespace) {
		return false
	}
	if f.search != "" && !pathMatchesSearch(d, p, strings.ToLower(f.search)) {
		return false
	}
	return true
}

func (f pathFilter) describe(a *app) string {
	var parts []string
	if len(f.scenarios) > 0 {
		parts = append(parts, a.tf("rep_cond_scenario", strings.Join(f.scenarios, ", ")))
	}
	if f.namespace != "" {
		parts = append(parts, a.tf("chk_cond_ns", f.namespace))
	}
	if len(f.severities) > 0 {
		parts = append(parts, strings.ToUpper(strings.Join(f.severities, ", ")))
	}
	if len(f.values) > 0 {
		parts = append(parts, a.tf("rep_cond_value", strings.Join(f.values, ", ")))
	}
	if f.search != "" {
		parts = append(parts, a.tf("rep_cond_search", f.search))
	}
	return strings.Join(parts, " · ")
}

func pathInNamespace(d *digestDoc, p digestPath, ns string) bool {
	for _, cn := range p.Connections {
		if refInNamespace(d, cn.Source, ns) || refInNamespace(d, cn.Target, ns) {
			return true
		}
		for _, uid := range cn.Via {
			if n, ok := d.Names[uid]; ok {
				if n.Namespace == ns || (n.Kind == "Namespace" && n.Name == ns) {
					return true
				}
			}
		}
	}
	return false
}

func refInNamespace(d *digestDoc, ref map[string]any, ns string) bool {
	if ref == nil {
		return false
	}
	if uid, _ := ref["uid"].(string); uid != "" {
		if n, ok := d.Names[uid]; ok {
			if n.Namespace == ns || (n.Kind == "Namespace" && n.Name == ns) {
				return true
			}
		}
	}
	if saUID, _ := ref["service_account_uid"].(string); saUID != "" {
		if n, ok := d.Names[saUID]; ok && n.Namespace == ns {
			return true
		}
	}
	if rns, _ := ref["namespace"].(string); rns == ns {
		return true
	}
	if kind, _ := ref["kind"].(string); kind == "Namespace" {
		if name, _ := ref["name"].(string); name == ns {
			return true
		}
	}
	for _, nested := range []string{"service_ref", "node_ref"} {
		if sub, ok := ref[nested].(map[string]any); ok && refInNamespace(d, sub, ns) {
			return true
		}
	}
	return false
}

func pathMatchesSearch(d *digestDoc, p digestPath, q string) bool {
	for _, s := range []string{p.Scenario, p.Path, p.Scenario + "/" + p.Path, p.Name, p.Effect} {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	for _, r := range p.Reasons {
		if strings.Contains(strings.ToLower(r), q) {
			return true
		}
	}
	for _, cn := range p.Connections {
		if strings.Contains(strings.ToLower(cn.Effect), q) {
			return true
		}
		if refContains(d, cn.Source, q) || refContains(d, cn.Target, q) {
			return true
		}
		for _, uid := range cn.Via {
			if n, ok := d.Names[uid]; ok {
				if strings.Contains(strings.ToLower(fmt.Sprintf("%s %s/%s", n.Kind, n.Namespace, n.Name)), q) {
					return true
				}
			}
		}
	}
	return false
}

func refContains(d *digestDoc, ref map[string]any, q string) bool {
	if ref == nil {
		return false
	}
	if uid, _ := ref["uid"].(string); uid != "" {
		if n, ok := d.Names[uid]; ok {
			if strings.Contains(strings.ToLower(fmt.Sprintf("%s %s/%s", n.Kind, n.Namespace, n.Name)), q) {
				return true
			}
		}
	}
	for _, k := range []string{"kind", "namespace", "name", "container", "id", "provider", "mechanism"} {
		if v, _ := ref[k].(string); v != "" && strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	for _, nested := range []string{"service_ref", "node_ref"} {
		if sub, ok := ref[nested].(map[string]any); ok && refContains(d, sub, q) {
			return true
		}
	}
	return false
}
