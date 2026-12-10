package criteria

import (
	"fmt"

	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// Env is what a criterion may read.
type Env struct {
	Set        *candidate.Set
	Report     *adapter.Report
	Index      *cluster.Index
	Impact     *policy.Impact
	Procedures *policy.Procedures
	// SettingImpact is the setting -> impact class table the risk criterion
	// ranks by first.
	SettingImpact *policy.SettingImpact
	// PathScores are the path risk scores (impact x likelihood) the risk
	// criterion ranks by last.
	PathScores PathScores
}

// MetricDef is one metric a criterion exposes to the metric catalog, so
// that user-declared criteria (custom package) can rank by it.
type MetricDef struct {
	Name        string
	Dir         rank.Direction // the direction the built-in criterion uses
	Description string
}

// Provider is a built-in criterion. This list is the code-level port:
// a new built-in criterion is one more Provider. Users add criteria
// without code through the criteria file (custom package), ranking by the
// metrics the providers expose.
type Provider struct {
	ID    string
	Label string
	// Prefix names the provider's metrics in the catalog (<prefix>.<metric>).
	Prefix string
	Build  func(Env) *Result
	// Exposed are the metrics in the catalog: the ranking metrics (Spec)
	// and any other integer fields of the metrics map worth ranking by.
	Exposed []MetricDef
	// PathPrefix, when set, gives extra leading metrics in a path's ranking.
	PathPrefix func(set *candidate.Set, pathID string) ([]rank.Metric, map[string]rank.Vector)
}

// Builtins are the built-in criteria in output order.
var Builtins = []Provider{
	{ID: Risk, Label: "위험도 우선", Prefix: "risk",
		Build: func(e Env) *Result { return RiskPriority(e.Set, e.PathScores, e.Index, e.SettingImpact) },
		Exposed: []MetricDef{
			{"setting_score", rank.Higher, "조치가 없애는 설정(규칙·설정 항목)의 최고 영향 점수(설정 대응표 policy/setting-impact.yaml, 점수는 영향 등급표의 분류 점수)"},
			{"scope", rank.Higher, "그 설정이 미치는 범위(1 이름 지정 하나·노드 하나, 2 네임스페이스·여러 노드, 3 클러스터·모든 노드)"},
			{"max_impact", rank.Higher, "끊는 경로의 최고 시나리오 영향 점수(승인된 영향 등급표)"},
			{"max_score", rank.Higher, "끊는 경로의 최고 경로 위험도(영향 점수 × 경로 가능성, 가능성표 미승인이면 영향 점수. 참고용, 위험도 기준의 순위에는 쓰지 않는다)"},
			{"paths_at_max", rank.Higher, "최고 위험도인 끊는 경로 수(참고용, 위험도 기준의 순위에는 쓰지 않는다)"},
			{"max_score_touched", rank.Higher, "일부만 덮는 경로까지 포함한 최고 경로 위험도(참고용, 순위에 쓰지 않는다)"},
			{"graded_paths", rank.Higher, "위험도가 있는 덮는 경로 수(참고용, 순위에 쓰지 않는다)"},
		}},
	{ID: ServiceImpact, Label: "서비스 영향 최소", Prefix: "service",
		Build: func(e Env) *Result { return ServiceImpactMin(e.Set, e.Index) },
		Exposed: []MetricDef{
			{"services", rank.Lower, "영향받는 Service 수"},
			{"workloads", rank.Lower, "영향받는 워크로드 수(소유 체인 최상위와 템플릿)"},
			{"pods", rank.Lower, "영향받는 실행 중 Pod 수"},
			{"subjects", rank.Lower, "권한이 바뀌는 subject 수"},
			{"removed_verbs", rank.Lower, "빼는 verb 수(* 는 8)"},
			{"restarted_pods", rank.Lower, "다시 만들어지거나 멈추는 Pod 수(설정 조치)"},
			{"removed_settings", rank.Lower, "빼는 설정 수(설정 조치)"},
			{"service_accounts", rank.Lower, "영향받는 ServiceAccount 수"},
		}},
	{ID: Blocking, Label: "차단 효과 최대", Prefix: "blocking",
		Build: func(e Env) *Result { return BlockingEffect(e.Set) },
		Exposed: []MetricDef{
			{"cut_paths", rank.Higher, "혼자 끊는(잔여 없이 모두 덮는) 경로 수"},
			{"path_share", rank.Higher, "경로별 덮는 증인 비율의 합"},
			{"touched_paths", rank.Higher, "일부라도 덮는 경로 수"},
		},
		PathPrefix: func(set *candidate.Set, pathID string) ([]rank.Metric, map[string]rank.Vector) {
			return PathBlockingSpec, PathBlockingPrefix(set, pathID)
		}},
	{ID: Ease, Label: "조치 용이성 우선", Prefix: "ease",
		Build: func(e Env) *Result { return EaseFirst(e.Set, e.Procedures) },
		Exposed: []MetricDef{
			{"grade", rank.Lower, "절차 등급(SIMPLE 0, MODERATE 1, COMPLEX 2)"},
			{"resources", rank.Lower, "바꾸는 객체 수"},
			{"steps", rank.Lower, "적용·확인·복구 단계 수"},
			{"changes", rank.Lower, "사람이 따로 하는 작업 수(객체 편집 1개당 1, 규칙 나누기·와일드카드 풀기·autoupdate 어노테이션·Pod 다시 만들기는 각각 1 더함)"},
		}},
}

// Labels are the Korean names of the built-in criteria.
var Labels = map[string]string{}

// Order is the output order of the built-in criteria.
var Order []string

func init() {
	for _, p := range Builtins {
		Labels[p.ID] = p.Label
		Order = append(Order, p.ID)
	}
}

// ProviderOf returns a built-in criterion by id.
func ProviderOf(id string) (Provider, bool) {
	for _, p := range Builtins {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// CatalogEntry is one metric of the catalog.
type CatalogEntry struct {
	Name        string `json:"name"`
	Criterion   string `json:"criterion"`
	Direction   string `json:"direction"`
	Description string `json:"description"`
}

// Catalog lists every exposed metric (<prefix>.<metric>).
func Catalog() []CatalogEntry {
	var out []CatalogEntry
	for _, p := range Builtins {
		for _, m := range p.Exposed {
			out = append(out, CatalogEntry{Name: p.Prefix + "." + m.Name, Criterion: p.ID, Direction: DirName(m.Dir), Description: m.Description})
		}
	}
	return out
}

// DirName is the file and output name of a direction.
func DirName(d rank.Direction) string {
	if d == rank.Lower {
		return "lower"
	}
	return "higher"
}

// ParseDir reads a direction name.
func ParseDir(s string) (rank.Direction, bool) {
	switch s {
	case "higher":
		return rank.Higher, true
	case "lower":
		return rank.Lower, true
	}
	return rank.Higher, false
}

// Values are the catalog metric values of every candidate, read from the
// built-in results. A candidate a criterion could not rank has none of
// that criterion's metrics; Missing gives the criterion's reason.
type Values struct {
	Of      map[string]map[string]float64 // key -> metric -> value
	Missing map[string]map[string]string  // key -> criterion -> reason
	owner   map[string]string             // metric -> criterion
}

// Get returns a metric of a candidate, or the reason it is missing.
func (v *Values) Get(key, metric string) (float64, string) {
	if x, ok := v.Of[key][metric]; ok {
		return x, ""
	}
	if r := v.Missing[key][v.owner[metric]]; r != "" {
		return 0, r
	}
	return 0, "not_evaluated"
}

// CatalogValues reads the catalog values from built-in results by id.
func CatalogValues(results map[string]*Result) (*Values, error) {
	v := &Values{Of: map[string]map[string]float64{}, Missing: map[string]map[string]string{}, owner: map[string]string{}}
	for _, p := range Builtins {
		r := results[p.ID]
		if r == nil {
			return nil, fmt.Errorf("criterion %s was not computed", p.ID)
		}
		specIdx := map[string]int{}
		for i, m := range r.Spec {
			specIdx[m.Name] = i
		}
		for _, m := range p.Exposed {
			v.owner[p.Prefix+"."+m.Name] = p.ID
		}
		for key, reason := range r.Unknown {
			if v.Missing[key] == nil {
				v.Missing[key] = map[string]string{}
			}
			v.Missing[key][p.ID] = reason
		}
		for key, vec := range r.Vectors {
			if v.Of[key] == nil {
				v.Of[key] = map[string]float64{}
			}
			for _, m := range p.Exposed {
				name := p.Prefix + "." + m.Name
				if i, ok := specIdx[m.Name]; ok {
					v.Of[key][name] = vec[i]
					continue
				}
				x, ok := number(r.Metrics[key][m.Name])
				if !ok {
					return nil, fmt.Errorf("criterion %s: metric %s of %s is not a number", p.ID, m.Name, key)
				}
				v.Of[key][name] = x
			}
		}
	}
	return v, nil
}

func number(x any) (float64, bool) {
	switch n := x.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}
