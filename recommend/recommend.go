// Package recommend builds action-recommendations.json from a scenario
// report and the snapshot it was evaluated on.
package recommend

import (
	"errors"
	"fmt"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/custom"
	"github.com/kubeseek-project/kubeseek/recommend/likelihood"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
	"github.com/kubeseek-project/kubeseek/recommend/setting"
)

// Format is the output format name.
const Format = "kubeseek.action-recommendations.v1"

// Inputs of one run.
type Inputs struct {
	Report     *adapter.Report
	Context    *observation.Context
	Impact     *policy.Impact
	Procedures *policy.Procedures
	// Likelihood is the path likelihood table; nil or unapproved leaves
	// paths without likelihood and the risk criterion on impact alone.
	Likelihood *policy.Likelihood
	// SettingImpact is the setting -> impact class table of the risk
	// criterion; nil loads the embedded table.
	SettingImpact *policy.SettingImpact
	// Custom is the user-defined criteria; nil when none were given.
	Custom *custom.Set
	// Select is the criterion the user chose to be recommended by (a
	// built-in id or a user criterion id); empty when none was chosen.
	Select string

	// clusterScope also ranks every candidate at once (tests only; the
	// output ranks per path).
	clusterScope bool
}

// ErrBinding is returned when the report was not made from the given
// snapshot and supplement.
var ErrBinding = errors.New("input_binding_mismatch")

// ErrSelect is returned when the selected criterion does not exist.
var ErrSelect = errors.New("unknown_criterion")

// CheckBinding verifies that the report belongs to the snapshot and
// supplement.
func CheckBinding(rep *adapter.Report, ctx *observation.Context) error {
	if rep.SnapshotSHA256 != ctx.SnapshotSHA {
		return fmt.Errorf("%w: report snapshot_sha256 %s, snapshot %s", ErrBinding, rep.SnapshotSHA256, ctx.SnapshotSHA)
	}
	if rep.SupplementSHA256 != ctx.SupplementSHA {
		return fmt.Errorf("%w: report supplement_sha256 %q, supplement %q", ErrBinding, rep.SupplementSHA256, ctx.SupplementSHA)
	}
	return nil
}

// Output is the action-recommendations document.
type Output struct {
	Format           string         `json:"format"`
	ReportSHA256     string         `json:"report_sha256"`
	SnapshotSHA256   string         `json:"snapshot_sha256"`
	SupplementSHA256 any            `json:"supplement_sha256"`
	Policy           PolicyRef      `json:"policy"`
	Basis            string         `json:"basis"`
	Summary          Summary        `json:"summary"`
	Candidates       []CandidateOut `json:"candidates"`
	// Criteria lists the criteria every path is ranked by: the built-in
	// ones, then the user's in file order. A user picks one of them.
	Criteria []CriterionDef `json:"criteria"`
	// Selected is the chosen criterion id, nil when none was chosen.
	Selected       any                     `json:"selected_criterion"`
	PathResults    []PathResult            `json:"path_results"`
	MetricCatalog  []criteria.CatalogEntry `json:"metric_catalog"`
	Limitations    map[string]string       `json:"limitation_notes"`
	Families       map[string]string       `json:"family_labels"`
	CriteriaLabels map[string]string       `json:"criteria_labels"`
	// SettingBasis is what the setting table's rows rest on (official
	// documentation section, CIS recommendations), shown beside the RISK
	// grade; nil when no setting table was loaded.
	SettingBasis *policy.References `json:"setting_basis,omitempty"`

	// cluster ranks every candidate at once (Inputs.clusterScope).
	cluster []Ranking
}

// CriterionDef names one criterion of the output.
type CriterionDef struct {
	Criterion   string `json:"criterion"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source"`
	Kind        string `json:"kind"`
}

// Ranking is one criterion ranked over a scope: criteria.Ranked or
// custom.Result. Partition gives the criterion id, its tiers, its first
// tier and the scope's other keys (unknown, excluded).
type Ranking interface {
	Partition() (string, [][]string, []string, []string)
}

// PolicyRef pins the policy tables used.
type PolicyRef struct {
	ImpactSHA256      string `json:"impact_sha256"`
	ImpactVersion     string `json:"impact_policy_version"`
	ImpactStatus      string `json:"impact_status"`
	ProceduresSHA256  string `json:"procedures_sha256"`
	ProceduresVersion string `json:"procedures_policy_version"`
	// Likelihood table; null fields when none was loaded.
	LikelihoodSHA256  any `json:"likelihood_sha256"`
	LikelihoodVersion any `json:"likelihood_policy_version"`
	LikelihoodStatus  any `json:"likelihood_status"`
	// CriteriaSHA256 is the user criteria file, null when none was given.
	CriteriaSHA256 any `json:"criteria_sha256"`
	// Setting -> impact class table of the risk criterion.
	SettingImpactSHA256  string `json:"setting_impact_sha256"`
	SettingImpactVersion string `json:"setting_impact_policy_version"`
	SettingImpactStatus  string `json:"setting_impact_status"`
}

// Summary counts the input and output.
type Summary struct {
	TPaths                 int      `json:"t_paths"`
	TPathsWithCandidates   int      `json:"t_paths_with_candidates"`
	TPathsWithoutFixPoints []string `json:"t_paths_without_fix_points"`
	TPathsWithoutPoints    []string `json:"t_paths_without_points"`
	// TPathsUnsupportedOnly: paths whose fix points are all of fix kinds
	// without a variant (no candidate).
	TPathsUnsupportedOnly []string       `json:"t_paths_with_unsupported_points_only"`
	Candidates            int            `json:"candidates"`
	Targets               int            `json:"distinct_targets"`
	UnsupportedFixKinds   map[string]int `json:"unsupported_fix_kinds"`
	Criteria              int            `json:"criteria"`
	UserCriteria          int            `json:"user_criteria"`
	// NodeInfrastructurePaths: every T path, with or without candidates,
	// whose start scope is node_infrastructure (sorted).
	NodeInfrastructurePaths []string `json:"node_infrastructure_paths"`
}

// CandidateOut is one candidate in the output. Metrics are its values of
// each built-in criterion (absent for a criterion that has none for it).
type CandidateOut struct {
	*candidate.Candidate
	Description string                    `json:"description"`
	Metrics     map[string]map[string]any `json:"metrics"`
}

// PathResult ranks the candidates of one path by every criterion.
type PathResult struct {
	PathID       string         `json:"path_id"`
	ScenarioID   string         `json:"scenario_id"`
	ScenarioName string         `json:"scenario_name"`
	Witnesses    int64          `json:"witnesses"`
	Impact       PathImpact     `json:"impact"`
	Likelihood   PathLikelihood `json:"likelihood"`
	Risk         PathRisk       `json:"risk"`
	Points       int            `json:"points"`
	CutPoints    int64          `json:"cut_points"`
	Residual     []string       `json:"residual"`
	// StartScope: where the witnesses start; node_infrastructure paths are
	// shown apart from the default views.
	StartScope    StartScope `json:"start_scope"`
	CandidateKeys []string   `json:"candidate_keys"`
	Criteria      []Ranking  `json:"criteria"`
}

// PathLikelihood is how readily the path can happen (policy/likelihood.yaml):
// the factors of its easiest witness. Score is nil and Reason says why when
// it has none.
type PathLikelihood struct {
	Score        *int                `json:"score"`
	Level        string              `json:"level,omitempty"`
	Factors      *likelihood.Factors `json:"factors,omitempty"`
	BasisLineage string              `json:"basis_lineage,omitempty"`
	Reason       string              `json:"reason,omitempty"`
}

// PathRisk is the score the paths are ordered by and the RISK criterion
// ranks with: impact x likelihood, or the impact alone while the likelihood
// table is not approved (Basis says which). Score is nil and Reason says why
// when a part is missing.
type PathRisk struct {
	Score      *int   `json:"score"`
	Basis      string `json:"basis"`
	Impact     *int   `json:"impact"`
	Likelihood *int   `json:"likelihood"`
	Reason     string `json:"reason,omitempty"`
}

// pathRisk combines a path's impact grade and likelihood.
func pathRisk(g policy.Grade, a likelihood.Assessment, tableApproved bool) (PathLikelihood, PathRisk, criteria.PathScore) {
	pl := PathLikelihood{Reason: a.Reason}
	pr := PathRisk{Basis: criteria.RiskBasisImpactTimesLikelihood}
	if !tableApproved {
		pr.Basis = criteria.RiskBasisImpact
	}
	if a.Scored() {
		s := a.Score
		f := a.Factors
		pl = PathLikelihood{Score: &s, Level: a.Level, Factors: &f, BasisLineage: a.BasisLineage}
		pr.Likelihood = &s
	}
	if g.Status != policy.GradeOK {
		pr.Reason = g.Status
		return pl, pr, criteria.PathScore{Reason: g.Status}
	}
	im := g.Score
	pr.Impact = &im
	score := im
	switch {
	case !tableApproved:
	case a.Scored():
		score = im * a.Score
	default:
		pr.Reason = a.Reason
		return pl, pr, criteria.PathScore{Reason: a.Reason, Impact: im, Class: g.Class}
	}
	pr.Score = &score
	return pl, pr, criteria.PathScore{Score: score, Impact: im, Class: g.Class}
}

// PathImpact is the approved impact grade of the path's scenario
// (policy/impact.yaml), the same grade the RISK criterion uses. Score is nil
// and Reason says why when the scenario has no approved grade.
type PathImpact struct {
	Score    *int   `json:"score"`
	Severity string `json:"severity,omitempty"`
	Class    string `json:"class,omitempty"`
	Label    string `json:"label,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func pathImpact(g policy.Grade) PathImpact {
	if g.Status != policy.GradeOK {
		return PathImpact{Reason: g.Status}
	}
	s := g.Score
	return PathImpact{Score: &s, Severity: g.Severity, Class: g.Class, Label: g.Label}
}

// LimitationNotes explains each limitation code in Korean.
var LimitationNotes = map[string]string{
	candidate.LimitObjectNotObserved:          "조치 대상 객체가 snapshot에 없다",
	candidate.LimitNarrowNotVerified:          "규칙 축소가 경로를 끊는지 엔진 재평가로 확인하지 않았다",
	candidate.LimitMarginalCovers:             "고칠 지점 v1 이전 보고서의 두 번째 이후 지점이라 덮는 증인 수가 하한이다",
	candidate.LimitAggregatedRole:             "집계 ClusterRole이라 규칙을 직접 고치면 컨트롤러가 되돌린다",
	candidate.LimitBootstrapObject:            "기본 RBAC 객체라 API 서버가 재시작 때 되돌린다(autoupdate=false 필요)",
	candidate.LimitWildcardRewrite:            "와일드카드 verb를 풀어 써야 한다",
	candidate.LimitWholeRule:                  "규칙이 다른 리소스도 포함해 verb를 빼면 그 리소스 권한도 줄어든다(규칙 분리 필요)",
	candidate.LimitRequestUnmatched:           "요청을 역할 규칙에 대응하지 못했다",
	candidate.LimitSubjectNotMatched:          "경로의 신원을 바인딩 subject에 대응하지 못해 바인딩 전체 제거로 계산했다",
	candidate.LimitFieldNotVerified:           "필드 수준 리비전은 확인하지 않았다",
	candidate.LimitObservedWitnessOnly:        "관찰된 증인 기준 추정이다(--verify-fixes 전)",
	"observed_witnesses_estimate":             "차단 효과는 관찰된 증인 기준 추정이다",
	"verify_fixes_not_run":                    "엔진 --verify-fixes 결과가 없다",
	"impact_is_policy_judgement":              "영향 등급은 승인된 정책 판단이다(policy/impact.yaml)",
	"actual_traffic_not_evaluated":            "실제 트래픽은 보지 않았다",
	"business_importance_not_applied":         "업무 중요도는 반영하지 않았다",
	"enumeration_incomplete":                  "경로 열거가 끝나지 않아 다른 계보가 남을 수 있다",
	"untraced_witnesses":                      "서명을 모르는 증인이 있다",
	"witnesses_without_enabler":               "조치 지점이 없는 증인이 있다",
	"omitted_points":                          "엔진이 생략한 고칠 지점이 있다",
	candidate.LimitWorkloadFunction:           "설정을 빼거나 토큰을 거둬도 그 워크로드가 제 기능을 하는지는 평가하지 않았다(시스템 구성요소는 설정이, API를 부르는 워크로드는 토큰이 필요할 수 있다)",
	candidate.LimitExistingPodsKeepToken:      "기존 Pod는 다시 만들어질 때까지 토큰을 가지므로 이 ServiceAccount로 도는 워크로드를 다시 배포해야 한다",
	candidate.LimitControlPlane:               "컨트롤 플레인 구성요소(kubeadm static Pod)를 바꾸거나 멈춘다. 서비스 영향은 API 서버 자체라 관계로 재지 않는다",
	candidate.LimitStaticManifest:             "미러 Pod라 API로 고칠 수 없고 노드의 static Pod manifest를 고쳐야 한다",
	candidate.LimitPodsNotReplaced:            "ReplicaSet·ReplicationController는 템플릿을 고쳐도 기존 Pod를 바꾸지 않아 Pod를 다시 만들어야 한다",
	candidate.LimitNextRunsOnly:               "CronJob은 다음 실행부터 적용된다. 실행 중인 Job은 그대로다",
	candidate.LimitImmutableTemplate:          "Pod spec을 바꿀 수 없어 지우고 다시 만들어야 한다",
	candidate.LimitNodeFile:                   "노드의 kubelet 설정 파일을 고치고 kubelet을 다시 시작한다(API 밖)",
	candidate.LimitCloudInstanceConfig:        "AWS EC2 API·Launch Template 설정을 바꾼다(Kubernetes API 밖; hostNetwork Pod는 1홉으로 계속 닿을 수 있다)",
	candidate.LimitNodePodsLoseIMDS:           "다시 시작되는 Pod는 없지만, 그 노드에서 hostNetwork가 아닌 Pod는 IMDS(노드 IAM 역할 자격 증명·리전)에 닿지 못한다. 노드 역할에 기대는 애드온(EBS CSI, cluster-autoscaler, ALB 컨트롤러, CloudWatch 에이전트 등)과 IRSA·Pod Identity 없는 SDK 앱이 멈출 수 있다. 서비스 영향의 Pod 수는 이 Pod다(끝난 Pod와 모든 컨테이너에 AWS 자격 증명·리전 환경 변수가 주입된 Pod는 뺐다)",
	criteria.ReasonNodePodsNotObserved:        "Pod 수집이 완전하지 않아 그 노드에서 IMDS를 잃는 Pod를 셀 수 없다",
	candidate.LimitCloudIAMPolicy:             "AWS IAM API로 역할 신뢰 정책을 바꾼다(Kubernetes API 밖, IAM 쓰기 권한 필요)",
	candidate.LimitUnnamedSubjectsLose:        "역할을 가리키지 않고 신뢰 정책만으로 이 역할을 쓰던 ServiceAccount는 역할을 잃는다. 그런 워크로드가 있는지는 snapshot으로 알 수 없다(CloudTrail의 AssumeRoleWithWebIdentity 기록으로 확인)",
	candidate.LimitIssuedSessionsRemain:       "이미 발급된 역할 세션 자격 증명은 만료될 때까지 쓸 수 있다",
	criteria.ReasonCloudRoleUseNotObserved:    "어떤 워크로드가 이 역할을 실제로 가정하는지는 클라우드 기록에 있고 snapshot에 없어 서비스 영향을 재지 않았다",
	candidate.LimitEKSAssociationAPI:          "EKS API로 Pod Identity 연결을 지운다(Kubernetes API 밖, EKS 쓰기 권한 필요)",
	candidate.LimitPreprovisionedAssociation:  "그 ServiceAccount를 쓸 워크로드를 곧 배포하려고 미리 만든 연결이면, 지운 뒤 그 워크로드는 역할을 받지 못한다. 서비스 영향의 Pod·워크로드 수는 지금 그 ServiceAccount 이름으로 도는 Pod와 그 이름을 쓰는 템플릿이다",
	criteria.ReasonAssociationPodsNotObserved: "Pod 수집이 완전하지 않아 그 ServiceAccount 이름으로 도는 Pod를 셀 수 없다",
	candidate.LimitSettingAssumed:             "노드 설정이 수집되지 않아 엔진이 kubeadm 기본값을 가정한 근거다",
	candidate.LimitStaticPodsStop:             "그 노드의 static Pod가 멈춘다",
	candidate.UnsupportedWorkloadKind:         "이 종류의 객체는 Pod 템플릿을 고치는 절차가 없다",
	"procedure_not_defined":                   "절차표에 이 조치의 절차가 없다",
	policy.GradeTableNotApproved:              "영향 등급표가 승인되지 않아 위험도 등급이 없다",
	policy.GradeNotInTable:                    "영향 등급표에 이 시나리오가 없다",
	policy.GradeUnapproved:                    "시나리오 정의가 바뀌어(해시 불일치) 영향 등급을 다시 승인받아야 한다",
	policy.LikelihoodNotApprv:                 "가능성표가 승인되지 않아 경로 가능성이 없고 위험도는 영향 점수만 쓴다",
	likelihood.NoRouteDetail:                  "보고서에 증인 상세(candidates)가 없어 경로 가능성을 매기지 못했다",
	likelihood.EntryUnresolved:                "어느 증인의 시작 위치도 가능성표의 분류에 들지 않았다",
	"likelihood_is_policy_judgement":          "가능성은 승인된 정책 판단이다(policy/likelihood.yaml). 앱 취약점·인증 강도·클러스터 밖 방화벽은 모른다",
	"path_not_scored":                         "경로 위험도를 매기지 않은 경로다",
	setting.ReasonUnclassified:                "조치가 없애는 설정이 설정 대응표(policy/setting-impact.yaml)의 어느 행에도 맞지 않는다. 낮은 위험이 아니라 등급이 없다는 뜻이라 위험도 순위 밖에 따로 둔다",
	criteria.RiskSettingTableNotApproved:      "설정 대응표가 승인되지 않아 위험도 기준을 매기지 않았다",
	"setting_impact_is_policy_judgement":      "설정 등급은 승인된 정책 판단이다(policy/setting-impact.yaml, 근거 Kubernetes RBAC Good Practices·Pod Security Standards·Linux capabilities(7)). 범위는 설정상 범위이고 실제 사용은 모른다",
	"role_not_observed":                       "역할이 snapshot에 없다",
	candidate.LimitNodeInfrastructure:         "노드 인프라 구성 요소(호스트 접근 설정을 가진 DaemonSet)의 설정이다. 이 설정 없이는 구성 요소가 동작하지 않을 수 있으니 벤더가 문서화한 대안(권한을 줄인 모드, 대체 구성 요소)이 있는지 확인한다",
	LimitStartObservedWitnesses:               "노드 인프라 시작 여부는 보고서에 담긴 증인 기준이다. 경로 열거가 끝나지 않아 앱 Pod에서 시작하는 증인이 남았을 수 있다",
}

// Build computes the recommendations.
func Build(in Inputs) (*Output, error) {
	if err := CheckBinding(in.Report, in.Context); err != nil {
		return nil, err
	}
	if in.SettingImpact == nil {
		st, err := policy.LoadSettingImpact("", in.Impact)
		if err != nil {
			return nil, err
		}
		in.SettingImpact = st
	}
	ix := cluster.New(in.Context.Snapshot)
	set := candidate.Build(in.Report, ix)

	// path likelihood and risk, before the criteria (RISK ranks by them)
	approved := in.Likelihood.Usable()
	scores := criteria.PathScores{Basis: criteria.RiskBasisImpact, Of: map[string]criteria.PathScore{}}
	if approved {
		scores.Basis = criteria.RiskBasisImpactTimesLikelihood
	}
	type pathRA struct {
		l PathLikelihood
		r PathRisk
	}
	ra := map[string]pathRA{}
	for _, p := range in.Report.Paths {
		a := likelihood.Assessment{Reason: policy.LikelihoodNotApprv}
		if approved {
			a = likelihood.Assess(p, ix, in.Likelihood)
		}
		pl, pr, ps := pathRisk(in.Impact.Grade(p.DefinitionRef, p.ScenarioSHA256), a, approved)
		ra[p.ID] = pathRA{pl, pr}
		scores.Of[p.ID] = ps
	}
	env := criteria.Env{Set: set, Report: in.Report, Index: ix, Impact: in.Impact, Procedures: in.Procedures, SettingImpact: in.SettingImpact, PathScores: scores}

	out := &Output{
		Format: Format, ReportSHA256: in.Report.SHA256, SnapshotSHA256: in.Context.SnapshotSHA,
		Policy: PolicyRef{ImpactSHA256: in.Impact.SHA256, ImpactVersion: in.Impact.PolicyVersion, ImpactStatus: in.Impact.Status,
			ProceduresSHA256: in.Procedures.SHA256, ProceduresVersion: in.Procedures.PolicyVersion,
			SettingImpactSHA256: in.SettingImpact.SHA256, SettingImpactVersion: in.SettingImpact.PolicyVersion,
			SettingImpactStatus: in.SettingImpact.Status},
		Basis: "OBSERVED_WITNESSES", Limitations: map[string]string{}, CriteriaLabels: map[string]string{},
		Families: map[string]string{}, MetricCatalog: criteria.Catalog(), Criteria: []CriterionDef{},
	}
	if in.Likelihood != nil {
		out.Policy.LikelihoodSHA256 = in.Likelihood.SHA256
		out.Policy.LikelihoodVersion = in.Likelihood.PolicyVersion
		out.Policy.LikelihoodStatus = in.Likelihood.Status
	}
	for k, v := range LimitationNotes {
		out.Limitations[k] = v
	}
	if in.SettingImpact != nil {
		refs := in.SettingImpact.Refs()
		out.SettingBasis = &refs
	}
	if in.Context.SupplementSHA != "" {
		out.SupplementSHA256 = in.Context.SupplementSHA
	}
	for n, l := range custom.FamilyLabels {
		out.Families[n] = l
	}
	for n, f := range in.Procedures.Families {
		out.Families[n] = f.Label
	}

	targets := map[string]bool{}
	family := map[string]string{}
	allKeys := []string{}
	out.Candidates = []CandidateOut{}
	for _, c := range set.Candidates {
		out.Candidates = append(out.Candidates, CandidateOut{Candidate: c, Description: c.Describe(), Metrics: map[string]map[string]any{}})
		family[c.Key] = c.Family
		allKeys = append(allKeys, c.Key)
		for _, t := range c.Targets {
			targets[t.Kind+"/"+t.Namespace+"/"+t.Name] = true
		}
	}

	// the criteria in output order: built-in, then the user's in file order
	type entry struct {
		res      *criteria.Result // built-in or lexicographic
		weighted *custom.Criterion
	}
	var entries []entry
	builtin := map[string]*criteria.Result{}
	for _, p := range criteria.Builtins {
		r := p.Build(env)
		r.Label = p.Label
		if p.PathPrefix != nil {
			pp := p.PathPrefix
			r.PathPrefix = func(pathID string) ([]rank.Metric, map[string]rank.Vector) { return pp(set, pathID) }
		}
		builtin[p.ID] = r
		entries = append(entries, entry{res: r})
		out.CriteriaLabels[p.ID] = p.Label
		out.Criteria = append(out.Criteria, CriterionDef{Criterion: p.ID, Label: p.Label, Source: criteria.SourceBuiltin, Kind: criteria.KindBuiltin})
		for i := range out.Candidates {
			if m, ok := r.Metrics[out.Candidates[i].Key]; ok {
				out.Candidates[i].Metrics[p.ID] = m
			}
		}
	}
	if in.Custom != nil {
		out.Policy.CriteriaSHA256 = in.Custom.SHA256
		for k, v := range custom.LimitationNotes {
			out.Limitations[k] = v
		}
		vals, err := criteria.CatalogValues(builtin)
		if err != nil {
			return nil, err
		}
		for i := range in.Custom.Criteria {
			c := &in.Custom.Criteria[i]
			out.CriteriaLabels[c.ID] = c.Name
			out.Criteria = append(out.Criteria, CriterionDef{Criterion: c.ID, Label: c.Name, Description: c.Description, Source: criteria.SourceUser, Kind: c.Kind})
			if c.Kind == criteria.KindWeighted {
				entries = append(entries, entry{weighted: c})
				continue
			}
			entries = append(entries, entry{res: custom.Lexicographic(*c, allKeys, family, vals, builtin)})
		}
	}
	if in.Select != "" {
		if _, ok := out.CriteriaLabels[in.Select]; !ok {
			return nil, fmt.Errorf("%w: --select %q is not a criterion of this run", ErrSelect, in.Select)
		}
		out.Selected = in.Select
	}
	// rank every criterion over one scope (all candidates when pathID is "")
	rankScope := func(keys []string, pathID string) []Ranking {
		ranked := []criteria.Ranked{}
		byIndex := map[int]criteria.Ranked{}
		for i, e := range entries {
			if e.res != nil {
				rk := e.res.Rank(keys, pathID)
				ranked = append(ranked, rk)
				byIndex[i] = rk
			}
		}
		list := []Ranking{}
		for i, e := range entries {
			if e.weighted != nil {
				list = append(list, custom.Weighted(*e.weighted, keys, family, ranked))
				continue
			}
			list = append(list, byIndex[i])
		}
		return list
	}
	if in.clusterScope {
		out.cluster = rankScope(allKeys, "")
	}

	s := Summary{TPaths: len(in.Report.Paths), TPathsWithoutFixPoints: in.Report.TPathsWithoutFixPoints,
		TPathsWithoutPoints: []string{}, TPathsUnsupportedOnly: []string{}, Candidates: len(set.Candidates), Targets: len(targets),
		UnsupportedFixKinds: set.Unsupported, Criteria: len(entries), UserCriteria: len(entries) - len(criteria.Builtins)}
	if s.TPathsWithoutFixPoints == nil {
		s.TPathsWithoutFixPoints = []string{}
	}
	s.NodeInfrastructurePaths = []string{}
	out.PathResults = []PathResult{}
	for _, p := range in.Report.Paths {
		keys := set.PathCandidates[p.ID]
		scope := startScope(p, ix)
		if scope.Scope == StartScopeNodeInfra {
			s.NodeInfrastructurePaths = append(s.NodeInfrastructurePaths, p.ID)
		}
		if p.HasFixPoints && len(p.Points) == 0 {
			s.TPathsWithoutPoints = append(s.TPathsWithoutPoints, p.ID)
		}
		if len(keys) == 0 {
			if len(p.Points) > 0 {
				s.TPathsUnsupportedOnly = append(s.TPathsUnsupportedOnly, p.ID)
			}
			continue
		}
		s.TPathsWithCandidates++
		pr := PathResult{PathID: p.ID, ScenarioID: p.ScenarioID, ScenarioName: p.ScenarioName, Witnesses: p.Witnesses,
			Impact:     pathImpact(in.Impact.Grade(p.DefinitionRef, p.ScenarioSHA256)),
			Likelihood: ra[p.ID].l, Risk: ra[p.ID].r,
			Points: len(p.Points), CutPoints: p.CutPoints, Residual: p.Residual(), StartScope: scope, CandidateKeys: keys, Criteria: rankScope(keys, p.ID)}
		if pr.Residual == nil {
			pr.Residual = []string{}
		}
		out.PathResults = append(out.PathResults, pr)
	}
	sort.Strings(s.TPathsWithoutPoints)
	sort.Strings(s.NodeInfrastructurePaths)
	out.Summary = s
	return out, nil
}
