// Package htmlreport renders a self-contained HTML attack-path report from
// a connection projection (scenario-engine connections), the snapshot the report was
// computed from (object names) and the scenario catalog (scenario and step
// names). The page has no external resources. Its text is Korean.
package htmlreport

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/selfmark"
)

//go:embed page.html
var pageTemplate string

// Input is what the page is built from.
type Input struct {
	Projection map[string]any // connection projection of the report
	// Snapshot is the decoded snapshot of the report (nil: objects are
	// shown by uid). Its digest must equal the report's snapshot_sha256.
	Snapshot    map[string]any
	SnapshotSHA string
	Catalog     *catalog.Catalog
	Generated   time.Time
	// Checks are the posture check results of the same snapshot (nil: the
	// page has no "설정 점검" chapter). Their snapshot_sha256 must equal the
	// report's; their paths are shown only when they were linked to this
	// report file (report_sha256 = the projection's report_file_sha256).
	Checks *ch.Results
}

// Stats counts what the page shows.
type Stats struct{ Paths, Connections, Nodes int }

type snapshot struct {
	ClusterID   string `json:"cluster_id"`
	CollectedAt string `json:"collected_at"`
	Inventory   struct {
		Resources []struct {
			UID       string `json:"uid"`
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"resources"`
	} `json:"inventory"`
}

type meaning struct {
	Source          map[string]any   `json:"source"`
	IdentityChain   []string         `json:"identity_chain"`
	Intermediate    []map[string]any `json:"intermediate_assets"`
	Target          map[string]any   `json:"target"`
	Effect          string           `json:"effect"`
	GenerationRoles []map[string]any `json:"generation_roles"`
	DataAsset       map[string]any   `json:"data_asset"`
	EffectDetails   map[string]any   `json:"effect_details"`
}

type projection struct {
	SnapshotSHA   string `json:"snapshot_sha256"`
	ReportSHA     string `json:"report_sha256"`
	ReportFileSHA string `json:"report_file_sha256"`
	Paths         map[string]struct {
		EffectKey string `json:"effect_key"`
		Models    map[string]struct {
			Objects      map[string]meaning `json:"objects"`
			Unverifiable []struct {
				Reason string `json:"reason"`
			} `json:"unverifiable"`
			Witnesses int `json:"witnesses"`
		} `json:"models"`
		WitnessCoverage struct {
			Status  string   `json:"status"`
			Reasons []string `json:"reasons"`
		} `json:"witness_coverage"`
	} `json:"paths"`
}

type definition struct {
	ID   string `json:"id"`
	Info struct {
		Name     string `json:"name"`
		Overview string `json:"overview"`
		Start    string `json:"start"`
	} `json:"info"`
	Actions map[string]struct {
		Name string `json:"name"`
	} `json:"actions"`
	Paths struct {
		Alternatives []struct {
			ID    string `json:"id"`
			Steps []struct {
				ID  string `json:"id"`
				Use string `json:"use"`
			} `json:"steps"`
		} `json:"alternatives"`
	} `json:"paths"`
}

// ---- view model ----

type node struct {
	Idx       int
	Key       string
	Kind      string
	KindLabel string
	Label     string
	Sub       string
	Group     string
	conns     []int
}

type conn struct {
	Idx         int
	ID          string
	PathKey     string
	Scenario    string
	Effect      string
	EffectLabel string
	Nodes       []*node
	Models      []string
	Notes       []string
	Self        bool // starts from KubeSeek's own identity (selfmark)
	search      string
}

type graphView struct {
	ID, Label, Caption string
	NConns             int
	SVG                template.HTML
}

type pathView struct {
	Key          string
	Anchor       string // element id (pathAnchor)
	ID           string
	Steps        []string
	Witness      string
	Coverage     string
	Conns        []*conn
	Unverifiable []string
	// NoGraph: the path holds (it has witnesses) but none of them projects
	// to a connection, so the graph shows nothing for it
	NoGraph   bool
	Witnesses int
	Models    string // models with witnesses, for the list filter
	Search    string // list search text of a NoGraph path
}

type scenarioView struct {
	ID       string
	Name     string
	Overview string
	Start    string
	Paths    []*pathView
	conns    []*conn
}

type effectStat struct {
	Key   string
	Label string
	Count int
	Pct   int
}

type legendItem struct{ Group, Label string }

type pageData struct {
	ClusterID, CollectedAt, Generated, SnapshotSHA, ReportSHA string
	// SelfNote says how KubeSeek's own objects were handled (snapshot
	// collector.self); empty when the snapshot does not say
	SelfNote                                       string
	NPaths, NConns, NSources, NTargets, NScenarios int
	Effects                                        []effectStat
	Legend                                         []legendItem
	Graphs                                         []graphView
	Scenarios                                      []*scenarioView
	Checks                                         *checksView
	ChecksSHA                                      string
	Data                                           template.JS
}

var effectLabels = map[string]string{
	"INTERNAL_DISCOVERY_REACHABILITY":   "내부 서비스 도달",
	"SECRET_READ":                       "Secret 읽기",
	"SECRET_EXFILTRATION":               "Secret 외부 유출",
	"NODE_SCOPED_CREDENTIAL_ACCESS":     "노드 범위 자격 증명 획득",
	"HOST_FILE_READ":                    "호스트 파일 읽기",
	"OTHER_WORKLOAD_EXECUTION":          "다른 워크로드에서 코드 실행",
	"SCHEDULED_PERSISTENCE":             "예약 실행으로 지속",
	"WORKLOAD_TEMPLATE_INJECTION":       "워크로드 템플릿 주입",
	"SERVICE_DENIAL":                    "서비스 거부",
	"CLOUD_WEB_IDENTITY_TOKEN_OBTAINED": "클라우드 웹 신원 토큰 획득",
	"CLOUD_POD_IDENTITY_OBTAINED":       "클라우드 Pod Identity 역할 획득",
	"CLOUD_NODE_IAM_ROLE_OBTAINED":      "노드 IMDS로 노드 IAM 역할 획득",
	// same words as the CLI (cli/cmd/kubeseek/codelabels.go)
	"ADMIN_API_IDENTITY":                  "클러스터 관리자 신원 확보",
	"EVENT_EVIDENCE_REDUCTION":            "이벤트 기록 지우기",
	"SAME_POD_IMAGE_CODE_EXECUTION":       "Pod 이미지로 코드 실행",
	"NATIVE_ADMISSION_MUTATION":           "어드미션에서 요청 변조",
	"HOST_ROOT":                           "노드 root 확보",
	"MULTI_NODE_EXEC":                     "여러 노드에서 코드 실행",
	"TRAFFIC_REDIRECTION":                 "트래픽 우회",
	"TRAFFIC_SNIFFING":                    "트래픽 엿보기",
	"HOST_FILE_ACCESS":                    "호스트 파일 접근",
	"RELOCATED_POD_CREDENTIAL_ACCESS":     "옮겨진 Pod의 자격 증명 획득",
	"AGGREGATED_REQUEST_RESPONSE_CONTROL": "집계 API 요청·응답 조작",
	"MULTI_NODE_RESOURCE_IMPACT":          "여러 노드 자원 고갈",
	"EXTERNAL_REACH":                      "외부에서 도달",
}

var roleLabels = map[string]string{
	"identity-execution":           "선택한 ServiceAccount로 새 실행을 만듦",
	"scheduled-execution":          "예약 실행(CronJob 등)을 만듦",
	"node-requested-bound-token":   "노드 자격으로 Pod에 묶인 토큰을 요청",
	"internal-service-client":      "내부 서비스에 연결하는 실행을 만듦",
	"template-consumed-execution":  "변조한 템플릿으로 재생성된 실행",
	"host-control-execution":       "호스트 장악용 실행을 만듦",
	"static-pod-execution":         "노드에 정적 Pod를 띄움",
	"node-wide-execution":          "모든 노드에 실행을 배포(DaemonSet)",
	"admission-mutated-execution":  "승인 정책이 변조한 실행",
	"admission-injected-execution": "웹훅이 주입한 실행",
}

var unverifiableLabels = map[string]string{
	"host_file_path_not_collected":          "호스트 파일 실제 경로가 수집되지 않음",
	"service_backend_not_observed":          "서비스 백엔드가 관측되지 않음",
	"bound_serviceaccount_not_observed":     "묶인 ServiceAccount가 관측되지 않음",
	"referenced_secret_not_observed":        "참조된 Secret이 관측되지 않음",
	"cloud_identity_not_reconstructed":      "클라우드 신원을 증거에서 다시 만들 수 없음",
	"cloud_imds_identity_not_reconstructed": "노드 IMDS 신원을 증거에서 다시 만들 수 없음",
	"source_not_reconstructed":              "출발점을 증거에서 다시 만들 수 없음",
	"target_not_reconstructed":              "목표를 증거에서 다시 만들 수 없음",
	"intermediate_not_reconstructed":        "중간 단계 대상을 증거에서 다시 만들 수 없음",
	"canonical_encoding_failed":             "연결 ID를 계산하지 못함",
}

// coverageLabels name the reasons a path's witnesses were not all kept
// (report coverageOf).
var coverageLabels = map[string]string{
	"evidence_retention_budget":  "보고서 크기 한도로 일부 증인을 남기지 않음",
	"candidate_unresolved":       "판단하지 못한 후보가 있음",
	"candidate_budget_exhausted": "탐색 예산을 다 씀",
}

// coverageText says in Korean that a path's witnesses were not all kept,
// and why; an unknown reason stays as its code.
func coverageText(reasons []string) string {
	out := "증인이 모두 남지는 않았습니다"
	var ls []string
	for _, r := range reasons {
		if l := coverageLabels[r]; l != "" {
			ls = append(ls, l)
		} else {
			ls = append(ls, r)
		}
	}
	if len(ls) > 0 {
		out += " (" + strings.Join(ls, ", ") + ")"
	}
	return out
}

// unverifiableReasons says in Korean why a witness yields no connection.
// The projection joins its reasons with commas (connection.Project); an
// action or effect reason names the action or effect after a colon.
func unverifiableReasons(reason string, d *definition) []string {
	var out []string
	for _, r := range strings.Split(reason, ",") {
		key, arg, _ := strings.Cut(r, ":")
		switch key {
		case "action_not_projected":
			name := arg
			if d != nil && d.Actions[arg].Name != "" {
				name = d.Actions[arg].Name
			}
			out = append(out, "단계 '"+name+"'의 연결 표현이 아직 없음")
		case "effect_key_not_mapped":
			out = append(out, "효과 "+arg+"의 연결 표현이 아직 없음")
		default:
			if l := unverifiableLabels[r]; l != "" {
				out = append(out, l)
			} else {
				out = append(out, r)
			}
		}
	}
	return out
}

type resolver struct {
	byUID map[string][3]string // kind, namespace, name
}

func (r *resolver) name(uid string) string {
	x, ok := r.byUID[uid]
	if !ok {
		if len(uid) > 8 {
			uid = uid[:8]
		}
		return "uid:" + uid + " (스냅샷에 없음)"
	}
	if x[1] == "" {
		return x[2]
	}
	return x[1] + "/" + x[2]
}

func str(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	switch v := m[k].(type) {
	case string:
		return v
	case float64:
		return fmt.Sprint(int64(v))
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func sub(m map[string]any, k string) map[string]any {
	if m == nil {
		return nil
	}
	x, _ := m[k].(map[string]any)
	return x
}

type builder struct {
	res   *resolver
	nodes map[string]*node
	list  []*node
}

func (b *builder) get(key string, mk func() *node) *node {
	if n, ok := b.nodes[key]; ok {
		return n
	}
	n := mk()
	n.Key = key
	n.Idx = len(b.list)
	b.nodes[key] = n
	b.list = append(b.list, n)
	return n
}

func (b *builder) nodeFor(ref map[string]any) *node {
	kind := str(ref, "kind")
	uid := str(ref, "uid")
	switch kind {
	case "ServiceAccount":
		return b.get("sa|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: "ServiceAccount", Label: b.res.name(uid), Group: "identity"}
		})
	case "Pod", "PodContainer":
		c := str(ref, "container")
		return b.get("pod|"+uid+"|"+c, func() *node {
			n := &node{Kind: kind, KindLabel: "Pod", Label: b.res.name(uid), Group: "workload"}
			if c != "" {
				n.KindLabel = "Pod 컨테이너"
				n.Sub = "컨테이너 " + c
			}
			return n
		})
	case "Node":
		return b.get("node|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: "노드", Label: b.res.name(uid), Group: "workload"}
		})
	case "ClusterRole", "Role":
		return b.get("role|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: kind, Label: b.res.name(uid), Group: "identity"}
		})
	case "Endpoints":
		return b.get("ep|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: "Endpoints", Label: b.res.name(uid), Group: "network"}
		})
	case "ExternalNetworkStart":
		return b.get("ext", func() *node {
			return &node{Kind: kind, KindLabel: "클러스터 외부", Label: "외부 네트워크", Group: "external"}
		})
	case "Deployment", "DaemonSet", "StatefulSet", "CronJob", "Job", "ReplicaSet":
		return b.get("wl|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: kind, Label: b.res.name(uid), Group: "workload"}
		})
	case "Secret":
		return b.get("secret|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: "Secret", Label: b.res.name(uid), Group: "data"}
		})
	case "Namespace":
		return b.get("ns|"+uid, func() *node {
			return &node{Kind: kind, KindLabel: "Namespace", Label: b.res.name(uid), Group: "scope"}
		})
	case "HostFile":
		hostUID, path := str(ref, "node_uid"), str(ref, "path")
		return b.get("hf|"+hostUID+"|"+path, func() *node {
			label := path
			if label == "" {
				label = "(경로 미수집)"
			}
			return &node{Kind: kind, KindLabel: "호스트 파일", Label: label, Sub: "노드 " + b.res.name(hostUID), Group: "data"}
		})
	case "ServiceEndpoint":
		svc, beRef := str(sub(ref, "service_ref"), "uid"), sub(ref, "backend_ref")
		be, beText := str(beRef, "uid"), ""
		if be != "" {
			beText = b.res.name(be)
		} else if addr := str(beRef, "address"); addr != "" {
			be, beText = "addr:"+addr, addr+" ("+str(beRef, "kind")+")"
		}
		return b.get("se|"+svc+"|"+be, func() *node {
			return &node{Kind: kind, KindLabel: "Service 백엔드", Label: b.res.name(svc), Sub: "백엔드 " + beText, Group: "network"}
		})
	case "Receiver":
		name, port, tr := str(ref, "name"), str(ref, "port"), str(ref, "transport")
		return b.get("rx|"+name+"|"+port+"|"+tr, func() *node {
			return &node{Kind: kind, KindLabel: "외부 수신기", Label: name, Sub: tr + " " + port, Group: "external"}
		})
	case "CloudIdentity":
		cid, prov, mech := str(ref, "id"), str(ref, "provider"), str(ref, "mechanism")
		sub := prov
		if mech != "" {
			sub = strings.TrimPrefix(sub+" · "+mech, " · ")
		}
		return b.get("ci|"+prov+"|"+cid, func() *node {
			return &node{Kind: kind, KindLabel: "클라우드 신원", Label: cid, Sub: sub, Group: "external"}
		})
	case "User":
		// a user start has no uid: it is named by its username
		user := str(ref, "username")
		return b.get("user|"+user, func() *node {
			n := &node{Kind: kind, KindLabel: "사용자", Label: user, Group: "identity"}
			if user == "system:anonymous" {
				n.Sub = "인증 없는 요청"
			}
			return n
		})
	case "NodeClientStart":
		nodeUID := str(sub(ref, "node_ref"), "uid")
		user := str(sub(ref, "identity"), "username")
		return b.get("nc|"+nodeUID+"|"+user, func() *node {
			return &node{Kind: kind, KindLabel: "노드 자격", Label: "노드 " + b.res.name(nodeUID), Sub: user, Group: "identity"}
		})
	}
	return b.get("x|"+kind+"|"+uid, func() *node {
		return &node{Kind: kind, KindLabel: kind, Label: b.res.name(uid), Group: "scope"}
	})
}

func (b *builder) originText(m map[string]any) string {
	if m == nil {
		return ""
	}
	switch str(m, "kind") {
	case "PodContainer":
		return b.res.name(str(m, "uid")) + " · " + str(m, "container")
	case "GeneratedExecutionRole":
		var roles []string
		if rs, ok := m["generation_roles"].([]any); ok {
			for _, r := range rs {
				if rm, ok := r.(map[string]any); ok {
					roles = append(roles, str(rm, "role"))
				}
			}
		}
		sa := str(m, "service_account")
		if sm := sub(m, "service_account"); sm != nil {
			sa = b.res.name(str(sm, "uid"))
		}
		t := "생성한 실행"
		if len(roles) > 0 {
			t += " (" + strings.Join(roles, ", ") + ")"
		}
		if sa != "" {
			t += ", ServiceAccount " + sa
		}
		return t
	}
	return str(m, "kind")
}

// selfConnNote marks a connection that starts from KubeSeek's own identity.
const selfConnNote = "KubeSeek 자신의 권한에서 출발"

// selfPageNote is the header line on KubeSeek's own objects.
func selfPageNote(s *selfmark.Self, conns []*conn) string {
	if s == nil {
		return ""
	}
	who := s.Namespace + "/" + s.ServiceAccount
	if s.Handling == "excluded" {
		var parts []string
		for _, kc := range s.ExcludedKinds() {
			parts = append(parts, fmt.Sprintf("%s %d", kc.Kind, kc.Count))
		}
		left := "없음"
		if len(parts) > 0 {
			left = strings.Join(parts, ", ")
		}
		return "KubeSeek 자신(ServiceAccount " + who + ")의 객체를 수집에서 뺐습니다(" + left +
			"). 이 신원의 권한으로 생기는 경로는 이 보고서에 없습니다."
	}
	n := 0
	for _, c := range conns {
		if c.Self {
			n++
		}
	}
	if n == 0 {
		return "KubeSeek 자신(ServiceAccount " + who + ")에서 출발하는 연결은 없습니다."
	}
	return fmt.Sprintf("연결 %d개는 KubeSeek 자신(ServiceAccount %s)의 권한에서 출발합니다. KubeSeek을 이 클러스터에 설치해서 생긴 경로이며, 연결 목록에 '%s'로 표시했습니다.",
		n, who, selfConnNote)
}

// recode moves a decoded document into a typed view.
func recode(v any, out any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// Render writes the page.
func Render(w io.Writer, in Input) (Stats, error) {
	var proj projection
	if err := recode(in.Projection, &proj); err != nil {
		return Stats{}, fmt.Errorf("projection: %w", err)
	}
	var snap snapshot
	if in.Snapshot != nil {
		if in.SnapshotSHA != proj.SnapshotSHA {
			return Stats{}, errors.New("the snapshot is not the one the report was computed from")
		}
		if err := recode(in.Snapshot, &snap); err != nil {
			return Stats{}, fmt.Errorf("snapshot: %w", err)
		}
	}
	if in.Checks != nil && in.Checks.SnapshotSHA256 != proj.SnapshotSHA {
		return Stats{}, errors.New("the checks are not from the snapshot the report was computed from")
	}
	res := &resolver{byUID: map[string][3]string{}}
	for _, r := range snap.Inventory.Resources {
		res.byUID[r.UID] = [3]string{r.Kind, r.Namespace, r.Name}
	}
	var self *selfmark.Self
	if in.Snapshot != nil {
		self = selfmark.Read(in.Snapshot)
	}
	defs := map[string]*definition{}
	if in.Catalog != nil {
		for _, cd := range in.Catalog.Definitions {
			if _, seen := defs[cd.ID]; seen {
				continue
			}
			d := &definition{}
			if err := recode(cd.Doc, d); err != nil {
				return Stats{}, fmt.Errorf("%s: %w", cd.Ref, err)
			}
			defs[cd.ID] = d
		}
	}

	b := &builder{res: res, nodes: map[string]*node{}}
	var conns []*conn
	scen := map[string]*scenarioView{}
	pathKeys := make([]string, 0, len(proj.Paths))
	for k := range proj.Paths {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)
	for _, pk := range pathKeys {
		p := proj.Paths[pk]
		sid, pid, _ := strings.Cut(pk, "/")
		sv := scen[sid]
		if sv == nil {
			sv = &scenarioView{ID: sid, Name: sid}
			if d := defs[sid]; d != nil {
				sv.Name, sv.Overview, sv.Start = d.Info.Name, d.Info.Overview, d.Info.Start
			}
			scen[sid] = sv
		}
		pv := &pathView{Key: pk, ID: pid, Anchor: pathAnchor(pk)}
		if d := defs[sid]; d != nil {
			for _, alt := range d.Paths.Alternatives {
				if alt.ID != pid {
					continue
				}
				for _, s := range alt.Steps {
					name := d.Actions[s.Use].Name
					if name == "" {
						name = s.Use
					}
					pv.Steps = append(pv.Steps, name)
				}
			}
		}
		if p.WitnessCoverage.Status != "" && p.WitnessCoverage.Status != "COMPLETE" {
			pv.Coverage = coverageText(p.WitnessCoverage.Reasons)
		}
		models := make([]string, 0, len(p.Models))
		for m := range p.Models {
			models = append(models, m)
		}
		sort.Strings(models)
		var wit []string
		byID := map[string]*conn{}
		unver := map[string]int{}
		for _, m := range models {
			mv := p.Models[m]
			wit = append(wit, fmt.Sprintf("%s 증인 %d", strings.TrimSuffix(m, "-v1"), mv.Witnesses))
			pv.Witnesses += mv.Witnesses
			for _, u := range mv.Unverifiable {
				for _, l := range unverifiableReasons(u.Reason, defs[sid]) {
					unver[l]++
				}
			}
			ids := make([]string, 0, len(mv.Objects))
			for id := range mv.Objects {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				if c := byID[id]; c != nil {
					c.Models = append(c.Models, m)
					continue
				}
				o := mv.Objects[id]
				c := &conn{Idx: len(conns), ID: id, PathKey: pk, Scenario: sid, Effect: o.Effect, Models: []string{m}}
				c.EffectLabel = effectLabels[o.Effect]
				if c.EffectLabel == "" {
					c.EffectLabel = o.Effect
				}
				chain := []map[string]any{o.Source}
				for _, sa := range o.IdentityChain {
					chain = append(chain, map[string]any{"kind": "ServiceAccount", "uid": sa})
				}
				chain = append(chain, o.Intermediate...)
				if o.DataAsset != nil {
					chain = append(chain, o.DataAsset)
				}
				chain = append(chain, o.Target)
				for _, ref := range chain {
					if ref == nil {
						continue
					}
					n := b.nodeFor(ref)
					if len(c.Nodes) > 0 && c.Nodes[len(c.Nodes)-1] == n {
						continue
					}
					c.Nodes = append(c.Nodes, n)
				}
				if len(c.Nodes) == 0 {
					continue
				}
				if self.Starts(o.Source, o.IdentityChain) {
					c.Self = true
					c.Notes = append(c.Notes, selfConnNote)
				}
				for _, r := range o.GenerationRoles {
					label := roleLabels[str(r, "role")]
					if label == "" {
						label = str(r, "role")
					}
					if occ := str(r, "occurrence"); occ != "" {
						label += fmt.Sprintf(" (%s회차)", occ)
					}
					c.Notes = append(c.Notes, label)
				}
				if d := o.EffectDetails; d != nil {
					if tr, port := str(d, "transport"), str(d, "port"); tr != "" || port != "" {
						c.Notes = append(c.Notes, "전송 "+strings.TrimSpace(tr+" "+port))
					}
					if ro := b.originText(sub(d, "read_origin")); ro != "" {
						c.Notes = append(c.Notes, "데이터를 읽은 위치: "+ro)
					}
					if cs := str(d, "capture_scope"); cs != "" {
						c.Notes = append(c.Notes, "캡처 범위 "+cs)
					}
					if eps, _ := d["entry_points"].([]any); len(eps) > 0 {
						var ps []string
						for _, e := range eps {
							em, _ := e.(map[string]any)
							p := str(em, "node_port")
							if p == "" {
								p = str(em, "port")
							}
							ps = append(ps, strings.TrimSpace(str(em, "kind")+" "+p))
						}
						c.Notes = append(c.Notes, "외부 진입점 "+strings.Join(ps, ", "))
					}
				}
				var st []string
				st = append(st, strings.ToLower(pk), strings.ToLower(sv.Name), strings.ToLower(c.EffectLabel), strings.ToLower(id))
				if c.Self {
					st = append(st, strings.ToLower(selfConnNote))
				}
				for _, n := range c.Nodes {
					st = append(st, strings.ToLower(n.Label), strings.ToLower(n.Sub), strings.ToLower(n.KindLabel))
				}
				c.search = strings.Join(st, " ")
				byID[id] = c
				conns = append(conns, c)
				pv.Conns = append(pv.Conns, c)
				sv.conns = append(sv.conns, c)
			}
		}
		pv.Witness = strings.Join(wit, " · ")
		for l, n := range unver {
			pv.Unverifiable = append(pv.Unverifiable, fmt.Sprintf("%s (%d건)", l, n))
		}
		sort.Strings(pv.Unverifiable)
		if len(pv.Conns) == 0 && pv.Witnesses > 0 {
			// the path holds; a missing graph must not read as "no path"
			pv.NoGraph = true
			pv.Models = strings.Join(models, " ")
			st := []string{strings.ToLower(pk), strings.ToLower(sv.Name)}
			for _, s := range pv.Steps {
				st = append(st, strings.ToLower(s))
			}
			pv.Search = strings.Join(st, " ")
		}
		sv.Paths = append(sv.Paths, pv)
	}

	for _, c := range conns {
		for _, n := range c.Nodes {
			if len(n.conns) == 0 || n.conns[len(n.conns)-1] != c.Idx {
				n.conns = append(n.conns, c.Idx)
			}
		}
	}
	gen := in.Generated
	if gen.IsZero() {
		gen = time.Now()
	}
	d := pageData{
		ClusterID: snap.ClusterID, CollectedAt: snap.CollectedAt,
		Generated:   gen.Format("2006-01-02 15:04"),
		SnapshotSHA: proj.SnapshotSHA, ReportSHA: proj.ReportSHA,
		NPaths: len(pathKeys), NConns: len(conns), NScenarios: len(scen),
	}
	if d.ClusterID == "" {
		d.ClusterID = "(스냅샷 없음)"
	}
	d.SelfNote = selfPageNote(self, conns)
	if in.Checks != nil {
		shown := map[string]bool{}
		for _, k := range pathKeys {
			shown[k] = true
		}
		links, note := false, "점검을 공격 경로 보고서와 연결하지 않고 만들어 실패 객체에 경로가 붙지 않았습니다."
		if r := in.Checks.ReportSHA256; r != nil {
			links, note = *r == proj.ReportFileSHA, ""
			if !links {
				note = "경로 연결은 다른 보고서로 만든 것이라 보이지 않습니다."
			}
		}
		d.Checks = buildChecks(in.Checks, links, note, shown)
		d.ChecksSHA = in.Checks.SHA256
	}
	srcs, tgts := map[*node]bool{}, map[*node]bool{}
	effCount := map[string]int{}
	for _, c := range conns {
		srcs[c.Nodes[0]] = true
		tgts[c.Nodes[len(c.Nodes)-1]] = true
		effCount[c.Effect]++
	}
	d.NSources, d.NTargets = len(srcs), len(tgts)
	maxE := 0
	for k, n := range effCount {
		l := effectLabels[k]
		if l == "" {
			l = k
		}
		d.Effects = append(d.Effects, effectStat{Key: k, Label: l, Count: n})
		if n > maxE {
			maxE = n
		}
	}
	sort.Slice(d.Effects, func(i, j int) bool {
		if d.Effects[i].Count != d.Effects[j].Count {
			return d.Effects[i].Count > d.Effects[j].Count
		}
		return d.Effects[i].Key < d.Effects[j].Key
	})
	for i := range d.Effects {
		d.Effects[i].Pct = d.Effects[i].Count * 100 / maxE
	}
	d.Legend = []legendItem{
		{"identity", "신원 (ServiceAccount, 노드 자격)"},
		{"workload", "워크로드 (Pod, Deployment)"},
		{"data", "데이터 (Secret, 호스트 파일)"},
		{"network", "내부 서비스"},
		{"external", "외부 수신기"},
		{"scope", "Namespace"},
	}
	ids := make([]string, 0, len(scen))
	for k := range scen {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	d.Graphs = append(d.Graphs, graphView{ID: "all", Label: "전체 시나리오", NConns: len(conns),
		Caption: "모든 연결을 겹쳐 그린 그림입니다. 노드는 한 번씩만 그리므로, 어떤 연결의 출발점이 다른 연결에서 중간 단계면 오른쪽 열에 놓입니다.",
		SVG:     template.HTML(layoutGraph("all", "전체 공격 경로 연결 그래프", conns))})
	for _, k := range ids {
		sv := scen[k]
		d.Scenarios = append(d.Scenarios, sv)
		caption := sv.Overview
		if len(sv.conns) == 0 {
			caption = "경로는 성립했지만 연결로 그릴 수 있는 증인이 없어 그래프가 비어 있습니다. " + caption
		}
		d.Graphs = append(d.Graphs, graphView{ID: sv.ID, Label: sv.ID + " · " + sv.Name, NConns: len(sv.conns), Caption: caption,
			SVG: template.HTML(layoutGraph(sv.ID, sv.Name+" 연결 그래프", sv.conns))})
	}

	// client data: per connection its node indices, scenario, effect, models
	type jsConn struct {
		N []int    `json:"n"`
		S string   `json:"s"`
		F string   `json:"f"`
		M []string `json:"m"`
		T string   `json:"t"`
	}
	type jsNode struct {
		L string `json:"l"`
		C []int  `json:"c"`
	}
	js := struct {
		C []jsConn `json:"c"`
		N []jsNode `json:"n"`
	}{C: []jsConn{}, N: []jsNode{}}
	for _, c := range conns {
		jc := jsConn{S: c.Scenario, F: c.Effect, M: c.Models, T: c.search}
		for _, n := range c.Nodes {
			jc.N = append(jc.N, n.Idx)
		}
		js.C = append(js.C, jc)
	}
	for _, n := range b.list {
		js.N = append(js.N, jsNode{L: n.KindLabel + " " + n.Label, C: n.conns})
	}
	raw, err := json.Marshal(js) // escapes <, >, & and U+2028/2029
	if err != nil {
		return Stats{}, err
	}
	d.Data = template.JS(raw)

	t, err := template.New("page").Funcs(template.FuncMap{
		"join": strings.Join,
		"short": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
	}).Parse(pageTemplate)
	if err != nil {
		return Stats{}, err
	}
	if err := t.Execute(w, d); err != nil {
		return Stats{}, err
	}
	return Stats{Paths: len(pathKeys), Connections: len(conns), Nodes: len(b.list)}, nil
}
