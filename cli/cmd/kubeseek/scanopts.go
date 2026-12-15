package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The scan options screen (ux-design 11.8): the flags of kubeseek scan that
// change one scan, picked in the screen, with the same command under the
// list; "Scan with these" runs it in the run screen. What only changes the
// printed summary (--full, --criterion) or the exit code (--fail-on-*) is
// left out: the result screen has the first, CI the second. The options
// are kept per cluster and Scan now uses them too (scanoptsave.go); the
// two that need care and the result folder last for this run only.

func init() {
	for k, v := range scanOptMessages {
		messages[k] = v
	}
}

var scanOptMessages = map[string][2]string{
	"home_scan_opts":   {"Scan with options", "옵션 골라 스캔"},
	"home_d_scan_opts": {"Pick the scan options: an HTML report, some scenarios, EKS, ... They are saved and Scan now uses them too", "HTML 보고서, 일부 시나리오, EKS 등 스캔 옵션을 고릅니다. 고른 옵션은 저장되어 '지금 스캔'에도 쓰입니다"},
	"home_d_scan_n":    {"%s · with %d saved options (change them in Scan with options)", "%s · 저장된 옵션 %d개 적용 (바꾸기: 옵션 골라 스캔)"},
	"so_title":         {"Scan options", "스캔 옵션"},
	"so_saved":         {"The options picked are saved for this cluster and Scan now uses them too.", "고른 옵션은 이 클러스터용으로 저장되어 '지금 스캔'에도 쓰입니다."},
	"so_none":          {"No options: a scan with the defaults.", "옵션 없음 · 기본값으로 스캔합니다."},
	"so_not_saved":     {"These two are not saved as options: once on, they stay on only until KubeSeek quits.", "이 두 옵션은 저장되지 않습니다. 켜도 KubeSeek을 끝내면 꺼집니다."},
	"e_so_save":        {"could not save the options: %s", "옵션을 저장하지 못했습니다: %s"},
	"so_go":            {"Scan with these", "이대로 스캔"},
	"so_reset":         {"Clear the options", "옵션 모두 끄기"},
	"so_reset_done":    {"The options are cleared.", "옵션을 모두 껐습니다."},
	"so_g_report":      {"What the scan makes", "결과물"},
	"so_g_scope":       {"Scan scope", "스캔 범위"},
	"so_g_eks":         {"EKS", "EKS"},
	"so_g_care":        {"Mind these", "주의할 옵션"},
	"so_g_adv":         {"Advanced", "고급"},
	"so_on":            {"on", "켬"},
	"so_off":           {"off", "끔"},
	"so_default":       {"default", "기본"},
	"so_set":           {"%s: %s", "%s: %s"},

	"so_html":            {"HTML report too", "HTML 보고서도 만들기"},
	"so_d_html":          {"report.html beside report.json", "report.json과 함께 report.html도 만듭니다"},
	"so_output":          {"Result folder", "결과 폴더"},
	"so_d_output":        {"default: a new ./kubeseek-results/<cluster>-<time> · not saved: a second scan cannot go into the same folder", "기본: 새 ./kubeseek-results/<클러스터>-<시각> · 같은 폴더에 다시 스캔할 수 없어 저장하지 않음"},
	"so_output_q":        {"Folder (empty: the default)", "폴더 (비우면 기본)"},
	"so_no_recommend":    {"Leave out action recommendations", "조치 추천 만들지 않기"},
	"so_d_no_recommend":  {"No per-path action recommendations (action-recommendations.json)", "경로별 조치 추천(action-recommendations.json)을 만들지 않습니다"},
	"so_scenario":        {"Only some scenarios", "일부 시나리오만"},
	"so_d_scenario":      {"Scenario IDs, comma separated", "시나리오 ID, 여러 개는 쉼표로 구분"},
	"so_scenario_q":      {"Scenario IDs (empty: all)", "시나리오 ID (비우면 전부)"},
	"so_no_checks":       {"Skip the posture checks", "설정 점검 건너뛰기"},
	"so_d_no_checks":     {"Scan attack paths only, no posture checks (checks.json)", "공격 경로만 스캔하고 설정 점검(checks.json)은 하지 않습니다"},
	"so_aws":             {"Read AWS data too (aws CLI)", "AWS 정보도 읽기 (aws CLI)"},
	"so_d_aws":           {"Read-only aws CLI calls; the cluster, region and profile come from the kubeconfig", "aws CLI로 읽기만 합니다. 클러스터·리전·프로필은 kubeconfig에서 알아냅니다"},
	"so_aws_cluster":     {"EKS cluster name", "EKS 클러스터 이름"},
	"so_aws_region":      {"AWS region", "AWS 리전"},
	"so_aws_profile":     {"AWS CLI profile", "AWS CLI 프로필"},
	"so_d_aws_override":  {"Empty: from the kubeconfig. Setting it turns reading AWS data on too", "비우면 kubeconfig 값을 씁니다. 값을 넣으면 AWS 정보 읽기도 켜집니다"},
	"so_value_q":         {"Value (empty: from the kubeconfig)", "값 (비우면 kubeconfig에서)"},
	"so_cloud":           {"Cloud identity paths", "클라우드 신원 경로"},
	"so_d_cloud":         {"auto: only when the cluster shows evidence · on: always · off: never", "auto: 클러스터에 근거가 있을 때만 · on: 항상 · off: 보지 않음"},
	"so_probe":           {"Check Pod Security exemptions", "Pod Security 면제 확인"},
	"so_d_probe":         {"Dry-run requests to the API server: they are in its audit log", "API 서버에 dry-run 요청을 보내므로 감사 로그에 남습니다"},
	"so_probe_warn":      {"The scan sends dry-run Pod creates to the API server to see which namespaces exempt what.\nNothing is made, but each request is in the audit log and alert rules may fire.", "스캔이 API 서버에 dry-run Pod 생성 요청을 보내 네임스페이스별로 무엇이 면제되는지 확인합니다.\n실제로 만들어지는 것은 없지만, 요청마다 감사 로그에 남고 보안 경보가 울릴 수 있습니다."},
	"so_insecure":        {"Allow a connection without certificate verification", "인증서 검증 없는 연결 허용"},
	"so_d_insecure":      {"For a kubeconfig with insecure-skip-tls-verify", "kubeconfig에 insecure-skip-tls-verify가 있을 때"},
	"so_insecure_warn":   {"The credential is sent to a server that is not verified:\nanyone between this computer and the server can take it.", "확인되지 않은 서버에 자격 증명을 보냅니다.\n중간에서 누군가 가로챌 수 있습니다."},
	"so_turn_on":         {"Turn on", "켜기"},
	"so_cancel":          {"Cancel", "취소"},
	"so_exceptions":      {"Risk acceptance file", "위험 수용 파일"},
	"so_d_exceptions":    {"kubeseek.exceptions.v1: the paths it covers are marked accepted", "kubeseek.exceptions.v1 · 파일에 적힌 경로를 위험 수용으로 표시합니다"},
	"so_criteria":        {"Recommendation criteria file", "조치 추천 기준 파일"},
	"so_d_criteria":      {"kubeseek.recommend.criteria.v1", "kubeseek.recommend.criteria.v1"},
	"so_custom_checks":   {"Custom checks", "직접 만든 점검"},
	"so_d_custom_checks": {"A YAML file or folder", "YAML 파일이나 폴더"},
	"so_scenarios_dir":   {"Custom scenarios folder", "직접 만든 시나리오 폴더"},
	"so_d_scenarios_dir": {"Scenarios of your own, beside the built-in ones", "기본 시나리오에 더해 쓸 시나리오"},
	"so_timeout":         {"Scan time limit", "스캔 시간 제한"},
	"so_d_timeout":       {"Like 30m or 2h; default: none", "예: 30m, 2h · 기본: 제한 없음"},
	"so_req_timeout":     {"API request time limit", "API 요청 시간 제한"},
	"so_d_req_timeout":   {"One request; default 60s", "요청 하나당 · 기본 60s"},
	"so_page_size":       {"LIST page size", "한 번에 읽을 개수"},
	"so_d_page_size":     {"Objects in one page; default 500", "LIST 요청 한 번에 받을 오브젝트 수 · 기본 500"},
	"so_path_q":          {"Path (empty: none)", "경로 (비우면 없음)"},
	"so_duration_q":      {"Time (empty: the default)", "시간 (비우면 기본)"},
	"so_number_q":        {"Number (empty: the default)", "수 (비우면 기본)"},
	"e_so_path":          {"There is no %s.", "없는 경로입니다: %s"},
	"e_so_duration":      {"Not a time: write it like 90s, 30m or 2h.", "시간 형식이 아닙니다. 90s, 30m, 2h처럼 입력하세요."},
	"e_so_number":        {"Not a whole number above 0.", "1 이상의 정수를 입력하세요."},
	"e_so_scenario":      {"Not scenario IDs: %s", "시나리오 ID 형식이 아닙니다: %s"},
	"e_so_name":          {"Not a name: %s", "쓸 수 없는 이름입니다: %s"},
}

// scanOpts are the options picked for a scan; mu guards them, for the
// actions run apart from the keys.
type scanOpts struct {
	mu sync.Mutex
	scanVals
	key   string       // the cluster they are kept for
	saved keptScanOpts // what the file has for it
}

// scanVals are the options themselves.
type scanVals struct {
	html, noRecommend, noChecks        bool
	aws, probe, insecure               bool
	output, scenarios, cloud           string
	awsCluster, awsRegion, awsProfile  string
	exceptions, criteria, customChecks string
	scenariosDir                       string
	timeout, reqTimeout, pageSize      string
}

// flags are the options as kubeseek scan's flags, in its help's order.
func (o *scanOpts) flags() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var f []string
	add := func(on bool, flag ...string) {
		if on {
			f = append(f, flag...)
		}
	}
	add(o.output != "", "-o", o.output)
	for _, s := range splitList(o.scenarios) {
		f = append(f, "--scenario", s)
	}
	add(o.html, "--html")
	add(o.exceptions != "", "--exceptions", o.exceptions)
	add(o.timeout != "", "--timeout", o.timeout)
	add(o.criteria != "", "--criteria", o.criteria)
	add(o.noRecommend, "--no-recommend")
	add(o.noChecks, "--no-checks")
	add(o.customChecks != "", "--custom-checks", o.customChecks)
	add(o.scenariosDir != "", "--scenarios-dir", o.scenariosDir)
	add(o.cloud != "", "--cloud-paths", o.cloud)
	add(o.reqTimeout != "", "--request-timeout", o.reqTimeout)
	add(o.pageSize != "", "--page-size", o.pageSize)
	add(o.insecure, "--allow-insecure-tls")
	// the overrides count only with the AWS collection on; --aws-cluster
	// has --aws in it
	add(o.aws && o.awsCluster == "", "--aws")
	add(o.aws && o.awsCluster != "", "--aws-cluster", o.awsCluster)
	add(o.aws && o.awsRegion != "", "--aws-region", o.awsRegion)
	add(o.aws && o.awsProfile != "", "--aws-profile", o.awsProfile)
	add(o.probe, "--probe-admission")
	return f
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

var (
	reScenarioID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	reAWSName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/+=-]*$`)
)

// scanOptsPage is the scan options screen of the context's cluster.
func (a *app) scanOptsPage(st *homeState) *xPage {
	st.mu.Lock()
	o, ctxArgs := a.scanOptsOf(st), st.ctxArgs()
	st.mu.Unlock()
	c := a.c
	var build func() *xPage
	build = func() *xPage {
		// made again after each change: what changed is written first
		saveErr := a.keepScanOpts(o)
		flags := o.flags()
		scan := append(append([]string{"scan"}, flags...), ctxArgs...)
		line := commandLine(append([]string{"kubeseek"}, scan...))
		p := &xPage{title: a.t("so_title"), refresh: func() *xPage { return build() }}
		p.head = []string{c(cDim, a.t("so_saved"))}
		if len(flags) == 0 {
			p.head = append(p.head, c(cDim, a.t("so_none")))
		}
		if saveErr != nil {
			p.head = append(p.head, c(cYellow, "▲")+" "+a.tf("e_so_save", saveErr))
		}
		p.items = append(p.items,
			xItem{label: c(cBold, a.t("so_go")), cmd: line, open: func() (*xPage, error) {
				return a.consolePage(a.t("home_scan"), scan, a.scanResults), nil
			}})
		if len(flags) > 0 {
			p.items = append(p.items, xItem{label: a.t("so_reset"), cmd: commandLine(append([]string{"kubeseek", "scan"}, ctxArgs...)), act: func() (string, error) {
				o.mu.Lock()
				o.scanVals = scanVals{}
				o.mu.Unlock()
				return a.t("so_reset_done"), nil
			}})
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		state := func(on bool) string {
			if on {
				return c(cGreen, "✓") + " " + a.t("so_on")
			}
			return c(cDim, a.t("so_off"))
		}
		value := func(v string) string {
			if v == "" {
				return c(cDim, a.t("so_default"))
			}
			return c(cCyan, v)
		}
		row := func(label, st string) string { return padRight(label, 38) + "  " + st }
		toggle := func(label, desc, flag string, v *bool) xItem {
			return xItem{label: row(label, state(*v)), desc: desc, cmd: line, act: func() (string, error) {
				o.mu.Lock()
				*v = !*v
				now := *v
				o.mu.Unlock()
				return a.tf("so_set", label, a.t(map[bool]string{true: "so_on", false: "so_off"}[now])), nil
			}}
		}
		// a toggle that asks first when turned on
		careful := func(label, desc, flag, warn string, v *bool) xItem {
			it := toggle(label, desc, flag, v)
			if *v {
				return it
			}
			it.act = nil
			it.open = func() (*xPage, error) {
				var head []string
				for i, l := range strings.Split(a.t(warn), "\n") {
					mark := "  "
					if i == 0 {
						mark = c(cYellow, "▲") + " "
					}
					head = append(head, mark+l)
				}
				return &xPage{title: label, head: head, items: []xItem{
					{label: a.t("so_cancel"), back: true, act: func() (string, error) { return "", nil }},
					{label: a.t("so_turn_on"), back: true, act: func() (string, error) {
						o.mu.Lock()
						*v = true
						o.mu.Unlock()
						return a.tf("so_set", label, a.t("so_on")), nil
					}},
				}}, nil
			}
			return it
		}
		ask := func(label, desc, flag, prompt string, v *string, check func(string) string, also func()) xItem {
			return xItem{label: row(label, value(*v)), desc: desc, cmd: line, open: func() (*xPage, error) {
				o.mu.Lock()
				cur := *v
				o.mu.Unlock()
				return &xPage{title: label, input: &xInput{prompt: a.t(prompt), value: cur,
					check: func(s string) string {
						if s == "" || check == nil {
							return ""
						}
						return check(s)
					},
					act: func(s string) (string, error) {
						o.mu.Lock()
						*v = s
						if also != nil && s != "" {
							also()
						}
						o.mu.Unlock()
						if s == "" {
							s = a.t("so_default")
						}
						return a.tf("so_set", label, s), nil
					}}}, nil
			}}
		}
		exists := func(s string) string {
			if _, err := os.Stat(s); err != nil {
				return a.tf("e_so_path", s)
			}
			return ""
		}
		duration := func(s string) string {
			if d, err := time.ParseDuration(s); err != nil || d <= 0 {
				return a.t("e_so_duration")
			}
			return ""
		}
		number := func(s string) string {
			if n, err := strconv.Atoi(s); err != nil || n <= 0 {
				return a.t("e_so_number")
			}
			return ""
		}
		name := func(s string) string {
			if !reAWSName.MatchString(s) {
				return a.tf("e_so_name", s)
			}
			return ""
		}
		awsOn := func() { o.aws = true }

		p.items = append(p.items, noteItem(""), groupItem(c(cBold, a.t("so_g_report"))),
			toggle(a.t("so_html"), a.t("so_d_html"), "html", &o.html),
			ask(a.t("so_output"), a.t("so_d_output"), "output", "so_output_q", &o.output, nil, nil),
			toggle(a.t("so_no_recommend"), a.t("so_d_no_recommend"), "no-recommend", &o.noRecommend),
			noteItem(""), groupItem(c(cBold, a.t("so_g_scope"))),
			ask(a.t("so_scenario"), a.t("so_d_scenario"), "scenario", "so_scenario_q", &o.scenarios, func(s string) string {
				var bad []string
				for _, x := range splitList(s) {
					if !reScenarioID.MatchString(x) {
						bad = append(bad, x)
					}
				}
				if len(bad) > 0 || len(splitList(s)) == 0 {
					return a.tf("e_so_scenario", strings.Join(bad, ", "))
				}
				return ""
			}, nil),
			toggle(a.t("so_no_checks"), a.t("so_d_no_checks"), "no-checks", &o.noChecks),
		)
		cloud := o.cloud
		if cloud == "" {
			cloud = "auto"
		}
		p.items = append(p.items, noteItem(""), groupItem(c(cBold, a.t("so_g_eks"))),
			toggle(a.t("so_aws"), a.t("so_d_aws"), "aws", &o.aws),
			ask(a.t("so_aws_cluster"), a.t("so_d_aws_override"), "aws-cluster", "so_value_q", &o.awsCluster, name, awsOn),
			ask(a.t("so_aws_region"), a.t("so_d_aws_override"), "aws-region", "so_value_q", &o.awsRegion, name, awsOn),
			ask(a.t("so_aws_profile"), a.t("so_d_aws_override"), "aws-profile", "so_value_q", &o.awsProfile, name, awsOn),
			xItem{label: row(a.t("so_cloud"), value(o.cloud)), desc: a.t("so_d_cloud"), cmd: line, act: func() (string, error) {
				o.mu.Lock()
				next := map[string]string{"auto": "on", "on": "off", "off": ""}[cloud]
				o.cloud = next
				o.mu.Unlock()
				if next == "" {
					next = "auto"
				}
				return a.tf("so_set", a.t("so_cloud"), next), nil
			}},
			noteItem(""), groupItem(c(cBold, a.t("so_g_care"))),
			noteItem(c(cDim, a.t("so_not_saved"))),
			careful(a.t("so_probe"), a.t("so_d_probe"), "probe-admission", "so_probe_warn", &o.probe),
			careful(a.t("so_insecure"), a.t("so_d_insecure"), "allow-insecure-tls", "so_insecure_warn", &o.insecure),
			noteItem(""), groupItem(c(cBold, a.t("so_g_adv"))),
			ask(a.t("so_exceptions"), a.t("so_d_exceptions"), "exceptions", "so_path_q", &o.exceptions, exists, nil),
			ask(a.t("so_criteria"), a.t("so_d_criteria"), "criteria", "so_path_q", &o.criteria, exists, nil),
			ask(a.t("so_custom_checks"), a.t("so_d_custom_checks"), "custom-checks", "so_path_q", &o.customChecks, exists, nil),
			ask(a.t("so_scenarios_dir"), a.t("so_d_scenarios_dir"), "scenarios-dir", "so_path_q", &o.scenariosDir, exists, nil),
			ask(a.t("so_timeout"), a.t("so_d_timeout"), "timeout", "so_duration_q", &o.timeout, duration, nil),
			ask(a.t("so_req_timeout"), a.t("so_d_req_timeout"), "request-timeout", "so_duration_q", &o.reqTimeout, duration, nil),
			ask(a.t("so_page_size"), a.t("so_d_page_size"), "page-size", "so_number_q", &o.pageSize, number, nil),
		)
		return p
	}
	return build()
}
