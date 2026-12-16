package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// The first screen (ux-design 4.1): kubeseek alone at a terminal that
// takes cursor movement. It says which cluster the kubeconfig points at,
// its last scan here and whether KubeSeek is installed in it, and lists
// what to do: scan now, the saved results, a comparison, another context
// for this run, the dashboard, install, an AI client, the command shell.
// Each item runs the same command a script would (a scan, a server) in the
// terminal and comes back; the results and the comparison are pages of the
// result screen. Without cursor movement kubeseek alone is the shell, as
// before.

func init() {
	for k, v := range homeMessages {
		messages[k] = v
	}
}

var homeMessages = map[string][2]string{
	"home_l_cluster":     {"Cluster", "클러스터"},
	"home_l_last":        {"Last scan", "마지막 스캔"},
	"home_l_any":         {"Newest result", "가장 최근 결과"},
	"home_l_inst":        {"In-cluster", "인클러스터"},
	"home_l_agentless":   {"Agentless", "에이전트리스"},
	"home_l_setup":       {"Install", "설치"},
	"home_l_perm":        {"Permissions", "권한"},
	"home_perm_ro":       {"read only: scans only (install and settings need an admin kubeconfig)", "읽기 전용이라 스캔만 할 수 있음 (설치·설정은 관리자 kubeconfig로)"},
	"home_l_cred":        {"Credential", "자격 증명"},
	"home_l_file":        {"kubeconfig file", "kubeconfig 파일"},
	"home_cluster":       {"%s  (%s)", "%s  (%s)"},
	"home_chosen":        {"this time only", "이번만 사용"},
	"home_no_kubectl":    {"kubectl not found, so the contexts cannot be listed. A scan uses the kubeconfig's current context.", "kubectl이 없어 context 목록을 읽지 못했습니다. 스캔은 kubeconfig의 현재 context로 합니다."},
	"home_no_kubeconfig": {"could not read the kubeconfig: %s", "kubeconfig를 읽지 못했습니다: %s"},
	"home_no_context":    {"the kubeconfig has no context: a kubeconfig that reaches a cluster is needed. Open a kubeconfig file you received (kubeseek access) in Change cluster, a saved collection in View results.", "kubeconfig에 context가 없습니다. 클러스터에 접속할 kubeconfig가 필요합니다. 받은 kubeconfig 파일(kubeseek access)은 '클러스터 바꾸기'에서, 저장한 수집본은 '결과 보기'에서 엽니다."},
	"home_last":          {"%s · %s", "%s · %s"},
	"home_last_any":      {"%s · %s (cluster not known)", "%s · %s (어느 클러스터인지 모름)"},
	"home_last_none":     {"none here yet", "아직 없음"},
	"home_inst_checking": {"checking...", "확인 중..."},
	"home_inst_none":     {"not installed", "없음"},
	"home_inst_scan":     {"scheduled scan", "정기 스캔"},
	"home_inst_dash":     {"dashboard", "대시보드"},
	"home_inst_access":   {"read access for outside scans", "외부 스캔용 읽기 권한"},
	"home_inst_failed":   {"could not check: %s", "확인하지 못함: %s"},

	"home_scan":      {"Scan now", "지금 스캔"},
	"home_results":   {"View results", "결과 보기"},
	"home_compare":   {"Compare with an earlier result", "지난 결과와 비교"},
	"home_contexts":  {"Change cluster", "클러스터 바꾸기"},
	"home_dashboard": {"Open the dashboard", "대시보드 열기"},
	"home_install":   {"Install and settings", "클러스터에 설치·설정"},
	"home_mcp":       {"Connect an AI client", "AI 클라이언트 연결"},
	"home_doctor":    {"Check the environment", "환경 점검"},
	"home_g_scan":    {"Scan", "스캔"},
	"home_g_cluster": {"Cluster", "클러스터"},
	"home_g_more":    {"More", "기타"},
	"home_d_scan":    {"Read the cluster and scan its attack paths and settings", "클러스터를 읽어 공격 경로와 설정을 스캔합니다"},
	"home_d_results": {"Open a saved result (what to fix first, paths, posture checks)", "저장된 결과를 엽니다 (먼저 고칠 것, 경로, 설정 점검)"},
	"home_d_compare": {"Compare two results: paths cut and paths that newly hold", "두 결과를 비교해 끊긴 경로와 새로 성립한 경로를 봅니다"},
	"home_d_ctx":     {"Pick the context or kubeconfig file to use (a file picked is used next time too)", "쓸 context나 kubeconfig 파일을 고릅니다 (고른 파일은 다음에 켤 때도 씀)"},
	"home_d_dash":    {"See the results in a browser", "브라우저로 결과를 봅니다"},
	"home_d_install": {"Install and set up In-cluster (scheduled scan · dashboard) or Agentless (read access for outside scans)", "인클러스터(정기 스캔·대시보드)나 에이전트리스(외부 스캔용 읽기 권한)를 설치하고 설정합니다"},
	"home_d_mcp":     {"Connect an AI client so it can read the results (MCP)", "AI 클라이언트가 결과를 읽을 수 있게 연결합니다 (MCP)"},
	"home_d_doctor":  {"Check the programs, credential, API server and read permissions", "프로그램, 자격 증명, API 서버, 읽기 권한을 점검합니다"},
	"home_d_shell":   {"Type kubeseek commands at a prompt (tui: back to this screen)", "kubeseek 명령을 직접 입력합니다 (tui: 이 화면으로 돌아오기)"},
	"home_shell":     {"Type commands", "명령 직접 입력"},
	"home_quit":      {"Quit", "끝내기"},

	"home_res_head":             {"%d results in %s, newest first", "%[2]s 폴더의 결과 %[1]d개 · 최근 것부터"},
	"home_res_none":             {"No saved results in %s yet.", "%s 폴더에 저장된 결과가 아직 없습니다."},
	"home_res_pull":             {"Copy new results from the cluster (starts a temporary Pod)", "클러스터에서 새 결과 가져오기 (임시 Pod 사용)"},
	"home_res_pulled":           {"Copied %d results (kubeseek results pull --all).", "%d개를 가져왔습니다 (kubeseek results pull --all)"},
	"home_res_this":             {"this cluster", "이 클러스터"},
	"home_res_other":            {"Open another folder (results or a collection)", "다른 폴더 열기 (결과 또는 수집본)"},
	"home_res_other_q":          {"Path of a results folder or a collection folder", "결과 폴더나 수집본 폴더 경로"},
	"home_res_no_rep":           {"%s has a collection but no results yet.", "%s에는 수집본만 있고 스캔 결과가 없습니다."},
	"home_res_eval":             {"Scan it (kubeseek scan %s)", "스캔하기 (kubeseek scan %s)"},
	"home_bad_path":             {"Give a path.", "경로를 입력하세요."},
	"e_home_dir":                {"%s is neither a results folder nor a collection", "%s는 결과 폴더도 수집본 폴더도 아닙니다"},
	"home_cmp_latest":           {"The newest two: %s → %s", "최근 두 결과: %s → %s"},
	"home_cmp_pick":             {"Choose the two", "직접 고르기"},
	"home_cmp_old":              {"The earlier result", "이전 결과 고르기"},
	"home_cmp_new":              {"The later result, of the same cluster", "같은 클러스터의 나중 결과 고르기"},
	"home_cmp_none_new":         {"No later result of this cluster.", "이 클러스터의 나중 결과가 없습니다."},
	"home_cmp_none":             {"Two results of one cluster are needed.", "같은 클러스터의 결과가 두 개 있어야 비교할 수 있습니다."},
	"home_ctx_head":             {"The context picked here is used for now only: the kubeconfig's current context stays. A kubeconfig file picked here is used next time too.", "여기서 고른 context는 이번에만 쓰고, kubeconfig의 현재 context는 그대로입니다. 고른 kubeconfig 파일은 다음에 켤 때도 씁니다."},
	"home_ctx_now":              {"in use", "지금"},
	"home_ctx_set":              {"Using %s for now.", "이번에는 %s를 씁니다."},
	"home_ctx_in_file":          {"Contexts of %s", "%s 파일의 context"},
	"home_ctx_file":             {"Use the kubeconfig file %s", "kubeconfig 파일 %s 쓰기"},
	"home_ctx_other":            {"Open another kubeconfig file", "다른 kubeconfig 파일 열기"},
	"home_ctx_other_q":          {"Path of the kubeconfig file", "kubeconfig 파일 경로"},
	"home_ctx_usual":            {"Back to the usual kubeconfig", "원래 kubeconfig로 돌아가기"},
	"home_file":                 {"file %s", "파일 %s"},
	"home_file_set":             {"Using the file %s (context %s), also next time.", "이제 %s 파일(context %s)을 씁니다. 다음에 켤 때도 이 파일을 씁니다."},
	"home_file_usual":           {"Using the usual kubeconfig again.", "원래 kubeconfig로 돌아왔습니다."},
	"home_file_set_as_is":       {"Using the file %s, also next time: without kubectl its contexts are not listed, a scan uses its current one.", "이제 %s 파일을 씁니다(다음에 켤 때도). kubectl이 없어 context 목록은 볼 수 없고, 스캔은 파일의 현재 context로 합니다."},
	"home_file_only":            {"%s (picked in Change cluster)", "%s ('클러스터 바꾸기'에서 고름)"},
	"home_file_gone":            {"the kubeconfig file picked before is not there any more, so the usual kubeconfig is used: %s", "전에 고른 kubeconfig 파일이 없어 원래 kubeconfig를 씁니다: %s"},
	"e_home_file_keep":          {"%s (could not keep it for next time: %v)", "%s (다음에도 쓰도록 저장하지 못함: %v)"},
	"home_dash_cluster":         {"The dashboard in the cluster (kubeseek dashboard)", "클러스터의 대시보드 (kubeseek dashboard)"},
	"home_dash_local":           {"Run it on this computer (kubeseek serve)", "이 컴퓨터에서 띄우기 (kubeseek serve)"},
	"home_inst_new":             {"Install", "설치하기"},
	"home_inst_set":             {"In-cluster settings", "인클러스터 설정"},
	"home_inst_set_agentless":   {"Agentless settings", "에이전트리스 설정"},
	"home_d_inst_set_agentless": {"The group given access, the Secret list permission", "권한 받는 그룹, Secret 목록 권한"},
	"home_inst_renew":           {"Get a new kubeconfig for scans", "스캔용 kubeconfig 새로 받기"},
	"home_inst_remove":          {"Remove", "지우기"},
	"home_d_inst_new":           {"In-cluster (scheduled scan · dashboard) or Agentless (read access only)", "인클러스터(정기 스캔·대시보드) 또는 에이전트리스(읽기 권한만)"},
	"home_d_inst_set":           {"Scan time, image, permissions, dashboard", "스캔 시각, 이미지, 권한, 대시보드"},
	"home_d_inst_renew":         {"A token with an expiry for kubeseek-reader, written as a kubeconfig file", "만료 기한이 있는 kubeseek-reader 토큰으로 kubeconfig 파일을 만듭니다"},
	"home_d_inst_remove":        {"Asks what to remove, one at a time", "무엇을 지울지 하나씩 묻습니다"},
	"home_mcp_code":             {"Add to Claude Code", "Claude Code에 등록"},
	"home_mcp_desktop":          {"Add to Claude Desktop", "Claude Desktop에 등록"},
	"home_mcp_print":            {"Only show the settings to add", "등록할 설정 내용만 보기"},

	"ago_now":       {"just now", "방금"},
	"ago_min":       {"%d min ago", "%d분 전"},
	"ago_hours":     {"%d h ago", "%d시간 전"},
	"ago_days":      {"%d days ago", "%d일 전"},
	"ago_yesterday": {"yesterday %s", "어제 %s"},
	"ago_date":      {"%[1]d/%[2]d", "%[1]d월 %[2]d일"},
}

// what the first screen knows of the cluster's install
const (
	instUnknown = iota // not asked yet
	instChecking
	instKnown
	instFailed
)

// homeState is what the first screen knows: the context chosen for this
// run, the kubeconfig's contexts and whether KubeSeek is in the cluster.
// The install check runs apart from the keys: mu guards it.
type homeState struct {
	mu        sync.Mutex
	ctx       string // chosen for this run ("": the kubeconfig's current)
	file      string // a kubeconfig file chosen, kept for the next runs ("": the usual one)
	fileGone  string // the kubeconfig file kept from before, not there any more
	noKubectl bool
	kc        *kubeConf
	kcErr     string // why there is no kc
	inst      int
	scan      bool       // the scheduled scan is installed
	dash      bool       // the dashboard is installed
	access    bool       // the read access for other computers (install --agentless) is installed
	cred      targetCred // what the credential of the context says of itself
	credOf    string     // the kubeconfig file and context cred is of
	instErr   string
	checkedOf string    // the kubeconfig file and context inst is of
	opts      *scanOpts // the scan options of the chosen cluster (scanoptsave.go)
}

// readOnly: the context's credential is the kubeconfig for scans that
// kubeseek access gave (the reader service account): it only reads, so
// install and settings are not for it. Known from the credential itself,
// with no auth can-i (a POST) from a scanning identity (6.1).
func (st *homeState) readOnly() bool { return st.cred.Identity == installNamespace+"/"+readerSA }

// kubeConf is what kubectl config view says of the kubeconfig (its
// credentials are not asked for: view leaves them out).
type kubeConf struct {
	Current  string `json:"current-context"`
	Contexts []struct {
		Name    string `json:"name"`
		Context struct {
			Cluster string `json:"cluster"`
		} `json:"context"`
	} `json:"contexts"`
	Clusters []struct {
		Name    string `json:"name"`
		Cluster struct {
			Server string `json:"server"`
		} `json:"cluster"`
	} `json:"clusters"`
}

// server is the API server of context name ("" unknown).
func (k *kubeConf) server(name string) string {
	if k == nil {
		return ""
	}
	for _, c := range k.Contexts {
		if c.Name != name {
			continue
		}
		for _, cl := range k.Clusters {
			if cl.Name == c.Context.Cluster {
				return cl.Cluster.Server
			}
		}
	}
	return ""
}

// current is the context in use: chosen, else the kubeconfig's.
func (s *homeState) current() string {
	if s.ctx != "" || s.kc == nil {
		return s.ctx
	}
	return s.kc.Current
}

// ctxArgs are the flags that give the chosen context to a command.
func (s *homeState) ctxArgs() []string {
	var args []string
	if s.file != "" {
		args = append(args, "--kubeconfig", s.file)
	}
	if s.ctx != "" {
		args = append(args, "--context", s.ctx)
	}
	return args
}

// home shows the first screen until it quits.
func (a *app) home() error {
	lang, getenv := a.lang, a.getenv
	// the commands it runs keep the language of the screen (it can be
	// switched there: langpref.go)
	a.getenv = func(k string) string {
		if k == "KUBESEEK_LANG" {
			return a.lang
		}
		return getenv(k)
	}
	a.inHome = true
	defer func() { a.getenv, a.lang, a.inHome = getenv, lang, false }()
	defer a.stopDashboard()
	return runtimeErr(a.explore(a.homePage(a.newHomeState())))
}

// newHomeState starts with the kubeconfig file picked in Change cluster
// before (prefs.json), while it is there; gone, it is forgotten and the
// first screen says so.
func (a *app) newHomeState() *homeState {
	st := &homeState{}
	f := loadPrefs(a.getenv).Kubeconfig
	if f == "" {
		return st
	}
	if fi, err := os.Stat(f); err == nil && !fi.IsDir() {
		st.file = f
		return st
	}
	st.fileGone = f
	_ = updatePrefs(a.getenv, func(p *prefs) { p.Kubeconfig = "" })
	return st
}

// readKubeConf lists the contexts of the kubeconfig (file, "": the usual
// one) through kubectl; noKubectl: kubectl is not there.
func (a *app) readKubeConf(file string) (kc *kubeConf, why string, noKubectl bool) {
	k, err := a.newKube(file, "")
	if err != nil {
		return nil, a.t("home_no_kubectl"), true
	}
	out, err := k.out("config", "view", "-o", "json")
	if err != nil {
		return nil, a.tf("home_no_kubeconfig", firstLine(err.Error())), false
	}
	kc = &kubeConf{}
	if err := json.Unmarshal([]byte(out), kc); err != nil {
		return nil, a.tf("home_no_kubeconfig", err), false
	}
	return kc, "", false
}

// homePage is the first screen.
//
//	KubeSeek
//
//	클러스터  prod  (https://10.0.0.1:6443)
//	마지막 스캔  3일 전 · prod-20261211-091200
//	인클러스터  정기 스캔 · 대시보드
//
//	> 지금 스캔
//	  결과 보기
//	  ...
func (a *app) homePage(st *homeState) *xPage {
	c := a.c
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.kc == nil && st.kcErr == "" {
		st.kc, st.kcErr, st.noKubectl = a.readKubeConf(st.file)
	}
	p := &xPage{title: "KubeSeek", logo: a.logo(), anchor: homeAnchor}
	p.refresh = func() *xPage { return a.homePage(st) }
	cur := st.current()
	// no kubeconfig at all (right after unpacking or building): looked for
	// as a scan does, since kubectl may be missing or find none either
	var noConf []string
	if st.noKubectl || (st.kc != nil && len(st.kc.Contexts) == 0) {
		noConf = a.missingKubeconfig(st.file)
	}
	cluster := len(noConf) == 0 && (st.kcErr != "" || (st.kc != nil && len(st.kc.Contexts) > 0))
	server := st.kc.server(cur)
	// the status: a mark, a name and its value on each line
	t := &table{}
	var marks []string
	row := func(mark, name, value string) {
		marks = append(marks, mark)
		t.add(name, value)
	}
	switch {
	case len(noConf) > 0:
		row(c(cYellow, "▲"), a.t("home_l_cluster"), c(cYellow, a.tf("kc_none", strings.Join(noConf, ", "))))
	case st.kcErr != "":
		row(c(cYellow, "▲"), a.t("home_l_cluster"), c(cYellow, st.kcErr))
		if st.file != "" {
			row(" ", a.t("home_l_file"), a.tf("home_file_only", filepath.Base(st.file)))
		}
	case !cluster:
		row(c(cYellow, "▲"), a.t("home_l_cluster"), c(cYellow, a.t("home_no_context")))
	default:
		l := a.tf("home_cluster", c(cBold, cur), server)
		if st.file != "" {
			l += "  " + c(cDim, a.tf("home_file", filepath.Base(st.file)))
		}
		if st.ctx != "" {
			l += "  " + c(cDim, a.t("home_chosen"))
		}
		row(" ", a.t("home_l_cluster"), l)
	}
	if st.fileGone != "" {
		row(c(cYellow, "▲"), a.t("home_l_file"), c(cYellow, a.tf("home_file_gone", st.fileGone)))
	}

	// the credential: warned of before it expires (kubeseek-collector target
	// reads it, no request, kubectl not needed)
	if credOf := st.file + "\x00" + cur; cluster && st.credOf != credOf {
		st.credOf, st.cred = credOf, targetCred{}
		file := st.file
		p.load = func() { a.checkCredential(st, file, cur, credOf) }
	}
	if level, text := a.expiry(st.cred); level != docOK {
		mark, code := c(cYellow, "▲"), cYellow
		if level == docFail {
			mark, code = c(cRed, "!"), cRed
		}
		l := c(code, text)
		if h := a.renewHints(st.cred); len(h) > 0 {
			l += "  " + c(cDim, "→ ") + c(cCyan, strings.TrimSpace(h[0][0]+" "+h[0][1]))
		}
		row(mark, a.t("home_l_cred"), l)
	}

	res := savedResults()
	mine := resultsAt(res, server)
	switch {
	case len(mine) > 0:
		row(" ", a.t("home_l_last"), a.tf("home_last", a.ago(mine[0]), filepath.Base(mine[0].dir)))
	case len(res) > 0:
		row(" ", a.t("home_l_any"), a.tf("home_last_any", a.ago(res[0]), filepath.Base(res[0].dir)))
	default:
		row(" ", a.t("home_l_last"), c(cDim, a.t("home_last_none")))
	}
	if st.kc != nil && cur != "" {
		of := st.file + "\x00" + cur
		if st.checkedOf != of {
			st.inst, st.checkedOf = instUnknown, of
		}
		mark, state := " ", ""
		switch st.inst {
		case instUnknown:
			st.inst = instChecking
			prev, file := p.load, st.file
			p.load = func() {
				if prev != nil {
					prev()
				}
				a.checkInstall(st, file, cur)
			}
			fallthrough
		case instChecking:
			state = c(cDim, a.t("home_inst_checking"))
		case instFailed:
			mark, state = c(cYellow, "?"), c(cYellow, a.tf("home_inst_failed", st.instErr))
		default:
			// by kind: in the cluster (Pods), agentless (read access only)
			var parts []string
			if st.scan {
				parts = append(parts, a.t("home_inst_scan"))
			}
			if st.dash {
				parts = append(parts, a.t("home_inst_dash"))
			}
			if len(parts) > 0 {
				row(c(cGreen, "✓"), a.t("home_l_inst"), strings.Join(parts, " · "))
			}
			if st.access {
				row(c(cGreen, "✓"), a.t("home_l_agentless"), a.t("home_inst_access"))
			}
			if len(parts) == 0 && !st.access {
				state = c(cDim, a.t("home_inst_none"))
			}
		}
		if state != "" {
			row(mark, a.t("home_l_setup"), state)
		}
	}
	if cluster && st.readOnly() {
		row(c(cYellow, "▲"), a.t("home_l_perm"), a.t("home_perm_ro"))
	}
	for i, l := range t.lines() {
		p.head = append(p.head, marks[i]+" "+l)
	}

	args := func(cmd ...string) string {
		return commandLine(append(append([]string{"kubeseek"}, cmd...), st.ctxArgs()...))
	}
	if !cluster {
		// nothing to scan yet: the kubeconfig first
		p.items = append(p.items, groupItem(c(cBold, a.t("home_g_start"))),
			xItem{label: a.t("kc_prep"), desc: a.t("kc_d_prep"), open: func() (*xPage, error) { return a.kcPrepPage(st), nil }},
			noteItem(""))
	}
	p.items = append(p.items, groupItem(c(cBold, a.t("home_g_scan"))))
	if cluster {
		// with the options picked for this cluster (scanoptsave.go)
		o := a.scanOptsOf(st)
		scan := append(append([]string{"scan"}, o.flags()...), st.ctxArgs()...)
		desc := a.t("home_d_scan")
		o.mu.Lock()
		if n := o.count(); n > 0 {
			desc = a.tf("home_d_scan_n", desc, n)
		}
		o.mu.Unlock()
		p.items = append(p.items, xItem{label: a.t("home_scan"), desc: desc, cmd: commandLine(append([]string{"kubeseek"}, scan...)), open: func() (*xPage, error) {
			return a.consolePage(a.t("home_scan"), scan, a.scanResults), nil
		}},
			xItem{label: a.t("home_scan_opts"), desc: a.t("home_d_scan_opts"), open: func() (*xPage, error) { return a.scanOptsPage(st), nil }})
	}
	p.items = append(p.items, xItem{label: a.t("home_results"), desc: a.t("home_d_results"), open: func() (*xPage, error) { return a.resultsPage(st), nil }})
	if len(res) >= 2 {
		p.items = append(p.items, xItem{label: a.t("home_compare"), desc: a.t("home_d_compare"), open: func() (*xPage, error) { return a.comparePage(st), nil }})
	}
	p.items = append(p.items, noteItem(""), groupItem(c(cBold, a.t("home_g_cluster"))))
	// another context, or a kubeconfig file (kubeseek access writes one)
	p.items = append(p.items, xItem{label: a.t("home_contexts"), desc: a.t("home_d_ctx"), open: func() (*xPage, error) { return a.contextsPage(st), nil }})
	switch {
	case cluster && st.readOnly():
		p.items = append(p.items, xItem{label: a.t("home_perm"), desc: a.t("home_d_perm"), open: func() (*xPage, error) { return a.permPage(st), nil }})
	case cluster:
		p.items = append(p.items, xItem{label: a.t("home_install"), desc: a.t("home_d_install"), open: func() (*xPage, error) { return a.installPage(st), nil }})
	}
	if it, ok := a.dashboardItem(st); ok {
		it.desc = a.t("home_d_dash")
		p.items = append(p.items, it)
	}
	doctor := append([]string{"doctor"}, st.ctxArgs()...)
	p.items = append(p.items, noteItem(""), groupItem(c(cBold, a.t("home_g_more"))),
		xItem{label: a.t("home_mcp"), desc: a.t("home_d_mcp"), open: func() (*xPage, error) { return a.mcpPage(st), nil }},
		xItem{label: a.t("home_doctor"), desc: a.t("home_d_doctor"), cmd: args("doctor"), open: func() (*xPage, error) {
			return a.consolePage(a.t("home_doctor"), doctor, nil), nil
		}},
		xItem{label: a.t("home_shell"), desc: a.t("home_d_shell"), direct: true, run: func() bool { return a.shell() }},
		a.langItem(),
		xItem{label: a.t("home_quit"), quit: true})
	return p
}

// logo is the banner as the first screen draws it (none without colors).
func (a *app) logo() []string {
	if !a.color {
		return nil
	}
	var b bytes.Buffer
	a.banner(&b, a.c)
	return strings.Split(strings.Trim(b.String(), "\n"), "\n")
}

// checkInstall asks the cluster of context ctx what of KubeSeek is in it:
// what installedParts finds. It runs apart from the keys.
func (a *app) checkInstall(st *homeState, file, ctx string) {
	scan, dash, access, msg := a.installedParts(file, ctx)

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.checkedOf != file+"\x00"+ctx { // another context was chosen meanwhile
		return
	}
	st.scan, st.dash, st.access, st.instErr, st.inst = scan, dash, access, msg, instKnown
	if msg != "" {
		st.inst = instFailed
	}
}

// resultsAt are the results whose target.json names server, newest first.
func resultsAt(res []savedResult, server string) []savedResult {
	if server == "" {
		return nil
	}
	var out []savedResult
	for _, r := range res {
		if readTarget(r.dir).Server == server {
			out = append(out, r)
		}
	}
	return out
}

// ago is how long ago a result was made, from its folder name.
func (a *app) ago(r savedResult) string {
	t, err := time.ParseInLocation("20060102-150405", r.at, time.Local)
	if err != nil {
		return r.at
	}
	now := a.now().In(time.Local)
	d := now.Sub(t)
	// whole calendar days between the two, in this computer's time zone
	day := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.Local) }
	days := int(day(now).Sub(day(t)).Hours()/24 + 0.5)
	switch {
	case d < time.Minute:
		return a.t("ago_now")
	case d < time.Hour:
		return a.tf("ago_min", int(d.Minutes()))
	case days <= 0:
		return a.tf("ago_hours", int(d.Hours()))
	case days == 1:
		return a.tf("ago_yesterday", t.Format("15:04"))
	case days < 7:
		return a.tf("ago_days", days)
	case t.Year() == now.Year():
		return a.tf("ago_date", int(t.Month()), t.Day())
	}
	return t.Format("2006-01-02")
}

// ---- results ----

// resultsPage lists the saved results; one opens as its result screen.
func (a *app) resultsPage(st *homeState) *xPage {
	c := a.c
	st.mu.Lock()
	server, file, ctx, pull := st.kc.server(st.current()), st.file, st.ctx, st.inst == instKnown && st.scan
	st.mu.Unlock()
	res := savedResults()
	p := &xPage{title: a.t("home_results")}
	p.refresh = func() *xPage { return a.resultsPage(st) }
	if len(res) > 0 {
		p.head = []string{a.tf("home_res_head", len(res), resultsBase)}
	} else {
		p.head = []string{c(cDim, a.tf("home_res_none", resultsBase))}
	}
	if pull {
		p.items = append(p.items, xItem{label: c(cCyan, a.t("home_res_pull")), act: func() (string, error) { return a.pullNew(file, ctx) }}, noteItem(""))
	}
	t := &table{}
	for _, r := range res {
		mark := ""
		if server != "" && readTarget(r.dir).Server == server {
			mark = c(cCyan, a.t("home_res_this"))
		}
		t.add(filepath.Base(r.dir), c(cDim, a.ago(r)), mark)
	}
	for i, l := range t.lines() {
		dir := res[i].dir
		p.items = append(p.items, xItem{label: l, find: filepath.Base(dir), open: func() (*xPage, error) { return a.resultScreen(dir) }})
	}
	if len(res) > 0 {
		p.items = append(p.items, noteItem(""))
	}
	p.items = append(p.items, xItem{label: a.t("home_res_other"), open: func() (*xPage, error) { return a.otherFolderPage(), nil }})
	return p
}

// resultScreen is the result screen of a results directory.
func (a *app) resultScreen(dir string) (*xPage, error) {
	x, err := a.loadExplore(dir, nil, false, nil)
	if err != nil {
		return nil, err
	}
	return a.rootPage(x), nil
}

// otherFolderPage asks for a folder elsewhere: results open, a collection
// can be evaluated.
func (a *app) otherFolderPage() *xPage {
	return &xPage{title: a.t("home_res_other"), input: &xInput{
		prompt: a.t("home_res_other_q"),
		check: func(v string) string {
			if v == "" {
				return a.t("home_bad_path")
			}
			return ""
		},
		done: func(v string) (*xPage, error) {
			v = strings.Trim(v, `"'`)
			fi, err := os.Stat(v)
			if err != nil {
				return nil, errors.New(a.tf("e_no_path", v))
			}
			dir := v
			if !fi.IsDir() {
				dir = filepath.Dir(v)
			}
			switch {
			case exists(filepath.Join(dir, reportFile)):
				return a.resultScreen(dir)
			case exists(filepath.Join(dir, snapshotFile)):
				return &xPage{title: a.t("home_res_other"), head: []string{a.tf("home_res_no_rep", dir)},
					items: []xItem{{label: a.tf("home_res_eval", dir), open: func() (*xPage, error) {
						return a.consolePage(a.tf("home_res_eval", dir), []string{"scan", dir}, a.scanResults), nil
					}}}}, nil
			}
			return nil, errors.New(a.tf("e_home_dir", dir))
		}}}
}

// pullNew copies the finished results on the cluster's results volume
// that are not here yet (kubeseek results pull --all).
func (a *app) pullNew(file, ctx string) (string, error) {
	r, err := a.openResults(resultsFlags{kubeconfig: file, context: ctx, image: readerImage, wait: "2m"})
	if err != nil {
		return "", err
	}
	defer r.stop()
	res, err := r.list()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(resultsBase, 0o700); err != nil {
		return "", err
	}
	n := 0
	for _, x := range res {
		if !x.done || exists(filepath.Join(resultsBase, x.name)) {
			continue
		}
		if _, err := r.pull(x.name, resultsBase); err != nil {
			return "", errors.New(a.tf("e_res_copy", x.name, err))
		}
		n++
	}
	if n == 0 {
		return a.t("res_nothing"), nil
	}
	return a.tf("home_res_pulled", n), nil
}

// ---- comparing ----

// comparePage offers the newest two results of the cluster, or two to
// choose.
func (a *app) comparePage(st *homeState) *xPage {
	st.mu.Lock()
	server := st.kc.server(st.current())
	st.mu.Unlock()
	res := savedResults()
	p := &xPage{title: a.t("home_compare")}
	var old, cur string
	if mine := resultsAt(res, server); len(mine) >= 2 {
		old, cur = mine[1].dir, mine[0].dir
	} else if o, n, ok := latestPair(); ok {
		old, cur = o, n
	}
	if cur != "" {
		p.items = append(p.items, xItem{label: a.tf("home_cmp_latest", filepath.Base(old), filepath.Base(cur)),
			open: func() (*xPage, error) { return a.diffPage(old, cur) }})
	} else {
		p.head = []string{a.c(cDim, a.t("home_cmp_none"))}
	}
	p.items = append(p.items, xItem{label: a.t("home_cmp_pick"), open: func() (*xPage, error) { return a.pickOldPage(res), nil }})
	return p
}

// pickOldPage lists the results to compare from.
func (a *app) pickOldPage(res []savedResult) *xPage {
	p := &xPage{title: a.t("home_cmp_old")}
	t := &table{}
	for _, r := range res {
		t.add(filepath.Base(r.dir), a.c(cDim, a.ago(r)))
	}
	for i, l := range t.lines() {
		old := res[i]
		p.items = append(p.items, xItem{label: l, find: filepath.Base(old.dir), open: func() (*xPage, error) { return a.pickNewPage(res, old), nil }})
	}
	return p
}

// pickNewPage lists the later results of old's cluster.
func (a *app) pickNewPage(res []savedResult, old savedResult) *xPage {
	p := &xPage{title: a.t("home_cmp_new"), head: []string{filepath.Base(old.dir) + " →"}}
	t := &table{}
	var later []savedResult
	for _, r := range res {
		if r.cluster == old.cluster && (r.at > old.at || (r.at == old.at && r.n > old.n)) {
			later = append(later, r)
			t.add(filepath.Base(r.dir), a.c(cDim, a.ago(r)))
		}
	}
	for i, l := range t.lines() {
		cur := later[i].dir
		p.items = append(p.items, xItem{label: l, find: filepath.Base(cur), open: func() (*xPage, error) { return a.diffPage(old.dir, cur) }})
	}
	if len(later) == 0 {
		p.items = append(p.items, noteItem(a.c(cDim, a.t("home_cmp_none_new"))))
	}
	return p
}

// diffPage is diff's text of two results, with the command that prints it.
func (a *app) diffPage(old, cur string) (*xPage, error) {
	doc, err := a.compareDirs([2]string{old, cur}, nil)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	a.writeDiff(&b, doc, a.color)
	title, text, _ := strings.Cut(b.String(), "\n")
	p := textPage(ansi.Strip(title), text)
	p.head = []string{a.c(cDim, a.t("x_exp_script")) + " " + a.c(cCyan, commandLine([]string{"kubeseek", "diff", old, cur}))}
	return p, nil
}

// previousResult is the newest saved result of dir's cluster made before
// dir ("" none), by the names scan gives results folders.
func previousResult(dir string) string {
	m := resultsName.FindStringSubmatch(filepath.Base(dir))
	if m == nil {
		return ""
	}
	n := 1
	if m[3] != "" {
		fmt.Sscan(m[3], &n)
	}
	for _, r := range savedResults() {
		if r.cluster == m[1] && (r.at < m[2] || (r.at == m[2] && r.n < n)) {
			return r.dir
		}
	}
	return ""
}

// ---- the cluster ----

// contextsPage lists the kubeconfig's contexts; one chosen is used by
// this run's commands.
func (a *app) contextsPage(st *homeState) *xPage {
	st.mu.Lock()
	kc, cur, file := st.kc, st.current(), st.file
	st.mu.Unlock()
	res := savedResults()
	p := &xPage{title: a.t("home_contexts"), head: []string{a.c(cDim, a.t("home_ctx_head"))}}
	p.refresh = func() *xPage { return a.contextsPage(st) }
	if file != "" {
		p.head = append(p.head, a.tf("home_ctx_in_file", filepath.Base(file)))
	}
	var contexts []string
	t := &table{}
	for _, k := range kcContexts(kc) {
		contexts = append(contexts, k.Name)
		server := kc.server(k.Name)
		last := ""
		if mine := resultsAt(res, server); len(mine) > 0 {
			last = a.t("home_l_last") + "  " + a.tf("home_last", a.ago(mine[0]), filepath.Base(mine[0].dir))
		}
		mark := ""
		if k.Name == cur {
			mark = a.c(cCyan, a.t("home_ctx_now"))
		}
		t.add(k.Name, a.c(cDim, server), mark, a.c(cDim, last))
	}
	for i, l := range t.lines() {
		name := contexts[i]
		p.items = append(p.items, xItem{label: l, find: name, back: true, act: func() (string, error) {
			st.mu.Lock()
			st.ctx = name
			if name == kc.Current {
				st.ctx = ""
			}
			st.mu.Unlock()
			return a.tf("home_ctx_set", name), nil
		}})
	}

	// kubeconfig files: the ones kubeseek access wrote here, another one,
	// or back to the usual one
	p.items = append(p.items, noteItem(""))
	for _, f := range accessFiles(a.path(".")) {
		if f == file {
			continue
		}
		p.items = append(p.items, xItem{label: a.tf("home_ctx_file", filepath.Base(f)), find: filepath.Base(f), act: func() (string, error) {
			return a.useKubeconfig(st, f)
		}})
	}
	p.items = append(p.items, xItem{label: a.t("home_ctx_other"), open: func() (*xPage, error) {
		return &xPage{title: a.t("home_ctx_other"), input: &xInput{
			prompt: a.t("home_ctx_other_q"),
			check: func(v string) string {
				if v == "" {
					return a.t("home_bad_path")
				}
				return ""
			},
			act: func(v string) (string, error) { return a.useKubeconfig(st, strings.Trim(v, `"'`)) },
		}}, nil
	}})
	if file != "" {
		p.items = append(p.items, xItem{label: a.t("home_ctx_usual"), act: func() (string, error) {
			return a.useKubeconfig(st, "")
		}})
	}
	return p
}

// kcContexts are kc's contexts (none for nil).
func kcContexts(kc *kubeConf) []struct {
	Name    string `json:"name"`
	Context struct {
		Cluster string `json:"cluster"`
	} `json:"context"`
} {
	if kc == nil {
		return nil
	}
	return kc.Contexts
}

// accessFiles are the kubeconfig files kubeseek access writes by default
// (kubeseek-reader-CONTEXT.kubeconfig) in dir, as absolute paths.
func accessFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "kubeseek-reader-*.kubeconfig")) // sorted
	for i, f := range files {
		if abs, err := filepath.Abs(f); err == nil {
			files[i] = abs
		}
	}
	return files
}

// useKubeconfig makes the kubeconfig file f ("": the usual one) and its
// current context the ones of this run, when kubectl can read it. The
// file is kept for the next runs (prefs.json, its path only).
func (a *app) useKubeconfig(st *homeState, f string) (string, error) {
	msg, err := a.switchKubeconfig(st, f)
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	f = st.file // absolute
	st.mu.Unlock()
	if err := updatePrefs(a.getenv, func(p *prefs) { p.Kubeconfig = f }); err != nil {
		return a.tf("e_home_file_keep", msg, err), nil
	}
	return msg, nil
}

func (a *app) switchKubeconfig(st *homeState, f string) (string, error) {
	if f != "" {
		abs, err := filepath.Abs(f)
		if err != nil {
			return "", err
		}
		if fi, err := os.Stat(abs); err != nil || fi.IsDir() {
			return "", errors.New(a.tf("e_no_path", f))
		}
		f = abs
	}
	kc, why, noKubectl := a.readKubeConf(f)
	// without kubectl the file is used as it is: a scan reads it itself
	if f != "" && kc == nil && !noKubectl {
		return "", errors.New(why)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.file, st.kc, st.kcErr, st.noKubectl, st.ctx, st.fileGone = f, kc, why, noKubectl, "", ""
	switch {
	case f == "":
		return a.t("home_file_usual"), nil
	case kc == nil:
		return a.tf("home_file_set_as_is", filepath.Base(f)), nil
	}
	return a.tf("home_file_set", filepath.Base(f), kc.Current), nil
}

// dashboardItem opens the dashboard: the cluster's, else one on this
// computer; with both, it asks which.
func (a *app) dashboardItem(st *homeState) (xItem, bool) {
	inCluster := st.inst == instKnown && st.dash
	_, err := a.toolPath(serverTool)
	local := err == nil
	ctxArgs := st.ctxArgs()
	file, kctx := st.file, st.ctx // homePage holds st.mu
	cluster := xItem{label: a.t("home_dash_cluster"), cmd: commandLine(append([]string{"kubeseek", "dashboard"}, ctxArgs...)),
		act: func() (string, error) { return a.openDashboard(file, kctx) }}
	here := xItem{label: a.t("home_dash_local"), cmd: commandLine(append([]string{"kubeseek", "serve"}, ctxArgs...)),
		act: func() (string, error) { return a.openLocalServer(ctxArgs) }}
	switch {
	case inCluster && local:
		return xItem{label: a.t("home_dashboard"), open: func() (*xPage, error) {
			return &xPage{title: a.t("home_dashboard"), items: []xItem{cluster, here}}, nil
		}}, true
	case inCluster:
		cluster.label = a.t("home_dashboard")
		return cluster, true
	case local:
		here.label = a.t("home_dashboard")
		return here, true
	}
	return xItem{}, false
}

// installPage installs KubeSeek in the cluster, or changes or removes it.
func (a *app) installPage(st *homeState) *xPage {
	st.mu.Lock()
	// known not to be there: nothing to change; not known (no kubectl, the
	// check failed): the commands themselves say
	absent := st.inst == instKnown && !st.scan && !st.dash && !st.access
	// the read access may be there: not known counts as there too
	access := st.inst != instKnown || st.access
	inCluster := st.inst != instKnown || st.scan || st.dash
	kcErr := st.kcErr
	ctxArgs := st.ctxArgs()
	st.mu.Unlock()
	p := &xPage{title: a.t("home_install")}
	if kcErr != "" {
		p.head = []string{a.c(cYellow, kcErr)}
	}
	// install asks how to install and the image itself
	// what changes the install: the first screen checks it again after
	recheck := func(*app, int) *xPage {
		st.mu.Lock()
		st.checkedOf = ""
		st.mu.Unlock()
		return nil
	}
	p.items = append(p.items, xItem{label: a.t("home_inst_new"), desc: a.t("home_d_inst_new"), cmd: commandLine(append([]string{"kubeseek", "install"}, ctxArgs...)), open: func() (*xPage, error) {
		return a.consolePage(a.t("home_inst_new"), append([]string{"install"}, ctxArgs...), recheck), nil
	}})
	if !absent {
		// the settings: a screen of their own, for each install there may be
		if inCluster {
			ss := &settingsState{}
			p.items = append(p.items, xItem{label: a.t("home_inst_set"), desc: a.t("home_d_inst_set"), cmd: commandLine(append([]string{"kubeseek", "settings"}, ctxArgs...)),
				open: func() (*xPage, error) { return a.settingsPage(st, ss), nil }})
		}
		if access {
			ss := &settingsState{agentless: true}
			p.items = append(p.items, xItem{label: a.t("home_inst_set_agentless"), desc: a.t("home_d_inst_set_agentless"), cmd: commandLine(append([]string{"kubeseek", "settings", "--agentless"}, ctxArgs...)),
				open: func() (*xPage, error) { return a.settingsPage(st, ss), nil }})
		}
		if access {
			p.items = append(p.items, xItem{label: a.t("home_inst_renew"), desc: a.t("home_d_inst_renew"), cmd: commandLine(append([]string{"kubeseek", "access"}, ctxArgs...)), open: func() (*xPage, error) {
				return a.consolePage(a.t("home_inst_renew"), append([]string{"access"}, ctxArgs...), nil), nil
			}})
		}
		p.items = append(p.items,
			xItem{label: a.t("home_inst_remove"), desc: a.t("home_d_inst_remove"), cmd: commandLine(append([]string{"kubeseek", "uninstall"}, ctxArgs...)), open: func() (*xPage, error) {
				return a.consolePage(a.t("home_inst_remove"), append([]string{"uninstall"}, ctxArgs...), recheck), nil
			}})
	}
	return p
}

// mcpPage adds kubeseek to an AI client (kubeseek mcp install).
func (a *app) mcpPage(st *homeState) *xPage {
	st.mu.Lock()
	ctxArgs := st.ctxArgs()
	st.mu.Unlock()
	p := &xPage{title: a.t("home_mcp")}
	for _, c := range []struct{ key, client string }{{"home_mcp_code", "claude-code"}, {"home_mcp_desktop", "claude-desktop"}, {"home_mcp_print", "print"}} {
		args := append([]string{"mcp", "install", "--client", c.client}, ctxArgs...)
		title := a.t(c.key)
		p.items = append(p.items, xItem{label: title, cmd: commandLine(append([]string{"kubeseek"}, args...)), open: func() (*xPage, error) {
			return a.consolePage(title, args, nil), nil
		}})
	}
	return p
}

// checkCredential reads what the credential of the context says of itself
// (kubeseek-collector target: no request) for the first screen.
func (a *app) checkCredential(st *homeState, file, ctx, of string) {
	args := []string{"target"}
	if file != "" {
		args = append(args, "--kubeconfig", file)
	}
	if ctx != "" {
		args = append(args, "--context", ctx)
	}
	r := &toolRun{tool: collectorTool, args: args, line: func(string) bool { return true }}
	var t struct {
		Credential targetCred `json:"credential"`
	}
	if a.runTool(r) != nil || json.Unmarshal(r.out.Bytes(), &t) != nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.credOf == of {
		st.cred = t.Credential
	}
}
