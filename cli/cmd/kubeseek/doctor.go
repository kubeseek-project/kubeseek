package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// kubeseek doctor (ux-design 6, "환경 점검"): what this computer and the
// cluster give KubeSeek, line by line, each problem with what to do. The
// cluster is asked through kubeseek-collector check (GET only, as a scan
// reads), so it works where kubectl is missing; kubectl, where it is,
// adds its version skew and what KubeSeek installed.

func init() {
	for k, v := range doctorMessages {
		messages[k] = v
	}
}

var doctorMessages = map[string][2]string{
	"doctor_short": {"Check what this computer and the cluster give KubeSeek", "이 컴퓨터와 클러스터가 KubeSeek을 쓸 수 있는 상태인지 점검"},
	"doctor_long": {"Check the programs kubeseek runs, the kubeconfig context, its credential and when it expires,\n" +
		"whether the API server answers and which kinds a scan may read (one object each, GET only, as a scan reads),\n" +
		"and, with kubectl, its version and what KubeSeek installed in the cluster. Each problem comes with what to do.\n" +
		"Exit code 3 when a scan could not run as it is.",
		"kubeseek이 쓰는 프로그램, kubeconfig context와 자격 증명(만료일 포함), API 서버 응답, 스캔이 읽을 종류마다\n" +
			"읽을 수 있는지(종류마다 1개, 스캔처럼 GET만), kubectl이 있으면 그 버전과 클러스터에 설치된 KubeSeek을 점검합니다.\n" +
			"문제마다 할 일을 함께 보여 줍니다. 이대로는 스캔을 못 하면 종료 코드 3입니다."},
	"ex_doctor": {"  kubeseek doctor\n  kubeseek doctor --kubeconfig scanner.kubeconfig", "  kubeseek doctor\n  kubeseek doctor --kubeconfig scanner.kubeconfig"},

	"doc_title":    {"KubeSeek environment check", "KubeSeek 환경 점검"},
	"doc_programs": {"Programs", "프로그램"},
	"doc_cluster":  {"Cluster", "클러스터"},
	"doc_ok":       {"ok", "정상"},
	"doc_warn":     {"note", "주의"},
	"doc_fail":     {"problem", "문제"},
	"doc_sum":      {"%d problems, %d notes", "문제 %d개, 주의 %d개"},
	"doc_sum_ok":   {"Nothing to fix: a scan can run.", "고칠 것이 없습니다. 스캔할 수 있습니다."},

	"doc_missing":         {"not found", "없음"},
	"doc_need_engine":     {"not found: nothing can be scanned", "없음: 스캔할 수 없습니다"},
	"doc_need_collector":  {"not found: a cluster cannot be read", "없음: 클러스터를 읽을 수 없습니다"},
	"doc_need_recommend":  {"not found: scans make no action recommendations", "없음: 스캔이 조치 추천을 만들지 않습니다"},
	"doc_need_server":     {"not found: no dashboard on this computer (kubeseek serve)", "없음: 내 컴퓨터에서 대시보드를 띄우지 못합니다(kubeseek serve)"},
	"doc_need_kubectl":    {"not found: needed only to install, open the cluster's dashboard and copy results", "없음: 설치, 클러스터 대시보드, 결과 가져오기에만 필요합니다"},
	"doc_target":          {"Context", "context"},
	"doc_target_v":        {"%s (%s)", "%s (%s)"},
	"doc_kubeconfig_fail": {"the kubeconfig cannot be used: %s", "kubeconfig를 쓸 수 없습니다: %s"},
	"doc_cred":            {"Credential", "자격 증명"},
	"doc_api":             {"API server", "API 서버"},
	"doc_read":            {"Read access", "읽기 권한"},
	"doc_kubectl":         {"kubectl", "kubectl"},
	"doc_install":         {"Install", "설치 상태"},

	"cred_token":       {"token", "토큰"},
	"cred_token_file":  {"token file", "토큰 파일"},
	"cred_cert":        {"client certificate", "클라이언트 인증서"},
	"cred_exec":        {"exec plugin (it renews the credential itself)", "exec 플러그인(자격 증명을 스스로 갱신)"},
	"cred_none":        {"none", "없음"},
	"cred_sa":          {"service account %s", "서비스 계정 %s"},
	"cred_cn":          {"user %s", "사용자 %s"},
	"cred_expires":     {"expires %s (%s left)", "%s 만료 (%s 남음)"},
	"cred_expires_no":  {"no expiry it says", "만료일 표시 없음"},
	"cred_expired":     {"expired %s", "%s에 만료됨"},
	"cred_days":        {"%d days", "%d일"},
	"cred_hours":       {"%d hours", "%d시간"},
	"h_cred_reader":    {"Get a new kubeconfig (on the computer with the admin kubeconfig):\tkubeseek access", "새 kubeconfig 받기 (관리자 kubeconfig가 있는 컴퓨터에서):\tkubeseek access"},
	"h_cred_other":     {"Get a new credential for this context from whoever issued it.", "이 context의 자격 증명을 발급한 곳에서 새로 받으세요."},
	"h_cred_kubeadm":   {"A kubeadm admin certificate:\tkubeadm certs renew admin.conf", "kubeadm 관리자 인증서라면:\tkubeadm certs renew admin.conf"},
	"api_unauthorized": {"the credential was refused (expired, revoked or of another cluster)", "자격 증명이 거부됐습니다(만료, 폐기, 또는 다른 클러스터의 것)"},
	"api_unreachable":  {"not reached: %s", "닿지 않습니다: %s"},
	"api_failed":       {"could not be read: %s", "읽지 못했습니다: %s"},
	"h_api_cert":       {"The certificate does not name this address: give a name it holds\tkubeseek access --tls-server-name kubernetes", "인증서에 이 주소가 없습니다. 인증서에 든 이름을 적어 새로 받기:\tkubeseek access --tls-server-name kubernetes"},
	"h_api_reach":      {"Check the address, the tunnel or the firewall:\t%s", "주소, 터널, 방화벽을 확인하세요:\t%s"},
	"read_all":         {"all %d kinds a scan reads", "스캔이 읽는 %d종 모두"},
	"read_some":        {"%d of %d kinds; not allowed: %s", "%[2]d종 중 %[1]d종, 못 읽음: %[3]s"},
	"read_failed":      {"%d kinds could not be read: %s", "%d종을 읽지 못함: %s"},
	"read_secret_only": {"Secrets are not listed (optional: paths through Secrets stay undetermined)", "Secret 목록은 못 읽음(선택 사항: Secret을 거치는 경로는 판단 불가로 남음)"},
	"h_read_grant":     {"Ask an admin to install the read access:\tkubeseek install --agentless", "관리자에게 읽기 권한 설치 요청:\tkubeseek install --agentless"},
	"kubectl_skew":     {"%s, the server %s: more than one minor version apart (kubectl supports ±1)", "%s, 서버 %s: 마이너 버전이 1보다 많이 차이 납니다(kubectl은 ±1까지 지원)"},
	"kubectl_ok":       {"%s (server %s)", "%s (서버 %s)"},
	"install_none":     {"not installed", "없음"},
	"e_cred_expired":   {"the credential of the context has expired, a scan cannot sign in: %s", "context의 자격 증명이 만료돼 스캔이 접속할 수 없습니다: %s"},
	"w_cred_expiring":  {"the credential of the context expires soon: %s", "context의 자격 증명이 곧 만료됩니다: %s"},
	"h_doctor":         {"Find the cause:\t%s", "원인 찾기:\t%s"},
}

// doctor levels
const (
	docOK = iota
	docWarn
	docFail
)

// targetCred is what kubeseek-collector says of the credential of the
// context (never its value).
type targetCred struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
	Expires  string `json:"expires"`
}

// collectorCheck is kubeseek-collector check's report.
type collectorCheck struct {
	Context      string     `json:"context"`
	Server       string     `json:"server"`
	Credential   targetCred `json:"credential"`
	Version      string     `json:"version"`
	VersionError string     `json:"version_error"`
	Detail       string     `json:"detail"`
	Kinds        []struct {
		Group  string `json:"group"`
		Kind   string `json:"kind"`
		State  string `json:"state"`
		Reason string `json:"reason"`
	} `json:"kinds"`
}

// doctorLine is one line of the report, with what to do.
type doctorLine struct {
	level       int
	label, text string
	hints       [][2]string
}

func (a *app) doctorCmd() *cobra.Command {
	var kubeconfig, kctx string
	c := &cobra.Command{
		Use:     "doctor",
		Short:   a.t("doctor_short"),
		Long:    a.t("doctor_long"),
		Example: a.t("ex_doctor"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return a.doctor(kubeconfig, kctx)
		},
	}
	a.own(c.Flags(), basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(c.Flags(), basic, "context", "", "f_kubectl_context", &kctx)
	return c
}

func (a *app) doctor(kubeconfig, kctx string) error {
	w := a.stdout
	fmt.Fprintln(w, a.c(cBold, a.t("doc_title")))
	var all []doctorLine

	// the programs
	var progs []doctorLine
	have := map[string]bool{}
	for _, p := range []struct {
		tool, missing string
		level         int
	}{
		{engineTool, "doc_need_engine", docFail}, {collectorTool, "doc_need_collector", docFail},
		{recommendTool, "doc_need_recommend", docWarn}, {serverTool, "doc_need_server", docWarn},
		{kubectlTool, "doc_need_kubectl", docWarn},
	} {
		path, err := a.toolPath(p.tool)
		if err == nil && !exists(path) { // an environment variable naming no file
			err = os.ErrNotExist
		}
		if err != nil {
			exe := p.tool
			if runtime.GOOS == "windows" {
				exe += ".exe"
			}
			hints := [][2]string{a.hint("h_tool", exe, toolEnv[p.tool])}
			if p.tool == kubectlTool {
				hints = a.kubectlHints(runtime.GOOS, runtime.GOARCH)
			}
			progs = append(progs, doctorLine{level: p.level, label: p.tool, text: a.t(p.missing), hints: hints})
			continue
		}
		have[p.tool] = true
		progs = append(progs, doctorLine{level: docOK, label: p.tool, text: path})
	}
	a.doctorSection(w, a.t("doc_programs"), progs)
	all = append(all, progs...)

	// the cluster
	if have[collectorTool] {
		cl := a.doctorCluster(kubeconfig, kctx, have[kubectlTool])
		a.doctorSection(w, a.t("doc_cluster"), cl)
		all = append(all, cl...)
	}

	fails, warns := 0, 0
	for _, l := range all {
		switch l.level {
		case docFail:
			fails++
		case docWarn:
			warns++
		}
	}
	fmt.Fprintln(w)
	if fails+warns == 0 {
		fmt.Fprintln(w, a.c(cGreen, a.t("doc_sum_ok")))
	} else {
		fmt.Fprintln(w, a.tf("doc_sum", fails, warns))
	}
	if fails > 0 {
		return &exitError{code: exitRuntime}
	}
	return nil
}

func (a *app) doctorSection(w io.Writer, title string, lines []doctorLine) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, a.c(cBold, title))
	t := &table{}
	var after [][][2]string
	for _, l := range lines {
		// the mark in color, the word as it is (and without colors, the mark still says it)
		mark := map[int]string{docOK: a.c(cGreen, "✓") + " " + a.t("doc_ok"), docWarn: a.c(cYellow, "▲") + " " + a.t("doc_warn"),
			docFail: a.c(cRed, "!") + " " + a.t("doc_fail")}[l.level]
		t.add(mark, l.label, l.text)
		after = append(after, l.hints)
	}
	for i, s := range t.lines() {
		fmt.Fprintln(w, "  "+s)
		if len(after[i]) > 0 {
			h := &table{}
			for _, x := range after[i] {
				h.add("→ "+x[0], a.c(cCyan, x[1]))
			}
			h.print(w, "        ")
		}
	}
}

// doctorCluster asks kubeseek-collector check, then kubectl when there.
func (a *app) doctorCluster(kubeconfig, kctx string, kubectl bool) []doctorLine {
	args := []string{"check"}
	if kubeconfig != "" {
		args = append(args, "--kubeconfig", kubeconfig)
	}
	if kctx != "" {
		args = append(args, "--context", kctx)
	}
	r := &toolRun{tool: collectorTool, args: args}
	if err := a.runTool(r); err != nil {
		if look := a.missingKubeconfig(kubeconfig); len(look) > 0 {
			return []doctorLine{{level: docFail, label: a.t("doc_target"), text: a.tf("e_no_kubeconfig", strings.Join(look, ", ")), hints: a.kcHints()}}
		}
		return []doctorLine{{level: docFail, label: a.t("doc_target"), text: a.tf("doc_kubeconfig_fail", firstLine(err.Error())), hints: [][2]string{a.hint("h_context")}}}
	}
	var ck collectorCheck
	if err := json.Unmarshal(r.out.Bytes(), &ck); err != nil {
		return []doctorLine{{level: docFail, label: a.t("doc_target"), text: a.tf("doc_kubeconfig_fail", err)}}
	}
	lines := []doctorLine{{level: docOK, label: a.t("doc_target"), text: a.tf("doc_target_v", ck.Context, ck.Server)}}
	lines = append(lines, a.credentialLine(ck.Credential))

	// the API server
	api := doctorLine{level: docOK, label: a.t("doc_api"), text: ck.Version}
	switch ck.VersionError {
	case "":
	case "unauthorized":
		api.level, api.text = docFail, a.t("api_unauthorized")
		api.hints = a.renewHints(ck.Credential)
	case "request_failed", "timeout":
		api.level, api.text = docFail, a.tf("api_unreachable", firstNonEmpty(ck.Detail, ck.VersionError))
		if strings.Contains(ck.Detail, "x509") || strings.Contains(ck.Detail, "certificate") {
			api.hints = append(api.hints, a.hint("h_api_cert"))
		} else {
			api.hints = append(api.hints, a.hint("h_api_reach", ck.Server))
		}
	default:
		api.level, api.text = docWarn, a.tf("api_failed", ck.VersionError)
	}
	lines = append(lines, api)

	// the kinds a scan reads
	if len(ck.Kinds) > 0 {
		var denied, failed []string
		served := 0
		for _, k := range ck.Kinds {
			switch k.State {
			case "not_served":
				continue
			case "forbidden":
				denied = append(denied, k.Kind)
			case "failed":
				failed = append(failed, k.Kind+" ("+k.Reason+")")
			}
			served++
		}
		rd := doctorLine{level: docOK, label: a.t("doc_read"), text: a.tf("read_all", served)}
		switch {
		case len(denied) == 1 && denied[0] == "Secret":
			rd.level, rd.text = docWarn, a.t("read_secret_only")
		case len(denied) > 0:
			rd.level, rd.text = docWarn, a.tf("read_some", served-len(denied)-len(failed), served, strings.Join(denied, ", "))
			rd.hints = append(rd.hints, a.hint("h_read_grant"))
		}
		lines = append(lines, rd)
		if len(failed) > 0 {
			lines = append(lines, doctorLine{level: docWarn, label: a.t("doc_read"), text: a.tf("read_failed", len(failed), strings.Join(failed, ", "))})
		}
	}

	// kubectl: its version against the server's, and what is installed
	if kubectl {
		if l, ok := a.kubectlLine(kubeconfig, ck.Version); ok {
			lines = append(lines, l)
		}
		if ck.VersionError == "" {
			lines = append(lines, a.installLine(kubeconfig, kctx))
		}
	}
	return lines
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// credentialLine says what the credential is and how long it has.
func (a *app) credentialLine(c targetCred) doctorLine {
	l := doctorLine{level: docOK, label: a.t("doc_cred")}
	kind, ok := map[string]string{"token": "cred_token", "token-file": "cred_token_file", "client-certificate": "cred_cert",
		"exec": "cred_exec"}[c.Kind]
	if !ok {
		kind = "cred_none"
	}
	parts := []string{a.t(kind)}
	if c.Identity != "" {
		key := "cred_cn"
		if strings.Contains(c.Identity, "/") {
			key = "cred_sa"
		}
		parts = append(parts, a.tf(key, c.Identity))
	}
	level, text := a.expiry(c)
	if text != "" {
		parts = append(parts, text)
	}
	l.level, l.text = level, strings.Join(parts, ", ")
	if level != docOK {
		l.hints = a.renewHints(c)
	}
	return l
}

// credWarnBefore is how long before its expiry a credential is warned of.
const credWarnBefore = 7 * 24 * time.Hour

// expiry is how long the credential has: docFail expired, docWarn within
// credWarnBefore; "" when it does not say.
func (a *app) expiry(c targetCred) (int, string) {
	if c.Kind == "exec" || c.Kind == "" || c.Kind == "none" {
		return docOK, ""
	}
	t, err := time.Parse(time.RFC3339, c.Expires)
	if err != nil {
		return docOK, a.t("cred_expires_no")
	}
	day := t.Local().Format("2006-01-02")
	left := t.Sub(a.now())
	switch {
	case left <= 0:
		return docFail, a.tf("cred_expired", day)
	case left < 48*time.Hour:
		return docWarn, a.tf("cred_expires", day, a.tf("cred_hours", int(left.Hours())))
	case left < credWarnBefore:
		return docWarn, a.tf("cred_expires", day, a.tf("cred_days", daysOf(left)))
	}
	return docOK, a.tf("cred_expires", day, a.tf("cred_days", daysOf(left)))
}

// daysOf is d in whole days, rounded.
func daysOf(d time.Duration) int { return int((d + 12*time.Hour) / (24 * time.Hour)) }

// renewHints say where a new credential comes from.
func (a *app) renewHints(c targetCred) [][2]string {
	switch {
	case c.Identity == installNamespace+"/"+readerSA:
		return [][2]string{a.hint("h_cred_reader")}
	case c.Kind == "client-certificate":
		return [][2]string{a.hint("h_cred_other"), a.hint("h_cred_kubeadm")}
	}
	return [][2]string{a.hint("h_cred_other")}
}

// kubectlLine compares kubectl's version with the server's.
func (a *app) kubectlLine(kubeconfig, server string) (doctorLine, bool) {
	k, err := a.newKube(kubeconfig, "")
	if err != nil {
		return doctorLine{}, false
	}
	out, err := k.out("version", "--client", "-o", "json")
	if err != nil {
		return doctorLine{}, false
	}
	var v struct {
		Client struct {
			GitVersion string `json:"gitVersion"`
		} `json:"clientVersion"`
	}
	if json.Unmarshal([]byte(out), &v) != nil || v.Client.GitVersion == "" {
		return doctorLine{}, false
	}
	l := doctorLine{level: docOK, label: a.t("doc_kubectl"), text: v.Client.GitVersion}
	cm, sm := minorOf(v.Client.GitVersion), minorOf(server)
	if cm >= 0 && sm >= 0 {
		l.text = a.tf("kubectl_ok", v.Client.GitVersion, server)
		if cm-sm > 1 || sm-cm > 1 {
			l.level, l.text = docWarn, a.tf("kubectl_skew", v.Client.GitVersion, server)
			l.hints = a.kubectlHints(runtime.GOOS, runtime.GOARCH)
		}
	}
	return l, true
}

// minorOf is the minor version of v1.31.2 (-1 unknown).
func minorOf(v string) int {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) < 2 || parts[0] != "1" {
		return -1
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil {
		return -1
	}
	return n
}

// installLine says what KubeSeek installed in the cluster.
func (a *app) installLine(kubeconfig, kctx string) doctorLine {
	l := doctorLine{level: docOK, label: a.t("doc_install")}
	scan, dash, access, msg := a.installedParts(kubeconfig, kctx)
	var parts []string
	for _, p := range []struct {
		on  bool
		key string
	}{{scan, "home_inst_scan"}, {dash, "home_inst_dash"}, {access, "home_inst_access"}} {
		if p.on {
			parts = append(parts, a.t(p.key))
		}
	}
	switch {
	case msg != "":
		l.level, l.text = docWarn, a.tf("home_inst_failed", msg)
	case len(parts) == 0:
		l.text = a.t("install_none")
	default:
		l.text = strings.Join(parts, " · ")
	}
	return l
}

// installedParts asks the cluster (kubectl, a time limit) what of KubeSeek
// is in it: the scheduled scan's CronJob, the dashboard's Deployment and
// the service account of the read access for other computers (namespaced
// like the others, so the check needs no right more). msg: why it could
// not be asked.
func (a *app) installedParts(kubeconfig, kctx string) (scan, dash, access bool, msg string) {
	k, err := a.newKube(kubeconfig, kctx)
	if err != nil {
		return false, false, false, firstLine(err.Error())
	}
	cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.path, append(append([]string{}, k.global...), "-n", installNamespace, "get",
		"cronjob/"+scanCronJob, "deployment/"+dashboardDeployment, "serviceaccount/"+readerSA, "--ignore-not-found", "-o", "name", "--request-timeout=10s")...)
	cmd.Env = append(os.Environ(), a.toolEnv...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err = cmd.Run(); err != nil {
		if msg = firstLine(errb.String()); msg == "" {
			msg = err.Error()
		}
	}
	for _, l := range strings.Fields(out.String()) {
		switch {
		case strings.HasPrefix(l, "cronjob"):
			scan = true
		case strings.HasPrefix(l, "deployment"):
			dash = true
		case l == "serviceaccount/"+readerSA:
			access = true
		}
	}
	return scan, dash, access, msg
}
