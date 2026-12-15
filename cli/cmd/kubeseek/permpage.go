package main

import (
	"encoding/json"
	"strings"
	"sync"
)

// The page of a kubeconfig that only reads (a kubeconfig for scans that
// kubeseek access gave another computer): what it may do, when it ends,
// where a new one comes from. It changes nothing in the cluster, so the
// first screen shows it in place of install and settings (ux-design 11.5,
// the scanner's side).

func init() {
	for k, v := range permMessages {
		messages[k] = v
	}
}

var permMessages = map[string][2]string{
	"home_perm":       {"Permissions of this kubeconfig", "스캔 권한 보기"},
	"home_d_perm":     {"Read only: what it may read, when it ends, where a new one comes from", "이 kubeconfig로 읽을 수 있는 것, 만료일, 새로 받는 방법"},
	"perm_where":      {"%s · opened with a kubeconfig for scans", "%s · 스캔용 kubeconfig"},
	"perm_ro":         {"This kubeconfig only reads: it cannot install KubeSeek or change its settings.", "이 kubeconfig는 읽기 전용이라 설치나 설정을 바꿀 수 없습니다."},
	"perm_ro_admin":   {"To change them, open kubeseek on a computer with an admin kubeconfig.", "바꾸려면 관리자 kubeconfig가 있는 컴퓨터에서 kubeseek을 실행하세요."},
	"perm_g":          {"What it may do", "스캔 권한"},
	"perm_account":    {"Account", "계정"},
	"perm_kind_token": {"service account token", "서비스 계정 토큰"},
	"perm_expires":    {"Expires", "만료"},
	"perm_no_expiry":  {"not given in the kubeconfig", "kubeconfig에 적혀 있지 않음"},
	"perm_secrets":    {"Secret list", "Secret 목록"},
	"perm_secrets_ok": {"can read", "읽을 수 있음"},
	"perm_secrets_no": {"cannot read: paths through Secrets are undetermined", "읽을 수 없음 · Secret을 거치는 경로는 판단 불가"},
	"perm_checking":   {"checking...", "확인 중..."},
	"perm_unknown":    {"could not check: see the permission check", "확인하지 못함 · 권한 점검에서 확인하세요"},
	"perm_renew":      {"How to get a new kubeconfig", "새 kubeconfig 받는 방법"},
	"perm_doctor":     {"Check the permissions (kubeseek doctor)", "권한 점검 (kubeseek doctor)"},
	"perm_renew_text": {"On the computer with the admin kubeconfig, run:\n  kubeseek access\nIt writes a new kubeconfig file (the token's expiry is asked). Move the file to this computer, then choose it here in Change the cluster, or point KUBECONFIG at it.\n\nThe old file keeps working until its token expires.",
		"관리자 kubeconfig가 있는 컴퓨터에서 다음 명령을 실행합니다.\n  kubeseek access\n새 kubeconfig 파일이 만들어집니다(토큰 만료 기한은 실행할 때 묻습니다). 그 파일을 이 컴퓨터로 옮긴 뒤 \"클러스터 바꾸기\"에서 고르거나, KUBECONFIG 환경 변수에 지정하세요.\n\n기존 파일은 토큰이 만료될 때까지 계속 쓸 수 있습니다."},
}

// permPage is the permissions of a kubeconfig that only reads.
func (a *app) permPage(st *homeState) *xPage {
	c := a.c
	st.mu.Lock()
	cred, ctxArgs := st.cred, st.ctxArgs()
	where := st.current()
	if s := st.kc.server(where); s != "" {
		where += " (" + s + ")"
	}
	st.mu.Unlock()
	p := &xPage{title: a.t("home_perm") + "  " + c(cDim, a.tf("perm_where", where)), head: []string{
		c(cYellow, "▲") + " " + a.t("perm_ro"),
		"  " + a.t("perm_ro_admin"),
	}}
	account := cred.Identity
	if cred.Kind == "token" && account != "" {
		account += "  " + c(cDim, "("+a.t("perm_kind_token")+")")
	}
	level, exp := a.expiry(cred)
	switch {
	case exp == "":
		exp = c(cDim, a.t("perm_no_expiry"))
	case level == docFail:
		exp = c(cRed, "!") + " " + exp
	case level == docWarn:
		exp = c(cYellow, "▲") + " " + exp
	}
	// whether it lists Secrets: kubeseek-collector check (GETs only, the
	// Secret metadata), asked apart from the keys
	var mu sync.Mutex
	secrets := ""
	p.load = func() {
		args := append([]string{"check"}, ctxArgs...)
		r := &toolRun{tool: collectorTool, args: args, line: func(string) bool { return true }}
		state := "unknown"
		var ck collectorCheck
		if a.runTool(r) == nil && json.Unmarshal(r.out.Bytes(), &ck) == nil {
			for _, k := range ck.Kinds {
				if k.Group == "" && k.Kind == "Secret" {
					state = k.State
				}
			}
		}
		mu.Lock()
		secrets = state
		mu.Unlock()
	}
	doctor := append([]string{"doctor"}, ctxArgs...)
	rows := func() []xItem {
		mu.Lock()
		state := secrets
		mu.Unlock()
		sec := c(cDim, a.t("perm_checking"))
		switch state {
		case "":
		case "readable":
			sec = c(cGreen, "✓") + " " + a.t("perm_secrets_ok")
		case "forbidden":
			sec = c(cYellow, "▲") + " " + a.t("perm_secrets_no")
		default:
			sec = c(cYellow, "?") + " " + a.t("perm_unknown")
		}
		t := &table{}
		if account != "" {
			t.add(a.t("perm_account"), account)
		}
		t.add(a.t("perm_expires"), exp)
		t.add(a.t("perm_secrets"), sec)
		items := []xItem{groupItem(c(cBold, a.t("perm_g")))}
		for _, l := range t.lines() {
			items = append(items, noteItem(l))
		}
		return append(items, noteItem(""),
			xItem{label: a.t("perm_renew"), open: func() (*xPage, error) {
				text := strings.Split(a.t("perm_renew_text"), "\n")
				for i, l := range text {
					if strings.HasPrefix(l, "  kubeseek ") {
						text[i] = "  " + c(cCyan, strings.TrimSpace(l))
					}
				}
				return &xPage{title: a.t("perm_renew"), text: text}, nil
			}},
			xItem{label: a.t("perm_doctor"), cmd: commandLine(append([]string{"kubeseek"}, doctor...)), open: func() (*xPage, error) {
				return a.consolePage(a.t("perm_doctor"), doctor, nil), nil
			}})
	}
	p.items = rows()
	p.refresh = func() *xPage { p.items = rows(); return p }
	return p
}
