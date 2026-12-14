package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// The kubeconfig a scan from another computer uses (install-design.md,
// "원격 접속 kubeconfig"): an expiring token of the reader service account,
// asked of the API server through kubectl create token (TokenRequest, so no
// token is stored in the cluster), with the API server address and CA of
// the admin's context. install --agentless writes the first one; kubeseek
// access writes a new one without installing again.

func init() {
	for k, v := range accessMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{"f_access_server": "URL", "f_access_tls_name": "NAME", "f_access_duration": "DURATION", "f_access_output": "FILE"} {
		ownArgs[k] = v
	}
}

var accessMessages = map[string][2]string{
	"access_short": {"Write a kubeconfig with a new read-only token for scans from another computer", "다른 컴퓨터에서 검사할 읽기 전용 토큰을 새로 받아 kubeconfig 파일로 쓰기"},
	"access_long": {"Ask the cluster for a new expiring token of the kubeseek-reader service account (made by kubeseek install --agentless)\n" +
		"and write it, with the API server address and CA of the current context, into a kubeconfig file for\n" +
		"kubeseek scan --kubeconfig FILE on another computer. Nothing is installed again; kubectl does the request.\n" +
		"At a terminal it asks the address the scanning computer reaches the API server at, the token's lifetime\n" +
		"and the file; the flags answer them. Tokens already given cannot be taken back one by one:\n" +
		"kubeseek uninstall --agentless ends them all.",
		"kubeseek install --agentless가 만든 서비스 계정 kubeseek-reader의 만료 있는 토큰을 새로 받아, 지금 context의\n" +
			"API 서버 주소·CA와 함께 kubeconfig 파일로 씁니다. 다른 컴퓨터에서 kubeseek scan --kubeconfig FILE로 씁니다.\n" +
			"다시 설치하지 않으며 요청은 kubectl이 합니다. 터미널에서는 검사할 컴퓨터가 API 서버에 닿는 주소, 토큰\n" +
			"유효기간, 파일 위치를 묻고, 플래그로 주면 묻지 않습니다. 이미 준 토큰은 하나씩 취소할 수 없습니다.\n" +
			"모두 끊으려면 kubeseek uninstall --agentless를 실행합니다."},
	"ex_access": {"  # Asked at a terminal\n  kubeseek access\n\n  # Through an SSH tunnel, one week, without questions\n  kubeseek access --server https://127.0.0.1:16443 --token-duration 7d --output scanner.kubeconfig",
		"  # 터미널에서 물어보며\n  kubeseek access\n\n  # SSH 터널 주소로, 일주일짜리, 묻지 않고\n  kubeseek access --server https://127.0.0.1:16443 --token-duration 7d --output scanner.kubeconfig"},
	"f_access_server":   {"the API server address the scanning computer reaches (default: the current context's)", "검사할 컴퓨터가 API 서버에 닿는 주소(기본: 지금 context의 주소)"},
	"f_access_tls_name": {"the name in the API server certificate to check it by, when --server is another address (default: the current context's host)", "--server가 다른 주소일 때 API 서버 인증서를 확인할 이름(기본: 지금 context의 호스트)"},
	"f_access_duration": {"the token's lifetime, e.g. 30d, 12h (default 30d; the API server may shorten it)", "토큰 유효기간(예: 30d, 12h; 기본 30d, API 서버가 줄일 수 있음)"},
	"f_access_output":   {"the kubeconfig file to write (default ./kubeseek-reader-CONTEXT.kubeconfig)", "쓸 kubeconfig 파일(기본 ./kubeseek-reader-CONTEXT.kubeconfig)"},

	"q_access_server":          {"Address the scanning computer reaches the API server at", "검사할 컴퓨터에서 API 서버에 닿는 주소"},
	"q_access_server_ex":       {"(e.g. https://10.0.0.1:6443, an SSH tunnel https://127.0.0.1:16443)", "(예: https://10.0.0.1:6443, SSH 터널이면 https://127.0.0.1:16443)"},
	"access_tls_why":           {"Another address may be missing from the API server certificate, so the certificate is checked by a name it holds (- for none).", "주소가 바뀌면 API 서버 인증서에 그 주소가 없을 수 있어, 인증서에 든 이름으로 확인합니다(없으면 -)."},
	"q_access_tls_name":        {"Name in the API server certificate", "API 서버 인증서에 든 이름"},
	"q_access_duration":        {"Token lifetime", "토큰 유효기간"},
	"q_access_output":          {"kubeconfig file to write", "kubeconfig를 쓸 곳"},
	"q_access_overwrite":       {"%s exists. Replace it?", "%s 파일이 있습니다. 바꿔 쓸까요?"},
	"e_access_server":          {"%q is not an https:// address with a host", "%q는 호스트가 있는 https:// 주소가 아닙니다"},
	"e_access_loopback":        {"the current context's API server is %s, which another computer does not reach: give the address it does with --server", "지금 context의 API 서버가 %s라 다른 컴퓨터에서는 닿지 않습니다. 닿는 주소를 --server로 주세요"},
	"e_access_duration":        {"%q is not a lifetime of 10m or more (e.g. 30d, 12h, 90m)", "%q는 10m 이상의 기간이 아닙니다(예: 30d, 12h, 90m)"},
	"e_access_exists":          {"%s exists: give another --output or remove it", "%s 파일이 이미 있습니다. 다른 --output을 주거나 지우세요"},
	"e_access_insecure":        {"the current context skips the API server certificate check (insecure-skip-tls-verify): no token is written for it", "지금 context가 API 서버 인증서를 확인하지 않습니다(insecure-skip-tls-verify). 이런 연결에는 토큰을 쓰지 않습니다"},
	"e_access_context":         {"cannot read the current context: %v", "지금 context를 읽지 못했습니다: %v"},
	"e_access_no_reader":       {"the service account %s/%s is not there: install the agentless access first", "서비스 계정 %s/%s이 없습니다. 먼저 에이전트리스 권한을 설치하세요"},
	"e_access_token":           {"the token was not issued: %v", "토큰을 받지 못했습니다: %v"},
	"e_access_write":           {"cannot write %s: %v", "%s 파일을 쓰지 못했습니다: %v"},
	"h_access_install":         {"Install:\tkubeseek install --agentless", "설치:\tkubeseek install --agentless"},
	"h_access_again":           {"A new token:\tkubeseek access", "토큰 다시 받기:\tkubeseek access"},
	"e_access_needs_agentless": {"%s goes with --agentless only", "%s는 --agentless와 함께만 씁니다"},
	"h_access_server":          {"Address:\t--server https://ADDRESS:6443", "주소:\t--server https://주소:6443"},

	"inst_access":        {"kubeconfig for scans: %s (token %s, server %s)", "검사용 kubeconfig: %s (토큰 %s, 서버 %s)"},
	"inst_access_tls":    {"  checked by the certificate name %s", "  인증서 이름 %s로 확인"},
	"access_target":      {"Cluster: %s", "클러스터: %s"},
	"access_written":     {"Wrote %s: a read-only token until %s.", "%s 파일을 썼습니다. 읽기 전용 토큰이며 %s까지 쓸 수 있습니다."},
	"access_shortened":   {"The API server gave %s instead of the %s asked (its --service-account-max-token-expiration).", "요청한 %s 대신 API 서버가 %s를 줬습니다(서버의 --service-account-max-token-expiration)."},
	"access_private":     {"Only you can read this file. It is the key to read the cluster: move it to the scanning computer only, not by chat or mail.", "이 파일은 나만 읽을 수 있게 해 두었습니다. 클러스터를 읽는 열쇠이니 검사할 컴퓨터로만 옮기고, 메신저나 메일로 돌리지 마세요."},
	"access_not_private": {"Others on this computer may read this file (%v). Restrict it yourself:", "이 컴퓨터의 다른 사용자도 이 파일을 읽을 수 있습니다(%v). 직접 막으세요:"},
	"access_next":        {"On the scanning computer:", "검사할 컴퓨터에서:"},
	"next_access_scan":   {"Scan:", "검사:"},
	"next_access_renew":  {"A new token:", "새 토큰 받기:"},
	"next_access_remove": {"End all tokens:", "토큰 모두 끊기:"},
	"access_cancelled":   {"Cancelled: no token was issued.", "취소했습니다. 토큰을 받지 않았습니다."},
}

const (
	annAccessServer  = "kubeseek/access-server"          // the address of the last kubeconfig, for kubeseek access
	annAccessTLSName = "kubeseek/access-tls-server-name" // and its certificate name
	defaultDuration  = "30d"
)

// accessFlags are the answers given as flags (install --agentless and
// access); a flag not given is asked at a terminal, else its default.
type accessFlags struct {
	server, tlsName, duration, output string
	set                               map[string]bool // which were given
}

func (f *accessFlags) bind(a *app, c *cobra.Command) {
	fs := c.Flags()
	a.own(fs, advanced, "server", "", "f_access_server", &f.server)
	a.own(fs, advanced, "tls-server-name", "", "f_access_tls_name", &f.tlsName)
	a.own(fs, advanced, "token-duration", "", "f_access_duration", &f.duration)
	a.own(fs, advanced, "output", "", "f_access_output", &f.output)
}

func (f *accessFlags) read(c *cobra.Command) {
	f.set = map[string]bool{}
	for _, n := range []string{"server", "tls-server-name", "token-duration", "output"} {
		f.set[n] = c.Flags().Changed(n)
	}
}

// any is the first access flag given ("" none), for the errors of flags
// that need --agentless.
func (f *accessFlags) any() string {
	for _, n := range []string{"server", "tls-server-name", "token-duration", "output"} {
		if f.set[n] {
			return "--" + n
		}
	}
	return ""
}

// adminContext is the context kubectl uses, as the new kubeconfig needs it.
type adminContext struct {
	name     string
	server   string
	ca       []byte // PEM; nil: the system's roots
	tlsName  string
	insecure bool
	eks      bool // signs in with aws eks get-token (the access entry way)
}

// adminContext reads the context with kubectl config view --raw --minify
// --flatten (certificate files come as data).
func (k *kube) adminContext() (*adminContext, error) {
	out, err := k.out("config", "view", "--raw", "--minify", "--flatten", "-o", "json")
	if err != nil {
		return nil, withHints(runtimeErr(errors.New(k.a.tf("e_access_context", err))), k.a.hint("h_context"))
	}
	var v struct {
		Current  string `json:"current-context"`
		Contexts []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster string `json:"cluster"`
				User    string `json:"user"`
			} `json:"context"`
		} `json:"contexts"`
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server   string `json:"server"`
				CAData   string `json:"certificate-authority-data"`
				TLSName  string `json:"tls-server-name"`
				Insecure bool   `json:"insecure-skip-tls-verify"`
			} `json:"cluster"`
		} `json:"clusters"`
		Users []struct {
			Name string `json:"name"`
			User struct {
				Exec *struct {
					Command string   `json:"command"`
					Args    []string `json:"args"`
				} `json:"exec"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, runtimeErr(errors.New(k.a.tf("e_access_context", err)))
	}
	name := k.contextFlag()
	if name == "" {
		name = v.Current
	}
	c := &adminContext{name: name}
	var cluster, user string
	for _, x := range v.Contexts {
		if x.Name == name {
			cluster, user = x.Context.Cluster, x.Context.User
		}
	}
	found := false
	for _, x := range v.Clusters {
		if x.Name != cluster {
			continue
		}
		found = true
		c.server, c.tlsName, c.insecure = x.Cluster.Server, x.Cluster.TLSName, x.Cluster.Insecure
		if x.Cluster.CAData != "" {
			if c.ca, err = base64.StdEncoding.DecodeString(x.Cluster.CAData); err != nil {
				return nil, runtimeErr(errors.New(k.a.tf("e_access_context", err)))
			}
		}
	}
	if !found || c.server == "" {
		return nil, withHints(runtimeErr(errors.New(k.a.tf("e_access_context", "no server"))), k.a.hint("h_context"))
	}
	for _, x := range v.Users {
		if x.Name == user && x.User.Exec != nil {
			c.eks = eksExec(x.User.Exec.Command, x.User.Exec.Args)
		}
	}
	return c, nil
}

// contextFlag is the --context given ("" the kubeconfig's current one).
func (k *kube) contextFlag() string {
	for i := 0; i+1 < len(k.global); i++ {
		if k.global[i] == "--context" {
			return k.global[i+1]
		}
	}
	return ""
}

// eksExec: the exec plugin signs in to EKS with IAM (aws eks get-token or
// aws-iam-authenticator), where the group and an access entry are the way.
func eksExec(command string, args []string) bool {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(command, `\`, "/")), ".exe"))
	switch base {
	case "aws-iam-authenticator":
		return true
	case "aws":
		return strings.Contains(strings.Join(args, " "), "get-token")
	}
	return false
}

// accessPlan is the kubeconfig to write.
type accessPlan struct {
	context  string // the admin's, for the file and context names
	server   string
	tlsName  string
	ca       []byte
	duration time.Duration
	asked    string // the lifetime as given (30d)
	output   string
}

func hostOf(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validServer(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.User == nil
}

var reDays = regexp.MustCompile(`^([0-9]+)d$`)

// parseLifetime reads 30d, 12h, 90m (Go durations and days), 10m or more.
func parseLifetime(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	var d time.Duration
	if m := reDays.FindStringSubmatch(s); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil || n > 3650 {
			return 0, false
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, false
		}
	}
	return d, d >= 10*time.Minute
}

var reFileName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func defaultAccessFile(context string) string {
	name := strings.Trim(reFileName.ReplaceAllString(context, "-"), "-.")
	if name == "" {
		name = "cluster"
	}
	return "kubeseek-reader-" + name + ".kubeconfig"
}

// planAccess answers the questions: flags first, then at a terminal (p not
// nil) asked, else the defaults. prev holds the address and certificate
// name of the last kubeconfig (kubeseek access), "" none. ok is false when
// the questions were stopped.
func (a *app) planAccess(p *prompter, src *adminContext, f *accessFlags, prev [2]string) (*accessPlan, bool, error) {
	if src.insecure {
		return nil, false, runtimeErr(errors.New(a.t("e_access_insecure")))
	}
	pl := &accessPlan{context: src.name, ca: src.ca}
	// the address
	def := src.server
	if prev[0] != "" {
		def = prev[0]
	}
	if loopbackHost(hostOf(def)) && prev[0] == "" {
		def = ""
	}
	switch {
	case f.set["server"]:
		if !validServer(f.server) {
			return nil, false, usageErr(errors.New(a.tf("e_access_server", f.server)))
		}
		pl.server = f.server
	case p != nil:
		fmt.Fprintln(a.stderr, a.e(cDim, a.t("q_access_server_ex")))
		for {
			q := a.t("q_access_server")
			if def != "" {
				q += " [" + def + "]"
			}
			v, ok := p.line(q+":", def)
			if !ok {
				return nil, false, nil
			}
			if validServer(v) {
				pl.server = v
				break
			}
			if v != "" {
				fmt.Fprintln(a.stderr, a.e(cYellow, a.tf("e_access_server", v)))
			}
		}
	case def == "":
		return nil, false, withHints(usageErr(errors.New(a.tf("e_access_loopback", src.server))), a.hint("h_access_server"))
	default:
		pl.server = def
	}
	pl.server = strings.TrimSuffix(pl.server, "/")
	// the certificate name: only when the address is not the admin's
	pl.tlsName = src.tlsName
	if hostOf(pl.server) != hostOf(src.server) {
		tdef := src.tlsName
		if tdef == "" {
			tdef = hostOf(src.server)
		}
		if prev[0] == pl.server {
			tdef = prev[1]
		}
		switch {
		case f.set["tls-server-name"]:
			pl.tlsName = f.tlsName
		case p != nil:
			fmt.Fprintln(a.stderr, a.e(cDim, a.t("access_tls_why")))
			q := a.t("q_access_tls_name")
			if tdef != "" {
				q += " [" + tdef + "]"
			}
			v, ok := p.line(q+":", tdef)
			if !ok {
				return nil, false, nil
			}
			pl.tlsName = v
		default:
			pl.tlsName = tdef
		}
		if pl.tlsName == "-" {
			pl.tlsName = ""
		}
	} else if f.set["tls-server-name"] {
		pl.tlsName = f.tlsName
	}
	// the lifetime
	switch {
	case f.set["token-duration"]:
		d, ok := parseLifetime(f.duration)
		if !ok {
			return nil, false, usageErr(errors.New(a.tf("e_access_duration", f.duration)))
		}
		pl.duration, pl.asked = d, f.duration
	case p != nil:
		for {
			v, ok := p.line(a.t("q_access_duration")+" ["+defaultDuration+"]:", defaultDuration)
			if !ok {
				return nil, false, nil
			}
			if d, ok := parseLifetime(v); ok {
				pl.duration, pl.asked = d, v
				break
			}
			fmt.Fprintln(a.stderr, a.e(cYellow, a.tf("e_access_duration", v)))
		}
	default:
		pl.duration, _ = parseLifetime(defaultDuration)
		pl.asked = defaultDuration
	}
	// the file
	fdef := defaultAccessFile(src.name)
	switch {
	case f.set["output"]:
		pl.output = f.output
		if exists(a.path(pl.output)) {
			return nil, false, usageErr(errors.New(a.tf("e_access_exists", pl.output)))
		}
	case p != nil:
		for {
			v, ok := p.line(a.t("q_access_output")+" ["+fdef+"]:", fdef)
			if !ok {
				return nil, false, nil
			}
			if !exists(a.path(v)) || p.yes(a.tf("q_access_overwrite", v), false) {
				pl.output = v
				break
			}
		}
	default:
		pl.output = fdef
		if exists(a.path(pl.output)) {
			return nil, false, usageErr(errors.New(a.tf("e_access_exists", pl.output)))
		}
	}
	return pl, true, nil
}

// planLines are the plan's lines in install's plan.
func (a *app) planLines(pl *accessPlan) []string {
	out := []string{a.tf("inst_access", pl.output, pl.asked, pl.server)}
	if pl.tlsName != "" && pl.tlsName != hostOf(pl.server) {
		out = append(out, a.tf("inst_access_tls", pl.tlsName))
	}
	return out
}

// issueAccess asks for the token and writes the kubeconfig, then keeps the
// address on the service account for the next kubeseek access.
func (a *app) issueAccess(k *kube, pl *accessPlan) error {
	secs := int64(pl.duration / time.Second)
	out, err := k.out("-n", installNamespace, "create", "token", readerSA, fmt.Sprintf("--duration=%ds", secs), "-o", "json")
	if err != nil {
		return runtimeErr(errors.New(a.tf("e_access_token", err)))
	}
	var tr struct {
		Status struct {
			Token string    `json:"token"`
			Exp   time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &tr); err != nil || tr.Status.Token == "" {
		if err == nil {
			err = errors.New("no token")
		}
		return runtimeErr(errors.New(a.tf("e_access_token", err)))
	}
	private, perr := writePrivate(a.path(pl.output), []byte(accessKubeconfig(pl, tr.Status.Token)))
	if perr != nil && !private && !exists(a.path(pl.output)) {
		return runtimeErr(errors.New(a.tf("e_access_write", pl.output, perr)))
	}
	// the next kubeseek access offers the same address; a failure here
	// only loses that default
	k.out("-n", installNamespace, "annotate", "serviceaccount", readerSA, "--overwrite",
		annAccessServer+"="+pl.server, annAccessTLSName+"="+pl.tlsName)

	until := tr.Status.Exp.Local().Format("2006-01-02 15:04 MST")
	fmt.Fprintln(a.stdout, a.c(cGreen, a.tf("access_written", pl.output, until)))
	if !tr.Status.Exp.IsZero() {
		if got := time.Until(tr.Status.Exp); got < pl.duration-time.Hour {
			fmt.Fprintln(a.stdout, a.c(cYellow, a.tf("access_shortened", roundLifetime(got), pl.asked)))
		}
	}
	if private {
		fmt.Fprintln(a.stdout, a.t("access_private"))
	} else {
		fmt.Fprintln(a.stdout, a.c(cYellow, a.tf("access_not_private", perr)))
		fmt.Fprintln(a.stdout, "  "+a.c(cCyan, privateHint(pl.output)))
	}
	return nil
}

// accessNext is what to do with the file.
func (a *app) accessNext(k *kube, pl *accessPlan) {
	fmt.Fprintln(a.stdout, a.t("access_next"))
	t := &table{}
	t.add(a.t("next_access_scan"), a.c(cCyan, commandLine([]string{"kubeseek", "scan", "--kubeconfig", filepath.Base(pl.output)})))
	t.add(a.t("next_access_renew"), a.c(cCyan, strings.Join(append([]string{"kubeseek", "access"}, k.global...), " ")))
	t.add(a.t("next_access_remove"), a.c(cCyan, strings.Join(append([]string{"kubeseek", "uninstall", "--agentless"}, k.global...), " ")))
	t.print(a.stdout, "  ")
}

func roundLifetime(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", int(d.Hours()/24+0.5))
	}
	return fmt.Sprintf("%dh", int(d.Hours()+0.5))
}

// accessKubeconfig is the file: one cluster, one token user, one context.
// Values are double-quoted (YAML takes JSON's escapes).
func accessKubeconfig(pl *accessPlan, token string) string {
	q := strconv.Quote
	name := "kubeseek-reader@" + pl.context
	var b strings.Builder
	b.WriteString("# A read-only kubeconfig for KubeSeek scans, written by kubeseek access.\n")
	b.WriteString("# It holds a token: keep it to yourself.\n")
	b.WriteString("apiVersion: v1\nkind: Config\nclusters:\n- name: kubeseek\n  cluster:\n")
	b.WriteString("    server: " + q(pl.server) + "\n")
	if len(pl.ca) > 0 {
		b.WriteString("    certificate-authority-data: " + base64.StdEncoding.EncodeToString(pl.ca) + "\n")
	}
	if pl.tlsName != "" {
		b.WriteString("    tls-server-name: " + q(pl.tlsName) + "\n")
	}
	b.WriteString("users:\n- name: " + readerSA + "\n  user:\n    token: " + q(token) + "\n")
	b.WriteString("contexts:\n- name: " + q(name) + "\n  context:\n    cluster: kubeseek\n    user: " + readerSA + "\n")
	b.WriteString("current-context: " + q(name) + "\n")
	return b.String()
}

// readerAnnotations are the address and certificate name of the last
// kubeconfig; ok is false when the service account is not there.
func (k *kube) readerAnnotations() (prev [2]string, ok bool, err error) {
	out, err := k.out("-n", installNamespace, "get", "serviceaccount", readerSA, "--ignore-not-found", "-o", "json")
	if err != nil {
		return prev, false, withHints(runtimeErr(errors.New(k.a.tf("e_cluster", err))), k.a.hint("h_context"))
	}
	if strings.TrimSpace(out) == "" {
		return prev, false, nil
	}
	var sa struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	json.Unmarshal([]byte(out), &sa)
	return [2]string{sa.Metadata.Annotations[annAccessServer], sa.Metadata.Annotations[annAccessTLSName]}, true, nil
}

func (a *app) accessCmd() *cobra.Command {
	var kubeconfig, context string
	var f accessFlags
	c := &cobra.Command{
		Use:     "access",
		Short:   a.t("access_short"),
		Long:    a.t("access_long"),
		Example: a.t("ex_access"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			f.read(c)
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			src, err := k.adminContext()
			if err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, a.tf("access_target", src.name+" ("+src.server+")"))
			prev, ok, err := k.readerAnnotations()
			if err != nil {
				return err
			}
			if !ok {
				return withHints(runtimeErr(errors.New(a.tf("e_access_no_reader", installNamespace, readerSA))), a.hint("h_access_install"))
			}
			var p *prompter
			if a.interactive() {
				p = a.prompter()
			}
			pl, ok, err := a.planAccess(p, src, &f, prev)
			if err != nil {
				return err
			}
			if !ok {
				fmt.Fprintln(a.stdout, a.t("access_cancelled"))
				return nil
			}
			fmt.Fprintln(a.stdout)
			if err := a.issueAccess(k, pl); err != nil {
				return err
			}
			fmt.Fprintln(a.stdout)
			a.accessNext(k, pl)
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	f.bind(a, c)
	return c
}

// path is p for this process: a relative path is from a.dir when set
// (tests), else the working directory.
func (a *app) path(p string) string {
	if a.dir == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(a.dir, p)
}

// writePrivate writes a file only its owner can read (0600; on Windows an
// ACL for the current user alone, set before the content is written).
// private is false when that could not be done; the file is written anyway
// and err says why.
func writePrivate(path string, data []byte) (private bool, err error) {
	if exists(path) {
		if err := os.Remove(path); err != nil {
			return false, err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	perr := restrictToOwner(f)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	return perr == nil, perr
}
