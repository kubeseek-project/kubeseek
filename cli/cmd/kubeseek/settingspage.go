package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// The settings screen (ux-design 11.5): the settings of the install as a
// list to choose from, each with what it does. Choosing one runs the same
// `kubeseek settings FLAG` a script would, in the terminal: it shows the
// setting before and after and the objects it deletes, asks, and applies.
// The scan schedule is chosen in this computer's time and saved as a UTC
// cron.

func init() {
	for k, v := range settingsPageMessages {
		messages[k] = v
	}
}

var settingsPageMessages = map[string][2]string{
	"sp_title":           {"In-cluster settings", "인클러스터 설정"},
	"sp_title_agentless": {"Agentless settings", "에이전트리스 설정"},
	"sp_where":           {"%s · scheduled scan", "%s · 정기 스캔"},
	"sp_where_agentless": {"%s · admin kubeconfig", "%s · 관리자 kubeconfig"},
	"sp_agentless_what":  {"Read-only access given for scans from outside the cluster. No Pod of KubeSeek runs in it.", "클러스터 밖에서 스캔하도록 준 읽기 전용 권한입니다. 클러스터에서 도는 Pod는 없습니다."},
	"sp_reading":         {"Reading the install...", "설치 정보를 읽는 중..."},
	"sp_g_scan":          {"Scheduled scan", "정기 스캔"},
	"sp_g_perm":          {"Permissions", "권한"},
	"sp_g_dash":          {"Dashboard", "대시보드"},
	"sp_g_adv":           {"Advanced", "고급"},
	"sp_g_who":           {"Who gets access", "권한 받는 대상"},
	"sp_g_kubeconfig":    {"Kubeconfig for scans", "스캔용 kubeconfig"},
	"sp_g_remove":        {"Remove", "지우기"},
	"sp_schedule":        {"Scan time", "스캔 시각"},
	"sp_in_cluster":      {"saved in the cluster: %s (UTC)", "클러스터에 저장된 값: %s (UTC)"},
	"sp_n_exclude":       {"KubeSeek's own Pods and permissions left out of the results", "KubeSeek 자신의 Pod·권한을 결과에서 뺌"},
	"sp_n_secrets":       {"off: most attack paths are undetermined", "끄면 경로 대부분이 판단 불가"},
	"sp_n_netpol":        {"the scan Pod reaches the API server only", "스캔 Pod는 API 서버에만 접속"},
	"sp_n_dash":          {"off: the server goes, its data volume stays", "끄면 서버만 지우고 데이터 볼륨은 남김"},
	"sp_n_nodes":         {"where the Pods run · to keep off EKS Fargate, which cannot mount the volume", "Pod를 띄울 노드 제한 · 볼륨을 붙일 수 없는 EKS Fargate를 피할 때"},
	"sp_n_class":         {"changing it makes the volumes again (results lost)", "바꾸면 볼륨을 새로 만듦 (결과 삭제)"},
	"sp_n_group":         {"people and IAM roles are put in this group", "사용자·IAM 역할을 이 그룹에 넣어 권한을 줌"},
	"sp_sa":              {"Service account", "서비스 계정"},
	"sp_n_sa":            {"the account the kubeconfig for scans uses", "스캔용 kubeconfig가 쓰는 계정"},
	"sp_renew":           {"Get a new one", "새로 받기"},
	"sp_n_renew":         {"a token with an expiry, as a kubeconfig file (kubeseek access)", "만료 기한이 있는 토큰으로 kubeconfig 파일 만들기 (kubeseek access)"},
	"sp_remove":          {"Remove the agentless access", "에이전트리스 권한 지우기"},
	"sp_n_remove":        {"every kubeconfig handed out stops working too", "나눠 준 kubeconfig도 모두 못 쓰게 됨"},
	"sp_d_turn_off":      {"Enter: turn off", "Enter: 끄기"},
	"sp_d_turn_on":       {"Enter: turn on", "Enter: 켜기"},
	"sp_d_change":        {"Enter: change", "Enter: 바꾸기"},
	"sp_d_schedule":      {"Pick daily, weekly or every few hours, then a time in this computer's time", "매일·매주·몇 시간마다 중에서 고르고, 이 컴퓨터 시간으로 시각을 입력합니다"},
	"sp_d_group":         {"People and IAM roles in this group scan with their own credentials, no token needed", "이 그룹에 넣은 사용자·IAM 역할은 토큰 없이 자기 자격 증명으로 스캔합니다"},
	"sp_image_q":         {"Image of the scan and dashboard (build it from the Dockerfile and push it where the cluster pulls from)", "스캔·대시보드 이미지 (Dockerfile로 빌드해 클러스터가 받을 수 있는 레지스트리에 올린 것)"},
	"sp_image_latest":    {"A :latest tag can change under you: a version tag or an @sha256 digest is safer.", "latest 태그는 언제 바뀔지 모릅니다. 버전 태그나 @sha256 다이제스트를 쓰세요."},
	"sp_nodes_q":         {"Node labels KEY=VALUE, several with spaces (empty: no pinning)", "노드 라벨 KEY=VALUE, 여러 개는 띄어 쓰기 (비우면 제한 없음)"},
	"sp_group_q":         {"New group name", "새 그룹 이름"},
	"sp_group_warn":      {"People and roles put in %s lose the read access. The kubeconfig for scans (service account token) keeps working.", "%s에 넣어 둔 사용자·역할은 읽기 권한을 잃습니다. 스캔용 kubeconfig(서비스 계정 토큰)는 계속 쓸 수 있습니다."},
	"sp_group_eks":       {"After the change, add people to the group (EKS access entries):", "바꾼 뒤 그룹에 넣는 명령 (EKS 액세스 엔트리):"},
	"sp_group_other":     {"With aws-auth, change the groups of mapRoles; with OIDC, the group name at the IdP.", "aws-auth를 쓰면 mapRoles의 groups를, OIDC를 쓰면 IdP의 그룹 이름도 함께 바꾸세요."},
	"sp_classes":         {"StorageClass of the volumes", "볼륨의 StorageClass"},
	"sp_class_default":   {"cluster default", "클러스터 기본"},
	"sp_class_now":       {"now", "지금"},
	"sp_class_none":      {"No StorageClass could be read.", "StorageClass 목록을 읽지 못했습니다."},
	"sp_class_recreate":  {"The volumes %s are deleted and made again: the scan results and dashboard data in them are lost.", "볼륨 %s를 지우고 다시 만듭니다. 그 안의 스캔 결과와 대시보드 데이터가 지워집니다."},
	"sp_recreate_go":     {"Delete the volumes and change it", "볼륨을 지우고 바꾸기"},
	"sp_cancel":          {"Cancel", "취소"},
	"sp_apply":           {"Apply", "적용"},
	"sp_back":            {"Back", "돌아가기"},
	"sp_confirm_title":   {"Change the settings", "설정 바꾸기"},
	"sp_sch_title":       {"Change the scan time", "스캔 시각 바꾸기"},
	"sp_sch_now":         {"Now: %s", "지금: %s"},
	"sp_sch_zone":        {"This computer's time zone: %s", "이 컴퓨터 시간대: %s"},
	"sp_sch_daily":       {"Daily", "매일"},
	"sp_sch_weekly":      {"Weekly", "매주"},
	"sp_sch_every":       {"Every few hours", "몇 시간마다"},
	"sp_sch_raw":         {"Type a cron", "직접 입력 (cron)"},
	"sp_n_raw":           {"in UTC", "UTC 기준으로 받습니다"},
	"sp_sch_time_q":      {"Time (HH:MM, %s)", "시각 (HH:MM, %s)"},
	"sp_sch_day":         {"Day of the week", "요일"},
	"sp_sch_hours":       {"Every how many hours (from 00:00 here)", "몇 시간마다 (이 컴퓨터 시각 00:00 기준)"},
	"sp_sch_raw_q":       {"Cron, five fields in UTC (for example 0 3 * * *)", "cron 다섯 칸, UTC 기준 (예: 0 3 * * *)"},
	"sp_every_n":         {"every %d hours", "%d시간마다"},
}

// settingsAnchor names the settings page: a change goes back to it.
const settingsAnchor = "settings"

// settingsState is what the settings screen read of the install; the read
// runs apart from the keys, again after each change.
type settingsState struct {
	mu        sync.Mutex
	agentless bool
	loaded    bool
	target    string
	st        installState
	err       error
	classes   [][3]string // name, provisioner, "default"
}

// clock is now, for the settings' times.
func (a *app) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// readSettings reads the install (and the StorageClasses) for the screen.
func (a *app) readSettings(hs *homeState, ss *settingsState) {
	hs.mu.Lock()
	file, ctx := hs.file, hs.ctx // "": the kubeconfig's current context
	hs.mu.Unlock()
	var target string
	var st installState
	var classes [][3]string
	k, err := a.newKube(file, ctx)
	if err == nil {
		target, err = k.target()
	}
	if err == nil {
		st, err = k.readInstall(ss.agentless)
	}
	if err == nil && !st.found {
		err = errors.New(a.tf("e_set_not_installed", target))
	}
	if err == nil && !ss.agentless {
		out, e := k.out("get", "storageclass", "-o", `jsonpath={range .items[*]}{.metadata.name}{" "}{.provisioner}{" "}{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}{"\n"}{end}`)
		if e == nil {
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) >= 2 {
					def := ""
					if len(f) >= 3 && f[2] == "true" {
						def = "default"
					}
					classes = append(classes, [3]string{f[0], f[1], def})
				}
			}
		}
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.loaded, ss.target, ss.st, ss.err, ss.classes = true, target, st, err, classes
}

// settingsPage is the settings of the in-cluster install, or with
// agentless those of the agentless one.
func (a *app) settingsPage(hs *homeState, ss *settingsState) *xPage {
	c := a.c
	title := a.t("sp_title")
	if ss.agentless {
		title = a.t("sp_title_agentless")
	}
	p := &xPage{title: title, anchor: settingsAnchor}
	p.refresh = func() *xPage { return a.settingsPage(hs, ss) }
	ss.mu.Lock()
	loaded, target, st, err, classes := ss.loaded, ss.target, ss.st, ss.err, ss.classes
	ss.mu.Unlock()
	if !loaded {
		p.load = func() { a.readSettings(hs, ss) }
		p.items = []xItem{noteItem(c(cDim, a.t("sp_reading")))}
		return p
	}
	if err != nil {
		p.head = []string{c(cYellow, "▲ "+firstLine(err.Error()))}
		return p
	}
	hs.mu.Lock()
	ctxArgs := hs.ctxArgs()
	hs.mu.Unlock()
	if ss.agentless {
		p.title += "  " + c(cDim, a.tf("sp_where_agentless", target))
		p.head = []string{c(cDim, a.t("sp_agentless_what"))}
	} else {
		p.title += "  " + c(cDim, a.tf("sp_where", target))
	}
	cur := st.spec
	base := []string{"settings"}
	if ss.agentless {
		base = append(base, "--agentless")
	}
	// the command of a change, as it runs and as it is shown
	argv := func(flags ...string) []string {
		return append(append(append([]string{}, base...), flags...), ctxArgs...)
	}
	cmdOf := func(flags ...string) string { return commandLine(append([]string{"kubeseek"}, argv(flags...)...)) }
	again := func() {
		ss.mu.Lock()
		ss.loaded = false
		ss.mu.Unlock()
	}
	ch := setChange{a: a, argv: argv, again: again}

	onOff := func(b bool) string {
		if b {
			return c(cGreen, a.t("set_on"))
		}
		return c(cDim, a.t("set_off"))
	}

	type row struct {
		group      string // starts a group
		name, val  string
		note, desc string
		cmd        string
		run        func() bool
		open       func() (*xPage, error)
		plain      bool // a line to read, not to choose
		warn       bool // the note is a warning: a ▲ before it
	}
	toggle := func(name string, on bool, flag, note string) row {
		f := "--" + flag
		desc := a.t("sp_d_turn_on")
		if on {
			f, desc = "--no-"+flag, a.t("sp_d_turn_off")
		}
		return row{name: name, val: onOff(on), note: note, desc: desc, cmd: cmdOf(f), open: func() (*xPage, error) { return ch.page(f) }}
	}
	var rows []row
	if ss.agentless {
		rows = append(rows,
			row{group: a.t("sp_g_who")},
			row{name: a.t("set_group"), val: cur.group, note: a.t("sp_n_group"), desc: a.t("sp_d_group"), cmd: cmdOf("--group", "NAME"),
				open: func() (*xPage, error) { return a.groupPage(cur.group, ch), nil }},
			row{name: a.t("sp_sa"), val: installNamespace + "/" + readerSA, note: a.t("sp_n_sa"), plain: true},
			toggle(a.t("set_secrets"), cur.secrets, "secrets", a.t("sp_n_secrets")),
			row{group: a.t("sp_g_kubeconfig")},
			row{name: a.t("sp_renew"), note: a.t("sp_n_renew"), cmd: commandLine(append([]string{"kubeseek", "access"}, ctxArgs...)),
				open: func() (*xPage, error) {
					return a.consolePage(a.t("sp_renew"), append([]string{"access"}, ctxArgs...), nil), nil
				}},
			row{group: a.t("sp_g_remove")},
			row{name: a.t("sp_remove"), note: a.t("sp_n_remove"), cmd: commandLine(append([]string{"kubeseek", "uninstall", "--agentless"}, ctxArgs...)),
				open: func() (*xPage, error) {
					return a.consolePage(a.t("sp_remove"), append([]string{"uninstall", "--agentless"}, ctxArgs...), func(*app, int) *xPage { again(); return nil }), nil
				}})
	} else {
		zone := localZone(a.clock())
		when := a.describeCron(cur.schedule, zone.off)
		if when == "" {
			when = cur.schedule
		}
		ns := c(cDim, a.t("set_none"))
		if len(cur.nodeSelector) > 0 {
			ns = formatNodeSelectorPairs(cur.nodeSelector)
		}
		class := c(cDim, a.t("set_default_class"))
		if cur.storageClass != "" {
			class = cur.storageClass
		}
		rows = append(rows,
			row{group: a.t("sp_g_scan")},
			row{name: a.t("sp_schedule"), val: when, note: a.tf("sp_in_cluster", cur.schedule), desc: a.t("sp_d_schedule"),
				open: func() (*xPage, error) { return a.schedulePage(cur.schedule, ch), nil }},
			row{name: a.t("set_image"), val: cur.image, desc: a.t("sp_d_change"), cmd: cmdOf("--image", "IMAGE"),
				open: func() (*xPage, error) { return a.imagePage(cur.image, ch), nil }},
			toggle(a.t("set_exclude_self"), cur.excludeSelf, "exclude-self", a.t("sp_n_exclude")),
			row{group: a.t("sp_g_perm")},
			toggle(a.t("set_secrets"), cur.secrets, "secrets", a.t("sp_n_secrets")),
			toggle(a.t("set_network_policy"), cur.networkPolicy, "network-policy", a.t("sp_n_netpol")),
			row{group: a.t("sp_g_dash")},
			toggle(a.t("set_dashboard"), cur.dashboard, "dashboard", a.t("sp_n_dash")),
			row{group: a.t("sp_g_adv")},
			row{name: a.t("set_node_selector"), val: ns, note: a.t("sp_n_nodes"), desc: a.t("sp_d_change"), cmd: cmdOf("--node-selector", "KEY=VALUE"),
				open: func() (*xPage, error) { return a.nodesPage(cur.nodeSelector, ch), nil }},
			row{name: a.t("set_storage_class"), val: class, note: a.t("sp_n_class"), warn: true, desc: a.t("sp_d_change"), cmd: cmdOf("--storage-class", "NAME"),
				open: func() (*xPage, error) { return a.classesPage(st, classes, ch), nil }})
	}
	t := &table{}
	for _, r := range rows {
		if r.group == "" {
			note := c(cDim, r.note)
			if r.warn {
				note = c(cYellow, "▲") + " " + note
			}
			t.add(r.name, r.val, note)
		}
	}
	lines := t.lines()
	i := 0
	for _, r := range rows {
		if r.group != "" {
			if len(p.items) > 0 {
				p.items = append(p.items, noteItem(""))
			}
			p.items = append(p.items, groupItem(c(cBold, r.group)))
			continue
		}
		l := lines[i]
		i++
		if r.plain {
			p.items = append(p.items, noteItem(l))
			continue
		}
		p.items = append(p.items, xItem{label: l, find: r.name, desc: r.desc, cmd: r.cmd, run: r.run, open: r.open})
	}
	return p
}

// setChange makes the page of one change: argv is the command line of the
// settings command with flags, again marks the settings to read again.
type setChange struct {
	a     *app
	argv  func(...string) []string
	again func()
}

// cmdLine is the command of a change, as shown.
func (ch setChange) cmdLine(flags ...string) string {
	return commandLine(append([]string{"kubeseek"}, ch.argv(flags...)...))
}

// page runs the change with --dry-run, in the screen: what changes, what
// goes, the warnings; Apply runs it with --yes and goes back to the
// settings. A change that deletes something has Cancel first.
func (ch setChange) page(flags ...string) (*xPage, error) {
	a := ch.a
	out, code := a.captured(ch.argv(append(flags, "--dry-run")...))
	p := &xPage{title: a.t("sp_confirm_title"), head: textLines(out)}
	if code != exitOK || !strings.Contains(out, a.t("set_changes")) {
		p.items = []xItem{{label: a.t("sp_back"), back: true, act: func() (string, error) { return "", nil }}}
		return p, nil
	}
	yes := ch.argv(append(flags, "--yes")...)
	apply := xItem{label: a.t("sp_apply"), cmd: commandLine(append([]string{"kubeseek"}, yes...)), upTo: settingsAnchor,
		act: func() (string, error) {
			out, code := a.captured(yes)
			ch.again()
			if code != exitOK {
				return "", errors.New(lastLine(out))
			}
			return a.c(cGreen, "✓") + " " + a.t("set_done"), nil
		}}
	cancel := xItem{label: a.t("sp_cancel"), back: true, act: func() (string, error) { return "", nil }}
	if strings.Contains(out, a.t("set_delete")) || strings.Contains(out, "--recreate-volumes") {
		p.items = []xItem{cancel, apply}
	} else {
		p.items = []xItem{apply, cancel}
	}
	return p, nil
}

// captured runs a command line of kubeseek with its output kept, not
// shown: no terminal, so it asks nothing; colors as the screen's.
func (a *app) captured(args []string) (string, int) {
	var b lockedBuffer
	q := &app{lang: a.lang, ctx: a.ctx, stdout: &b, stderr: &b, stdin: strings.NewReader(""), getenv: a.getenv, now: a.now,
		color: a.color, colorErr: a.color, cols: a.cols, toolEnv: a.toolEnv, dir: a.dir}
	code := q.run(args)
	return b.String(), code
}

// lockedBuffer is a buffer that kubectl's output and the command's may
// write to at once.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *lockedBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *lockedBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// textLines are the lines of a command's output, without the blank ones at
// the ends.
func textLines(s string) []string {
	return strings.Split(strings.Trim(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
}

// lastLine is the last line of output that says something: an error's.
func lastLine(s string) string {
	l := textLines(s)
	for i := len(l) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(ansi.Strip(l[i])); t != "" {
			return t
		}
	}
	return ""
}

// schedulePage chooses the scan time: daily, weekly, every few hours (in
// this computer's time) or a cron typed in UTC.
func (a *app) schedulePage(cur string, ch setChange) *xPage {
	c := a.c
	zone := localZone(a.clock())
	z := offText(zone.off)
	now := a.describeCron(cur, zone.off)
	if now == "" {
		now = cur + " (UTC)"
	}
	p := &xPage{title: a.t("sp_sch_title"), head: []string{a.tf("sp_sch_now", now), c(cDim, a.tf("sp_sch_zone", z))}}
	if zone.dst() {
		p.head = append(p.head, c(cYellow, "▲")+" "+a.tf("zone_dst", offText(zone.jan), offText(zone.jul)))
	}
	apply := func(cron string) (*xPage, error) { return ch.page("--schedule", cron) }
	clockQ := func(title string, cron func(h, m int) string) *xPage {
		return &xPage{title: title, input: &xInput{prompt: a.tf("sp_sch_time_q", z), value: "03:00",
			check: func(v string) string {
				if _, _, ok := parseClock(v); !ok {
					return a.t("e_clock_time")
				}
				return ""
			},
			done: func(v string) (*xPage, error) {
				h, m, _ := parseClock(v)
				return apply(cron(h, m))
			}}}
	}
	p.items = append(p.items,
		xItem{label: a.t("sp_sch_daily"), open: func() (*xPage, error) {
			return clockQ(a.t("sp_sch_daily"), func(h, m int) string { return dailyCron(h, m, zone.off) }), nil
		}},
		xItem{label: a.t("sp_sch_weekly"), open: func() (*xPage, error) {
			q := &xPage{title: a.t("sp_sch_day")}
			for _, wd := range []int{1, 2, 3, 4, 5, 6, 0} {
				q.items = append(q.items, xItem{label: a.t(fmt.Sprintf("wd_%d", wd)), open: func() (*xPage, error) {
					return clockQ(a.t("sp_sch_weekly")+" "+a.t(fmt.Sprintf("wd_%d", wd)), func(h, m int) string { return weeklyCron(wd, h, m, zone.off) }), nil
				}})
			}
			return q, nil
		}},
		xItem{label: a.t("sp_sch_every"), open: func() (*xPage, error) {
			q := &xPage{title: a.t("sp_sch_hours")}
			for _, n := range []int{1, 2, 3, 4, 6, 8, 12} {
				cron := everyCron(n, zone.off)
				q.items = append(q.items, xItem{label: a.tf("sp_every_n", n), cmd: ch.cmdLine("--schedule", cron),
					open: func() (*xPage, error) { return apply(cron) }})
			}
			return q, nil
		}},
		xItem{label: a.t("sp_sch_raw") + "  " + c(cDim, a.t("sp_n_raw")), open: func() (*xPage, error) {
			return &xPage{title: a.t("sp_sch_raw"), input: &xInput{prompt: a.t("sp_sch_raw_q"), value: cur,
				check: func(v string) string {
					if !validSchedule(v) {
						return a.tf("e_schedule", v)
					}
					return ""
				},
				done: apply}}, nil
		}})
	return p
}

// imagePage asks for another image, the one now filled in.
func (a *app) imagePage(cur string, ch setChange) *xPage {
	p := &xPage{title: a.t("set_image"), input: &xInput{prompt: a.t("sp_image_q"), value: cur,
		check: func(v string) string {
			if !validImage(v) {
				return a.tf("e_image", v)
			}
			return ""
		},
		done: func(v string) (*xPage, error) { return ch.page("--image", v) }}}
	if strings.HasSuffix(cur, ":latest") || !strings.ContainsAny(cur[strings.LastIndex(cur, "/")+1:], ":@") {
		p.head = []string{a.c(cYellow, "▲") + " " + a.t("sp_image_latest")}
	}
	return p
}

// nodesPage asks for the node labels the Pods are pinned to.
func (a *app) nodesPage(cur map[string]string, ch setChange) *xPage {
	value := strings.ReplaceAll(formatNodeSelectorPairs(cur), ", ", " ")
	return &xPage{title: a.t("set_node_selector"), head: []string{a.c(cDim, a.t("sp_n_nodes"))}, input: &xInput{prompt: a.t("sp_nodes_q"), value: value,
		check: func(v string) string {
			if _, bad, ok := parseNodeSelectors(strings.Fields(v)); !ok {
				return a.tf("e_node_selector", bad)
			}
			return ""
		},
		done: func(v string) (*xPage, error) {
			flags := []string{"--no-node-selector"}
			if f := strings.Fields(v); len(f) > 0 {
				flags = nil
				for _, kv := range f {
					flags = append(flags, "--node-selector", kv)
				}
			}
			return ch.page(flags...)
		}}}
}

// classesPage lists the cluster's StorageClasses; one the volumes are not
// of makes them again (the change page says so and has Cancel first).
func (a *app) classesPage(st installState, classes [][3]string, ch setChange) *xPage {
	c := a.c
	p := &xPage{title: a.t("sp_classes")}
	if len(classes) == 0 {
		p.items = []xItem{noteItem(c(cDim, a.t("sp_class_none")))}
		return p
	}
	t := &table{}
	for _, k := range classes {
		mark := ""
		if k[2] != "" {
			mark = a.t("sp_class_default")
		}
		if k[0] == st.spec.storageClass {
			mark = strings.TrimSpace(mark + " " + c(cCyan, a.t("sp_class_now")))
		}
		t.add(k[0], c(cDim, k[1]), mark)
	}
	for i, l := range t.lines() {
		flags := []string{"--storage-class", classes[i][0]}
		for _, cls := range st.volumes {
			if cls != classes[i][0] {
				flags = append(flags, "--recreate-volumes")
				break
			}
		}
		p.items = append(p.items, xItem{label: l, find: classes[i][0], cmd: ch.cmdLine(flags...),
			open: func() (*xPage, error) { return ch.page(flags...) }})
	}
	return p
}

// groupPage asks for another group of the agentless install: what the
// change takes away, and how to put people in the new one.
func (a *app) groupPage(cur string, ch setChange) *xPage {
	c := a.c
	return &xPage{title: a.t("set_group"), head: []string{
		c(cYellow, "▲") + " " + a.tf("sp_group_warn", cur),
		"",
		a.t("sp_group_eks"),
		"  " + c(cCyan, "aws eks create-access-entry --cluster-name <CLUSTER> --principal-arn <ROLE_ARN> --kubernetes-groups NAME"),
		"  " + c(cDim, a.t("sp_group_other")),
	}, input: &xInput{prompt: a.t("sp_group_q"), value: cur,
		check: func(v string) string {
			if ok, prefix := validGroup(v); !ok {
				if prefix != "" {
					return a.tf("e_group_reserved", v, prefix)
				}
				return a.tf("e_group", v)
			}
			return ""
		},
		done: func(v string) (*xPage, error) { return ch.page("--group", v) }}}
}
