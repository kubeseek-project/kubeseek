package main

import (
	"errors"
	"fmt"
	"strings"
)

// kubeseek uninstall at a terminal without --yes, --agentless,
// --delete-results or --all: it looks what of KubeSeek is in the cluster,
// asks first whether to delete all of it (back to before the install),
// else asks part by part, then shows what goes and asks to go on.

func init() {
	for k, v := range uninstallAskMessages {
		messages[k] = v
	}
}

var uninstallAskMessages = map[string][2]string{
	"uninst_found":          {"KubeSeek in this cluster:", "이 클러스터에 있는 KubeSeek 리소스:"},
	"uninst_nothing":        {"Nothing of KubeSeek is in this cluster.", "이 클러스터에는 KubeSeek이 만든 것이 없습니다."},
	"uninst_nothing_chosen": {"Nothing chosen: nothing was deleted.", "고른 것이 없어 아무것도 지우지 않았습니다."},
	"q_uninst_all":          {"Delete all of it, back to before the install? The scan results go too.", "모두 지워 설치 전 상태로 돌릴까요? 스캔 결과도 사라집니다."},
	"q_uninst_part":         {"%s: delete?", "%s: 지울까요?"},
	"uninst_ns_kept":        {"The namespace kubeseek stays: %s stay in it.", "남기는 것(%s)이 있어 네임스페이스 kubeseek는 남깁니다."},
	"uninst_volumes_gone":   {"The volumes go, with every scan result and the dashboard's scan history in them.", "볼륨을 지웁니다. 안의 스캔 결과와 대시보드 스캔 기록이 모두 사라집니다."},
	"uninst_roles_kept":     {"Kept because what stays still uses them: %s", "남기는 것이 계속 쓰므로 남깁니다: %s"},
	"uninst_all_flag":       {"--all cannot be combined with --agentless or --delete-results", "--all은 --agentless, --delete-results와 함께 쓸 수 없습니다"},
	"f_uninstall_all":       {"delete everything KubeSeek made, scan results and the kubeseek namespace included (back to before the install)", "KubeSeek이 만든 것을 스캔 결과와 kubeseek 네임스페이스까지 모두 삭제(설치 전 상태로)"},

	"part_scan":            {"Scheduled scan (CronJob, its Jobs, service account kubeseek and its bindings)", "정기 스캔(CronJob과 그 Job, 서비스 계정 kubeseek과 그 바인딩)"},
	"part_scan_short":      {"the scheduled scan", "정기 스캔"},
	"part_dashboard":       {"Dashboard (Deployment, Service)", "대시보드(Deployment, Service)"},
	"part_dashboard_short": {"the dashboard", "대시보드"},
	"part_agentless":       {"Read access for outside scans (group bindings, service account kubeseek-reader; every token given stops working)", "외부 스캔용 읽기 권한(그룹 바인딩, 서비스 계정 kubeseek-reader. 준 토큰이 모두 끊김)"},
	"part_agentless_short": {"the read access", "읽기 권한"},
	"part_results":         {"Scan results volume kubeseek-results (the scan results in it are lost)", "스캔 결과 볼륨 kubeseek-results(안의 스캔 결과가 사라짐)"},
	"part_results_short":   {"the scan results volume", "스캔 결과 볼륨"},
	"part_data":            {"Dashboard data volume kubeseek-server-data (the dashboard's scan history is lost)", "대시보드 데이터 볼륨 kubeseek-server-data(대시보드의 스캔 기록이 사라짐)"},
	"part_data_short":      {"the dashboard data volume", "대시보드 데이터 볼륨"},
	"part_namespace":       {"Namespace kubeseek (anything else left in it goes too)", "네임스페이스 kubeseek(안에 남은 다른 것도 함께 지워짐)"},
	"part_roles":           {"ClusterRoles (deleted when nothing that stays uses them)", "ClusterRole(남는 것이 쓰지 않을 때 지움)"},
}

// uninstallPart is a part of what install makes, deleted as one.
type uninstallPart struct {
	key   string   // part_<key>, part_<key>_short
	items []string // kubectl type/name, as kubectl get -o name prints them without the API group
	def   bool     // the answer for Enter
}

var uninstallParts = []uninstallPart{
	{"scan", []string{"cronjob/" + scanCronJob, "job/kubeseek-scan", "pod/kubeseek-results-reader", "networkpolicy/" + networkPolicyName,
		"clusterrolebinding/kubeseek-secrets-list", "clusterrolebinding/kubeseek-read", "serviceaccount/kubeseek"}, true},
	{"dashboard", []string{"deployment/" + dashboardDeployment, "service/" + dashboardService}, true},
	{"agentless", []string{"clusterrolebinding/" + secretsGroupBinding, "clusterrolebinding/" + readGroupBinding, "serviceaccount/" + readerSA}, true},
	{"results", []string{"persistentvolumeclaim/" + resultsVolume}, false},
	{"data", []string{"persistentvolumeclaim/" + serverDataVolume}, false},
}

// sharedRoles are the ClusterRoles and the bindings that use them.
var sharedRoles = []struct {
	role  string
	users []string
}{
	{"clusterrole/kubeseek-secrets-list", []string{"clusterrolebinding/kubeseek-secrets-list", "clusterrolebinding/" + secretsGroupBinding}},
	{"clusterrole/kubeseek-read", []string{"clusterrolebinding/kubeseek-read", "clusterrolebinding/" + readGroupBinding}},
}

const namespaceItem = "namespace/" + installNamespace

func partNamed(key string) uninstallPart {
	for _, p := range uninstallParts {
		if p.key == key {
			return p
		}
	}
	panic("no uninstall part " + key)
}

// inventory is what of KubeSeek is in the cluster, as type/name.
func (k *kube) inventory() (map[string]bool, error) {
	args := []string{"-n", installNamespace, "get", "--ignore-not-found", "-o", "name"}
	for _, p := range uninstallParts {
		args = append(args, p.items...)
	}
	for _, r := range sharedRoles {
		args = append(args, r.role)
	}
	args = append(args, namespaceItem)
	out, err := k.out(args...)
	if err != nil {
		return nil, withHints(runtimeErr(errors.New(k.a.tf("e_cluster", err))), k.a.hint("h_context"))
	}
	have := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		kind, name, ok := strings.Cut(strings.TrimSpace(l), "/")
		if !ok {
			continue
		}
		kind, _, _ = strings.Cut(kind, ".") // cronjob.batch -> cronjob
		have[kind+"/"+name] = true
	}
	return have, nil
}

// present are the items of p in the cluster.
func (p uninstallPart) present(have map[string]bool) []string {
	var out []string
	for _, it := range p.items {
		if have[it] {
			out = append(out, it)
		}
	}
	return out
}

// namespaced: the part has something in the kubeseek namespace.
func (p uninstallPart) namespaced(have map[string]bool) bool {
	for _, it := range p.present(have) {
		if !strings.HasPrefix(it, "clusterrolebinding/") {
			return true
		}
	}
	return false
}

// yesOK is yes, with ok false at the end of input or on Ctrl+C.
func (p *prompter) yesOK(q string, def bool) (v, ok bool) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		fmt.Fprint(p.a.stderr, q+" "+hint+" ")
		l, err := p.in.ReadString('\n')
		if p.a.ctx.Err() != nil {
			fmt.Fprintln(p.a.stderr)
			return false, false
		}
		l = strings.TrimSpace(l)
		if l == "" {
			if err != nil {
				fmt.Fprintln(p.a.stderr)
				return false, false
			}
			return def, true
		}
		if v, ok := yesNo(l); ok {
			return v, true
		}
		if err != nil {
			fmt.Fprintln(p.a.stderr)
			return false, false
		}
	}
}

// uninstallAsk is uninstall by questions.
func (a *app) uninstallAsk(k *kube, target string) error {
	have, err := k.inventory()
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, a.tf("inst_target", target))
	var parts []uninstallPart
	for _, p := range uninstallParts {
		if len(p.present(have)) > 0 {
			parts = append(parts, p)
		}
	}
	var roles []string
	for _, r := range sharedRoles {
		if have[r.role] {
			roles = append(roles, r.role)
		}
	}
	if len(parts) == 0 && len(roles) == 0 && !have[namespaceItem] {
		fmt.Fprintln(a.stdout, a.t("uninst_nothing"))
		return nil
	}
	fmt.Fprintln(a.stdout, a.t("uninst_found"))
	for _, p := range parts {
		fmt.Fprintln(a.stdout, "  - "+a.t("part_"+p.key))
		fmt.Fprintln(a.stdout, "      "+a.c(cDim, strings.Join(p.present(have), ", ")))
	}
	if len(roles) > 0 {
		fmt.Fprintln(a.stdout, "  - "+a.t("part_roles"))
		fmt.Fprintln(a.stdout, "      "+a.c(cDim, strings.Join(roles, ", ")))
	}
	if have[namespaceItem] {
		fmt.Fprintln(a.stdout, "  - "+a.t("part_namespace"))
	}
	fmt.Fprintln(a.stdout)

	q := a.prompter()
	cancel := func() error {
		fmt.Fprintln(a.stdout, a.t("cancelled"))
		return nil
	}
	all, ok := q.yesOK(a.t("q_uninst_all"), false)
	if !ok {
		return cancel()
	}
	chosen := map[string]bool{}
	var kept []string // short names of the parts in the namespace that stay
	for _, p := range parts {
		v := all
		if !all {
			if v, ok = q.yesOK(a.tf("q_uninst_part", a.t("part_"+p.key)), p.def); !ok {
				return cancel()
			}
		}
		if v {
			for _, it := range p.present(have) {
				chosen[it] = true
			}
		} else if p.namespaced(have) {
			kept = append(kept, a.t("part_"+p.key+"_short"))
		}
	}
	deleteNS := false
	if have[namespaceItem] {
		switch {
		case all:
			deleteNS = true
		case len(kept) == 0:
			if deleteNS, ok = q.yesOK(a.tf("q_uninst_part", a.t("part_namespace")), true); !ok {
				return cancel()
			}
		}
	}

	var targets []string
	for _, p := range uninstallParts {
		for _, it := range p.present(have) {
			if chosen[it] {
				targets = append(targets, it)
			}
		}
	}
	var keptRoles []string
	for _, r := range sharedRoles {
		if !have[r.role] {
			continue
		}
		used := false
		for _, u := range r.users {
			used = used || have[u] && !chosen[u]
		}
		if used {
			keptRoles = append(keptRoles, r.role)
		} else {
			targets = append(targets, r.role)
		}
	}
	if deleteNS {
		targets = append(targets, namespaceItem)
	}
	fmt.Fprintln(a.stdout)
	if len(targets) == 0 {
		fmt.Fprintln(a.stdout, a.t("uninst_nothing_chosen"))
		return nil
	}
	fmt.Fprintln(a.stdout, a.t("uninst_delete"))
	for _, t := range targets {
		fmt.Fprintln(a.stdout, "  "+t)
	}
	if len(keptRoles) > 0 {
		fmt.Fprintln(a.stdout, a.tf("uninst_roles_kept", strings.Join(keptRoles, ", ")))
	}
	if have[namespaceItem] && !deleteNS && len(kept) > 0 {
		fmt.Fprintln(a.stdout, a.tf("uninst_ns_kept", strings.Join(kept, ", ")))
	}
	fmt.Fprintln(a.stdout)
	if !q.yes(a.t("q_continue"), false) {
		return cancel()
	}
	if err := k.stream(nil, append([]string{"-n", installNamespace, "delete", "--ignore-not-found"}, targets...)...); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, a.c(cGreen, a.t("uninst_done")))
	// the read access is gone: what this computer still has of the
	// cluster (uninstlocal.go)
	for _, it := range partNamed("agentless").present(have) {
		if chosen[it] {
			a.cleanLocal(k, q)
			break
		}
	}
	return nil
}

// allTargets are everything uninstall --all deletes, the namespace last.
func allTargets() []string {
	var out []string
	for _, p := range uninstallParts {
		out = append(out, p.items...)
	}
	for _, r := range sharedRoles {
		out = append(out, r.role)
	}
	return append(out, namespaceItem)
}
