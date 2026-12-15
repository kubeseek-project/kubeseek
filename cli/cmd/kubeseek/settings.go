package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// settings shows and changes what kubeseek install set up, without
// installing again (install-design.md, "설치 뒤 설정 바꾸기"). It reads the
// install from the cluster, shows each setting before and after, applies the
// manifests of the new settings as install does, and then deletes the
// objects the new settings leave out: server-side apply never deletes.

func init() {
	for k, v := range settingsMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{"f_set_image": "IMAGE", "f_set_schedule": "CRON", "f_set_node_selector": "KEY=VALUE",
		"f_set_storage_class": "NAME", "f_set_group": "NAME"} {
		ownArgs[k] = v
	}
}

const (
	networkPolicyName = "kubeseek-api-only"
	resultsVolume     = "kubeseek-results"
	serverDataVolume  = "kubeseek-server-data"
	secretsListName   = "kubeseek-secrets-list" // the ClusterRole and the in-cluster ServiceAccount's binding
)

var settingsMessages = map[string][2]string{
	"settings_short": {"Show or change the settings of the install (no reinstall)", "설치한 것의 설정 보기·바꾸기(다시 설치하지 않음)"},
	"settings_long": {"Without flags, shows the settings kubeseek install left in the cluster. With flags, changes only those: it shows each setting before and after and the objects it deletes, asks, applies the new settings and deletes what they leave out (for example the Secret list binding of --no-secrets).\n" +
		"With --agentless, the group bindings of kubeseek install --agentless.",
		"플래그 없이 실행하면 kubeseek install이 클러스터에 남긴 설정을 보입니다. 플래그를 주면 그것만 바꿉니다: 설정마다 지금과 바꾼 뒤, 지울 리소스를 보이고 물은 뒤, 새 설정을 적용하고 빠진 것을 지웁니다(예: --no-secrets면 Secret 목록 권한 바인딩).\n" +
			"--agentless면 kubeseek install --agentless의 그룹 바인딩을 다룹니다."},
	"ex_settings": {"  # The settings now\n  kubeseek settings\n\n  # Take the Secret list away\n  kubeseek settings --no-secrets\n\n  # Change the scan time and image without asking\n  kubeseek settings --schedule \"0 2 * * *\" --image registry.example.com/kubeseek:2 --yes\n\n  # The agentless group bindings\n  kubeseek settings --agentless --group sec-readers",
		"  # 지금 설정 보기\n  kubeseek settings\n\n  # Secret 목록 권한 빼기\n  kubeseek settings --no-secrets\n\n  # 스캔 시각과 이미지를 묻지 않고 바꾸기\n  kubeseek settings --schedule \"0 2 * * *\" --image registry.example.com/kubeseek:2 --yes\n\n  # 에이전트리스 그룹 바인딩\n  kubeseek settings --agentless --group sec-readers"},
	"f_set_agentless":         {"the agentless install (group bindings)", "에이전트리스 설치(그룹 바인딩)"},
	"f_yes_settings":          {"do not ask before changing", "묻지 않고 바꾸기"},
	"f_set_dry_run":           {"show what would change and stop (nothing is applied)", "바뀔 내용만 보이고 멈추기(적용하지 않음)"},
	"f_set_image":             {"another image for the scan and the dashboard", "스캔과 대시보드의 이미지 바꾸기"},
	"f_set_schedule":          {"another scan time: cron, UTC", "스캔 시각 바꾸기: cron, UTC"},
	"f_set_dashboard":         {"run the dashboard server in the cluster", "대시보드 서버를 클러스터에 띄우기"},
	"f_set_no_dashboard":      {"remove the dashboard server (its data volume stays)", "대시보드 서버 지우기(데이터 볼륨은 남음)"},
	"f_set_secrets":           {"grant the Secret list permission", "Secret 목록 권한 주기"},
	"f_set_no_secrets":        {"take the Secret list permission away: most attack paths stay undetermined, so paths that hold may go undetected", "Secret 목록 권한 빼기: 공격 경로 대부분이 판단 불가로 남아 성립하는 경로도 탐지하지 못할 수 있음"},
	"f_set_network_policy":    {"add the NetworkPolicy that lets the scan reach the API server only", "스캔이 API 서버에만 나가게 하는 NetworkPolicy 추가"},
	"f_set_no_network_policy": {"remove that NetworkPolicy", "그 NetworkPolicy 지우기"},
	"f_set_exclude_self":      {"leave KubeSeek's own objects out of the results", "결과에서 KubeSeek 자신의 객체 빼기"},
	"f_set_no_exclude_self":   {"show KubeSeek's own objects in the results again", "결과에 KubeSeek 자신의 객체 다시 보이기"},
	"f_set_node_selector":     {"pin the scan and dashboard Pods to nodes with these labels (KEY=VALUE, repeatable; replaces the ones now)", "스캔·대시보드 Pod를 이 라벨의 노드에 고정(KEY=VALUE, 반복 가능; 지금 것을 통째로 바꿈)"},
	"f_set_no_node_selector":  {"remove the node selector", "노드 고정 없애기"},
	"f_set_storage_class":     {"StorageClass of the volumes; an existing volume needs --recreate-volumes", "볼륨의 StorageClass; 이미 있는 볼륨이면 --recreate-volumes 필요"},
	"f_set_recreate":          {"with --storage-class: delete the volumes and make them again (their results and server data are lost)", "--storage-class와 함께: 볼륨을 지웠다 다시 만듦(결과와 서버 데이터가 지워짐)"},
	"f_set_group":             {"another Kubernetes group for --agentless", "--agentless의 Kubernetes 그룹 바꾸기"},

	"set_image":          {"Image", "이미지"},
	"set_schedule":       {"Scan time (UTC)", "스캔 시각(UTC)"},
	"set_dashboard":      {"Dashboard", "대시보드"},
	"set_secrets":        {"Secret list permission", "Secret 목록 권한"},
	"set_network_policy": {"NetworkPolicy (API server only)", "NetworkPolicy(API 서버만)"},
	"set_exclude_self":   {"Leave out KubeSeek's own objects", "KubeSeek 자신의 객체 빼기"},
	"set_node_selector":  {"Node selector", "노드 고정"},
	"set_storage_class":  {"StorageClass", "StorageClass"},
	"set_group":          {"Group", "그룹"},
	"set_on":             {"on", "켬"},
	"set_off":            {"off", "끔"},
	"set_none":           {"none", "없음"},
	"set_default_class":  {"cluster default", "클러스터 기본"},

	"set_current":         {"Settings now:", "지금 설정:"},
	"set_how":             {"To change one, give its flag (for example kubeseek settings --no-secrets); all of them: kubeseek settings --help", "바꾸려면 그 플래그를 주세요(예: kubeseek settings --no-secrets). 전체: kubeseek settings --help"},
	"set_changes":         {"Settings to change:", "바꿀 설정:"},
	"set_delete":          {"Objects to delete:", "지울 리소스:"},
	"set_nothing":         {"Nothing to change: the settings are already so.", "바꿀 것이 없습니다. 이미 그 설정입니다."},
	"set_recreate_warn":   {"The volumes %s are deleted and made again: their scan results and server data are lost.", "볼륨 %s를 지웠다 다시 만듭니다. 그 안의 스캔 결과와 서버 데이터가 지워집니다."},
	"set_server_data":     {"The dashboard's data volume " + serverDataVolume + " stays (kubeseek uninstall --delete-results deletes it).", "대시보드 데이터 볼륨 " + serverDataVolume + "은 남깁니다(kubeseek uninstall --delete-results로 지움)."},
	"set_done":            {"Settings changed.", "설정을 바꿨습니다."},
	"set_next_scan":       {"The scheduled scan uses them from its next run.", "정기 스캔은 다음 실행부터 새 설정을 씁니다."},
	"e_set_both":          {"%s and %s cannot be combined", "%s와 %s는 함께 쓸 수 없습니다"},
	"e_set_recreate":      {"--recreate-volumes goes with --storage-class", "--recreate-volumes는 --storage-class와 함께 씁니다"},
	"e_set_not_installed": {"KubeSeek is not installed in this cluster (%s)", "이 클러스터에 KubeSeek이 설치되어 있지 않습니다(%s)"},
	"e_set_storage":       {"the volumes %s already exist with another StorageClass, which cannot change", "볼륨 %s가 이미 다른 StorageClass로 있고, 이것은 바꿀 수 없습니다"},
	"h_set_install":       {"Install it:\t%s", "설치:\t%s"},
	"h_set_recreate":      {"Make them again (their results are lost):\tkubeseek settings --storage-class %s --recreate-volumes", "다시 만들기(결과가 지워짐):\tkubeseek settings --storage-class %s --recreate-volumes"},
	"h_set_volume_busy":   {"A scan Job may still use the volume; when it ends, run the command again. Pods:\t%s", "스캔 Job이 아직 볼륨을 쓰고 있을 수 있습니다. 끝난 뒤 다시 실행하세요. Pod 확인:\t%s"},
}

// installState is what readInstall found in the cluster.
type installState struct {
	found   bool
	spec    installSpec
	volumes map[string]string // existing volume -> its storageClassName
}

type kubeItem struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
	Subjects []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"subjects"`
}

// parseItems reads kubectl get -o json: a List, one object or nothing.
func parseItems(out string) ([]kubeItem, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, nil
	}
	var l struct {
		Kind  string     `json:"kind"`
		Items []kubeItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		return nil, err
	}
	if l.Kind == "List" || strings.HasSuffix(l.Kind, "List") {
		return l.Items, nil
	}
	var one kubeItem
	if err := json.Unmarshal([]byte(out), &one); err != nil {
		return nil, err
	}
	return []kubeItem{one}, nil
}

// readInstall reads the settings of the install from its objects.
func (k *kube) readInstall(agentless bool) (installState, error) {
	st := installState{volumes: map[string]string{}}
	args := []string{"-n", installNamespace, "get", "cronjob/" + scanCronJob, "deployment/" + dashboardDeployment,
		"networkpolicy/" + networkPolicyName, "persistentvolumeclaim/" + resultsVolume, "persistentvolumeclaim/" + serverDataVolume,
		"clusterrolebinding/" + secretsListName, "--ignore-not-found", "-o", "json"}
	if agentless {
		args = []string{"get", "clusterrolebinding/" + readGroupBinding, "clusterrolebinding/" + secretsGroupBinding,
			"--ignore-not-found", "-o", "json"}
	}
	out, err := k.out(args...)
	if err != nil {
		return st, withHints(runtimeErr(errors.New(k.a.tf("e_cluster", err))), k.a.hint("h_context"))
	}
	items, err := parseItems(out)
	if err != nil {
		return st, runtimeErr(fmt.Errorf("kubectl get: %v", err))
	}
	s := &st.spec
	s.agentless = agentless
	for _, it := range items {
		switch it.Kind + "/" + it.Metadata.Name {
		case "ClusterRoleBinding/" + readGroupBinding:
			st.found = true
			for _, sub := range it.Subjects {
				if sub.Kind == "Group" {
					s.group = sub.Name
					break
				}
			}
		case "ClusterRoleBinding/" + secretsGroupBinding, "ClusterRoleBinding/" + secretsListName:
			s.secrets = true
		case "CronJob/" + scanCronJob:
			st.found = true
			var cj struct {
				Schedule    string `json:"schedule"`
				JobTemplate struct {
					Spec struct {
						Template struct {
							Spec struct {
								NodeSelector map[string]string `json:"nodeSelector"`
								Containers   []struct {
									Image string   `json:"image"`
									Args  []string `json:"args"`
								} `json:"containers"`
							} `json:"spec"`
						} `json:"template"`
					} `json:"spec"`
				} `json:"jobTemplate"`
			}
			if err := json.Unmarshal(it.Spec, &cj); err != nil {
				return st, runtimeErr(fmt.Errorf("cronjob/%s: %v", scanCronJob, err))
			}
			s.schedule = cj.Schedule
			ps := cj.JobTemplate.Spec.Template.Spec
			if len(ps.Containers) > 0 {
				s.image = ps.Containers[0].Image
				s.excludeSelf = slices.Contains(ps.Containers[0].Args, "--exclude-self")
			}
			if len(ps.NodeSelector) > 0 {
				s.nodeSelector = ps.NodeSelector
			}
		case "Deployment/" + dashboardDeployment:
			s.dashboard = true
		case "NetworkPolicy/" + networkPolicyName:
			s.networkPolicy = true
		case "PersistentVolumeClaim/" + resultsVolume, "PersistentVolumeClaim/" + serverDataVolume:
			var pv struct {
				StorageClassName string `json:"storageClassName"`
			}
			if err := json.Unmarshal(it.Spec, &pv); err != nil {
				return st, runtimeErr(fmt.Errorf("pvc/%s: %v", it.Metadata.Name, err))
			}
			st.volumes[it.Metadata.Name] = pv.StorageClassName
			if it.Metadata.Name == resultsVolume {
				s.storageClass = pv.StorageClassName
			}
		}
	}
	if s.group == "" {
		s.group = defaultGroup
	}
	return st, nil
}

// settingValues are the settings of s in the order they are shown.
func (a *app) settingValues(s installSpec) [][2]string {
	onOff := func(b bool) string { return a.t(map[bool]string{true: "set_on", false: "set_off"}[b]) }
	if s.agentless {
		return [][2]string{{a.t("set_group"), s.group}, {a.t("set_secrets"), onOff(s.secrets)}}
	}
	ns, class := a.t("set_none"), a.t("set_default_class")
	if len(s.nodeSelector) > 0 {
		ns = formatNodeSelectorPairs(s.nodeSelector)
	}
	if s.storageClass != "" {
		class = s.storageClass
	}
	schedule := s.schedule
	if when := a.describeCron(s.schedule, localZone(a.clock()).off); when != "" {
		schedule += " · " + when
	}
	return [][2]string{
		{a.t("set_image"), s.image}, {a.t("set_schedule"), schedule}, {a.t("set_dashboard"), onOff(s.dashboard)},
		{a.t("set_secrets"), onOff(s.secrets)}, {a.t("set_network_policy"), onOff(s.networkPolicy)},
		{a.t("set_exclude_self"), onOff(s.excludeSelf)}, {a.t("set_node_selector"), ns}, {a.t("set_storage_class"), class},
	}
}

// deletePermission is the can-i question for deleting target (kind/name).
func deletePermission(target string) permission {
	kind, _, _ := strings.Cut(target, "/")
	switch kind {
	case "clusterrolebinding":
		return permission{verb: "delete", resource: "clusterrolebindings.rbac.authorization.k8s.io"}
	case "clusterrole":
		return permission{verb: "delete", resource: "clusterroles.rbac.authorization.k8s.io"}
	case "deployment":
		return permission{verb: "delete", resource: "deployments.apps", namespaced: true}
	case "service":
		return permission{verb: "delete", resource: "services", namespaced: true}
	case "networkpolicy":
		return permission{verb: "delete", resource: "networkpolicies.networking.k8s.io", namespaced: true}
	default:
		return permission{verb: "delete", resource: "persistentvolumeclaims", namespaced: true}
	}
}

func (a *app) settingsCmd() *cobra.Command {
	var kubeconfig, context, image, schedule, storageClass, group string
	var agentless, yes, recreate, dryRun bool
	var nodeSelectors []string
	// on/off pairs: the flag that turns a setting on, the one that turns it off
	pairs := [][2]string{{"dashboard", "no-dashboard"}, {"secrets", "no-secrets"}, {"network-policy", "no-network-policy"},
		{"exclude-self", "no-exclude-self"}}
	toggles := map[string]*bool{}
	for _, p := range pairs {
		toggles[p[0]], toggles[p[1]] = new(bool), new(bool)
	}
	noNodeSelector := new(bool)
	inClusterOnly := []string{"image", "schedule", "dashboard", "no-dashboard", "network-policy", "no-network-policy",
		"exclude-self", "no-exclude-self", "node-selector", "no-node-selector", "storage-class", "recreate-volumes"}
	settingFlags := append([]string{"group", "secrets", "no-secrets"}, inClusterOnly...)
	c := &cobra.Command{
		Use:     "settings",
		Short:   a.t("settings_short"),
		Long:    a.t("settings_long"),
		Example: a.t("ex_settings"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			fs := c.Flags()
			if agentless {
				for _, n := range inClusterOnly {
					if fs.Changed(n) {
						return usageErr(errors.New(a.tf("e_agentless_flag", "--"+n)))
					}
				}
			} else if fs.Changed("group") {
				return usageErr(errors.New(a.t("e_group_needs_agentless")))
			}
			for _, p := range append(pairs, [2]string{"node-selector", "no-node-selector"}) {
				if fs.Changed(p[0]) && fs.Changed(p[1]) {
					return usageErr(errors.New(a.tf("e_set_both", "--"+p[0], "--"+p[1])))
				}
			}
			switch {
			case fs.Changed("image") && !validImage(image):
				return usageErr(errors.New(a.tf("e_image", image)))
			case fs.Changed("schedule") && !validSchedule(schedule):
				return withHints(usageErr(errors.New(a.tf("e_schedule", schedule))), a.hint("h_schedule"))
			case fs.Changed("storage-class") && !validStorageClass(storageClass):
				return usageErr(errors.New(a.tf("e_storage_class", storageClass)))
			case fs.Changed("recreate-volumes") && !fs.Changed("storage-class"):
				return usageErr(errors.New(a.t("e_set_recreate")))
			}
			if fs.Changed("group") {
				if ok, prefix := validGroup(group); !ok {
					if prefix != "" {
						return usageErr(errors.New(a.tf("e_group_reserved", group, prefix)))
					}
					return usageErr(errors.New(a.tf("e_group", group)))
				}
			}
			nodeSelector, bad, ok := parseNodeSelectors(nodeSelectors)
			if !ok {
				return usageErr(errors.New(a.tf("e_node_selector", bad)))
			}
			edit := slices.ContainsFunc(settingFlags, fs.Changed)
			cmd := "kubeseek settings"
			if agentless {
				cmd += " --agentless"
			}
			ask := a.interactive() && !yes
			if dryRun {
				ask = false
			}
			if edit && !ask && !yes && !dryRun {
				return withHints(usageErr(errors.New(a.t("e_confirm"))), a.hint("h_yes", cmd+" ..."))
			}
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			target, err := k.target()
			if err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, a.tf("inst_target", target))
			st, err := k.readInstall(agentless)
			if err != nil {
				return err
			}
			if !st.found {
				install := "kubeseek install --image IMAGE"
				if agentless {
					install = "kubeseek install --agentless"
				}
				return withHints(runtimeErr(errors.New(a.tf("e_set_not_installed", target))), a.hint("h_set_install", install))
			}
			cur := st.spec
			if !edit {
				fmt.Fprintln(a.stdout, a.t("set_current"))
				t := &table{}
				for _, v := range a.settingValues(cur) {
					t.add(v[0], v[1])
				}
				t.print(a.stdout, "  ")
				fmt.Fprintln(a.stdout)
				fmt.Fprintln(a.stdout, a.t("set_how"))
				return nil
			}

			next := cur
			next.nodeSelector = cur.nodeSelector
			set := map[string]*bool{"dashboard": &next.dashboard, "secrets": &next.secrets,
				"network-policy": &next.networkPolicy, "exclude-self": &next.excludeSelf}
			for _, p := range pairs {
				if fs.Changed(p[0]) {
					*set[p[0]] = *toggles[p[0]]
				}
				if fs.Changed(p[1]) {
					*set[p[0]] = !*toggles[p[1]]
				}
			}
			if fs.Changed("image") {
				next.image = image
			}
			if fs.Changed("schedule") {
				next.schedule = schedule
			}
			if fs.Changed("group") {
				next.group = group
			}
			if fs.Changed("node-selector") {
				next.nodeSelector = nodeSelector
			}
			if fs.Changed("no-node-selector") && *noNodeSelector {
				next.nodeSelector = nil
			}
			if fs.Changed("storage-class") {
				next.storageClass = storageClass
			}

			t := &table{}
			before, after := a.settingValues(cur), a.settingValues(next)
			for i := range before {
				if before[i][1] != after[i][1] {
					t.add(before[i][0], before[i][1], "→", after[i][1])
				}
			}
			if len(t.rows) == 0 {
				fmt.Fprintln(a.stdout, a.t("set_nothing"))
				return nil
			}

			// what the new settings leave out
			var drop, keptRoles []string
			dropSecrets := func(binding, other string) error {
				drop = append(drop, "clusterrolebinding/"+binding)
				used, err := k.clusterRoleBindingExists(other)
				if err != nil {
					return err
				}
				if used {
					keptRoles = append(keptRoles, "clusterrole/"+secretsListName)
				} else {
					drop = append(drop, "clusterrole/"+secretsListName)
				}
				return nil
			}
			if cur.secrets && !next.secrets {
				binding, other := secretsListName, secretsGroupBinding
				if agentless {
					binding, other = secretsGroupBinding, secretsListName
				}
				if err := dropSecrets(binding, other); err != nil {
					return err
				}
			}
			if cur.dashboard && !next.dashboard {
				drop = append(drop, "deployment/"+dashboardDeployment, "service/"+dashboardService)
			}
			if cur.networkPolicy && !next.networkPolicy {
				drop = append(drop, "networkpolicy/"+networkPolicyName)
			}
			// a volume's StorageClass cannot change: it is made again
			var recreateVols, first []string
			if fs.Changed("storage-class") {
				for _, v := range []string{resultsVolume, serverDataVolume} {
					if class, ok := st.volumes[v]; ok && class != next.storageClass {
						recreateVols = append(recreateVols, v)
					}
				}
				if len(recreateVols) > 0 && !recreate {
					return withHints(usageErr(errors.New(a.tf("e_set_storage", strings.Join(recreateVols, ", ")))),
						a.hint("h_set_recreate", next.storageClass))
				}
				if len(recreateVols) > 0 && cur.dashboard {
					first = append(first, "deployment/"+dashboardDeployment)
				}
				for _, v := range recreateVols {
					first = append(first, "persistentvolumeclaim/"+v)
				}
			}

			ps := installPermissions(next)
			seen := map[string]bool{}
			for _, d := range append(append([]string{}, first...), drop...) {
				p := deletePermission(d)
				if key := p.verb + " " + p.resource; !seen[key] {
					seen[key] = true
					ps = append(ps, p)
				}
			}
			miss, err := k.missing(ps)
			if err != nil {
				return err
			}
			if len(miss) > 0 {
				adminHint := a.hint("h_admin")
				if agentless {
					adminHint = a.hint("h_admin_agentless")
				}
				return withHints(runtimeErr(errors.New(a.tf("e_permissions", strings.Join(miss, ", ")))), adminHint)
			}

			fmt.Fprintln(a.stdout, a.t("set_changes"))
			t.print(a.stdout, "  ")
			fmt.Fprintln(a.stdout)
			if gone := append(append([]string{}, first...), drop...); len(gone) > 0 {
				fmt.Fprintln(a.stdout, a.t("set_delete"))
				for _, d := range gone {
					fmt.Fprintln(a.stdout, "  "+d)
				}
				if len(keptRoles) > 0 {
					key := "uninst_roles_kept_agentless"
					if agentless {
						key = "uninst_roles_kept_incluster"
					}
					fmt.Fprintln(a.stdout, a.tf(key, strings.Join(keptRoles, ", ")))
				}
				if cur.dashboard && !next.dashboard && len(recreateVols) == 0 {
					fmt.Fprintln(a.stdout, a.t("set_server_data"))
				}
				fmt.Fprintln(a.stdout)
			}
			if cur.secrets && !next.secrets {
				fmt.Fprintln(a.stdout, a.c(cYellow, a.t("grant_no_secrets")))
			}
			if !cur.secrets && next.secrets {
				fmt.Fprintln(a.stdout, a.c(cYellow, a.t("grant_secrets")))
			}
			if len(recreateVols) > 0 {
				fmt.Fprintln(a.stdout, a.c(cYellow, a.tf("set_recreate_warn", strings.Join(recreateVols, ", "))))
			}
			if !agentless && fs.Changed("storage-class") {
				if note := k.storageNote(next); note != "" {
					fmt.Fprintln(a.stdout, a.c(cYellow, note))
				}
			}
			if dryRun {
				return nil
			}
			if ask && !a.prompter().yes(a.t("q_continue"), false) {
				fmt.Fprintln(a.stdout, a.t("cancelled"))
				return nil
			}

			if len(first) > 0 {
				args := append([]string{"-n", installNamespace, "delete", "--ignore-not-found", "--wait=true", "--timeout=2m"}, first...)
				if err := k.stream(nil, args...); err != nil {
					return withHints(err, a.hint("h_set_volume_busy", k.line("-n", installNamespace, "get", "pods")))
				}
			}
			y, err := renderManifests(next)
			if err != nil {
				return runtimeErr(err)
			}
			if err := k.stream(strings.NewReader(y), "apply", "--server-side", "--field-manager=kubeseek", "--force-conflicts", "-f", "-"); err != nil {
				return err
			}
			if len(drop) > 0 {
				args := append([]string{"delete", "--ignore-not-found"}, drop...)
				if !agentless {
					args = append([]string{"-n", installNamespace}, args...)
				}
				if err := k.stream(nil, args...); err != nil {
					return err
				}
			}
			if next.dashboard {
				if err := a.waitDashboard(k); err != nil {
					return err
				}
			}
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, a.c(cGreen, a.t("set_done")))
			if !agentless {
				fmt.Fprintln(a.stdout, a.t("set_next_scan"))
			}
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "agentless", "", "f_set_agentless", &agentless)
	a.own(fs, basic, "yes", "y", "f_yes_settings", &yes)
	a.own(fs, basic, "dry-run", "", "f_set_dry_run", &dryRun)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	a.own(fs, basic, "secrets", "", "f_set_secrets", toggles["secrets"])
	a.own(fs, basic, "no-secrets", "", "f_set_no_secrets", toggles["no-secrets"])
	a.own(fs, basic, "image", "", "f_set_image", &image)
	a.own(fs, basic, "schedule", "", "f_set_schedule", &schedule)
	a.own(fs, basic, "dashboard", "", "f_set_dashboard", toggles["dashboard"])
	a.own(fs, basic, "no-dashboard", "", "f_set_no_dashboard", toggles["no-dashboard"])
	a.own(fs, advanced, "network-policy", "", "f_set_network_policy", toggles["network-policy"])
	a.own(fs, advanced, "no-network-policy", "", "f_set_no_network_policy", toggles["no-network-policy"])
	a.own(fs, advanced, "exclude-self", "", "f_set_exclude_self", toggles["exclude-self"])
	a.own(fs, advanced, "no-exclude-self", "", "f_set_no_exclude_self", toggles["no-exclude-self"])
	a.own(fs, advanced, "node-selector", "", "f_set_node_selector", &nodeSelectors)
	a.own(fs, advanced, "no-node-selector", "", "f_set_no_node_selector", noNodeSelector)
	a.own(fs, advanced, "storage-class", "", "f_set_storage_class", &storageClass)
	a.own(fs, advanced, "recreate-volumes", "", "f_set_recreate", &recreate)
	a.own(fs, advanced, "group", "", "f_set_group", &group)
	return c
}
