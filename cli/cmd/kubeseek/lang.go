package main

import (
	"fmt"
	"strings"
)

// detectLang picks the language of help, errors and the terminal summary:
// --lang, KUBESEEK_LANG, the language picked on the first screen
// (langpref.go), LC_ALL, LC_MESSAGES, LANG, the Windows UI language, else
// English. An unknown value is English.
func detectLang(args []string, getenv func(string) string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--lang="); ok {
			return normLang(v)
		}
		if a == "--lang" && i+1 < len(args) {
			return normLang(args[i+1])
		}
	}
	if v := getenv("KUBESEEK_LANG"); v != "" {
		return normLang(v)
	}
	if v := savedLang(getenv); v != "" {
		return v
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(k); v != "" {
			return normLang(v)
		}
	}
	if v := osUILang(); v != "" {
		return v
	}
	return "en"
}

func normLang(v string) string {
	if strings.HasPrefix(strings.ToLower(v), "ko") {
		return "ko"
	}
	return "en"
}

// messages holds every user-facing text of the kubeseek front end, in
// English and Korean. TestMessages checks both are filled.
var messages = map[string][2]string{
	// help structure
	"usage":           {"Usage:", "사용법:"},
	"commands":        {"Commands:", "명령:"},
	"flags":           {"Flags:", "플래그:"},
	"advanced_flags":  {"Advanced flags:", "고급 플래그:"},
	"global_flags":    {"Global flags:", "전역 플래그:"},
	"examples":        {"Examples:", "예:"},
	"flags_word":      {"flags", "플래그"},
	"command_word":    {"command", "명령"},
	"default_value":   {"(default: %s)", "(기본: %s)"},
	"more_help":       {"Use \"%s <command> --help\" for more about a command.", "명령별 설명: %s <명령> --help"},
	"help_for":        {"help for %s", "%s 도움말"},
	"lang_flag":       {"language of help, errors and summary", "도움말·오류·요약 언어"},
	"error":           {"Error", "오류"},
	"see_help":        {"See \"%s --help\".", "사용법: %s --help"},
	"group_scan":      {"Scan commands:", "스캔 명령:"},
	"group_install":   {"Install commands:", "설치 명령:"},
	"group_scenarios": {"Scenarios:", "시나리오:"},
	"group_other":     {"Other commands:", "기타 명령:"},

	// commands
	"root_short": {"Find Kubernetes attack paths that the cluster configuration allows",
		"클러스터 구성이 허용하는 Kubernetes 공격 경로를 찾습니다"},
	"banner_tag":      {"Kubernetes attack path analysis tool", "Kubernetes 공격 경로 분석 도구"},
	"start_title":     {"Get started:", "시작하기:"},
	"start_scan":      {"Scan the cluster of the current context", "현재 context의 클러스터 스캔"},
	"start_report":    {"Show saved results again", "저장한 결과 다시 보기"},
	"start_scenarios": {"List the scenarios", "시나리오 목록 보기"},
	"start_install":   {"Install scheduled scans in the cluster", "클러스터에 정기 스캔 설치"},

	// install, uninstall
	"install_short": {"Install KubeSeek's scheduled scan in the cluster (with kubectl)", "클러스터에 KubeSeek 정기 스캔 설치(kubectl 사용)"},
	"install_long": {"Install KubeSeek in the cluster of the current context: the kubeseek namespace, a service account\n" +
		"with read access, a results volume and a daily scan (CronJob). kubeseek makes the manifests of\n" +
		"deploy/ and kubectl applies them, so kubectl and the right to create cluster roles are needed.\n" +
		"Run it again to update (a new --image, say).\n\n" +
		"With --dashboard (asked when not given) the dashboard server runs in the cluster too, as the same\n" +
		"service account, with its own data volume; kubeseek dashboard opens it. It needs about 2 GB of memory.\n\n" +
		"KubeSeek publishes no image: build it from the repository's Dockerfile and push it to your registry.\n" +
		"With --agentless, install only read access for outside scans (no image or workloads): the\n" +
		"read-only ClusterRoles bound to a group and to the service account kubeseek-reader, and write a kubeconfig\n" +
		"with an expiring token of it (asked at a terminal; not for an EKS sign-in, which uses the group).\n" +
		"Before anything is written, kubeseek checks your permissions, shows what it will create and asks.",
		"현재 context의 클러스터에 KubeSeek을 설치합니다: kubeseek 네임스페이스, 읽기 권한을 가진 서비스 계정,\n" +
			"결과 볼륨, 매일 도는 스캔(CronJob). kubeseek가 deploy/의 매니페스트를 만들고 kubectl이 적용하므로\n" +
			"kubectl과 클러스터 역할을 만들 권한이 필요합니다. 다시 실행하면 갱신합니다(새 --image 등).\n\n" +
			"--dashboard를 주면(주지 않으면 묻습니다) 대시보드 서버도 같은 서비스 계정으로 클러스터에서 돌고,\n" +
			"데이터 볼륨을 따로 씁니다. kubeseek dashboard로 엽니다. 메모리가 2GB쯤 필요합니다.\n\n" +
			"KubeSeek은 이미지를 배포하지 않습니다. 저장소의 Dockerfile로 빌드해 자기 레지스트리에 올리세요.\n" +
			"--agentless를 주면 외부 스캔용 읽기 권한만 설치합니다(이미지·워크로드 없음). 읽기 전용\n" +
			"ClusterRole을 그룹과 서비스 계정 kubeseek-reader에 연결하고, 그 계정의 만료 있는 토큰으로 kubeconfig\n" +
			"파일을 씁니다(터미널에서는 물어봄. EKS 로그인이면 그룹을 쓰므로 쓰지 않음).\n" +
			"쓰기 전에 권한을 확인하고, 무엇을 만들지 보여 준 뒤 묻습니다."},
	"ex_install": {"  # Build the image and install\n  docker build -t registry.example.com/kubeseek:1 .\n  docker push registry.example.com/kubeseek:1\n  kubeseek install --image registry.example.com/kubeseek:1\n\n  # Agentless: install only read access for a group, for outside scans (e.g. EKS)\n  kubeseek install --agentless\n\n  # Only print the YAML (review, GitOps)\n  kubeseek install --image registry.example.com/kubeseek:1 --dry-run > kubeseek.yaml\n\n  # No questions (CI), with the Secret list, first scan right away\n  kubeseek install --image registry.example.com/kubeseek:1 --yes --secrets --scan-now\n\n  # With the dashboard, on a cluster without a default StorageClass\n  kubeseek install --image registry.example.com/kubeseek:1 --dashboard --storage-class local-path",
		"  # 이미지 빌드 후 설치\n  docker build -t registry.example.com/kubeseek:1 .\n  docker push registry.example.com/kubeseek:1\n  kubeseek install --image registry.example.com/kubeseek:1\n\n  # 에이전트리스: 외부 스캔(EKS 등)을 위한 그룹 읽기 권한만 설치\n  kubeseek install --agentless\n\n  # YAML만 출력(검토, GitOps)\n  kubeseek install --image registry.example.com/kubeseek:1 --dry-run > kubeseek.yaml\n\n  # 묻지 않고 Secret 목록 권한과 함께 설치하고 첫 스캔 바로 실행(CI)\n  kubeseek install --image registry.example.com/kubeseek:1 --yes --secrets --scan-now\n\n  # 대시보드와 함께, 기본 StorageClass가 없는 클러스터\n  kubeseek install --image registry.example.com/kubeseek:1 --dashboard --storage-class local-path"},
	"uninstall_short": {"Remove what kubeseek install created (with kubectl)", "kubeseek install이 만든 것 삭제(kubectl 사용)"},
	"uninstall_long": {"Delete what kubeseek install made. At a terminal it shows what of KubeSeek is in the cluster and asks\n" +
		"first whether to delete all of it, back to before the install (scan results and the kubeseek namespace\n" +
		"included); else it asks part by part: the scheduled scan, the dashboard, the read access for outside\n" +
		"scans, the scan results volume, the dashboard data volume, then the namespace once nothing stays in it.\n" +
		"ClusterRoles go when nothing that stays uses them.\n\n" +
		"With flags (or --yes) nothing is asked part by part: --yes deletes the in-cluster install and keeps the\n" +
		"volumes and the namespace, --delete-results deletes them too, --agentless deletes only the read access\n" +
		"(ending every token kubeseek access gave) and --all deletes everything.",
		"kubeseek install이 만든 것을 지웁니다. 터미널에서는 클러스터에 있는 KubeSeek 리소스를 보여 주고, 먼저 모두 지워\n" +
			"설치 전 상태로 돌릴지 묻습니다(스캔 결과와 kubeseek 네임스페이스까지). 아니라고 하면 하나씩 묻습니다: 정기\n" +
			"스캔, 대시보드, 외부 스캔용 읽기 권한, 스캔 결과 볼륨, 대시보드 데이터 볼륨, 그리고 안에 남는 것이 없으면\n" +
			"네임스페이스. ClusterRole은 남는 것이 쓰지 않을 때 지웁니다.\n\n" +
			"플래그(또는 --yes)를 주면 하나씩 묻지 않습니다. --yes는 클러스터 안 설치를 지우고 볼륨과 네임스페이스는\n" +
			"남기며, --delete-results는 그것까지, --agentless는 읽기 권한만(kubeseek access로 준 토큰도 모두 끊김),\n" +
			"--all은 전부 지웁니다."},
	"ex_uninstall": {"  # Asked part by part (at a terminal)\n  kubeseek uninstall\n\n  # Everything, back to before the install, without questions\n  kubeseek uninstall --all --yes\n\n  # Only the read access for outside scans\n  kubeseek uninstall --agentless\n\n  # The in-cluster install and its results\n  kubeseek uninstall --delete-results",
		"  # 하나씩 물어보며(터미널)\n  kubeseek uninstall\n\n  # 묻지 않고 전부, 설치 전 상태로\n  kubeseek uninstall --all --yes\n\n  # 외부 스캔용 읽기 권한만\n  kubeseek uninstall --agentless\n\n  # 클러스터 안 설치와 그 결과까지\n  kubeseek uninstall --delete-results"},
	"f_agentless":           {"install only read access for outside scans and save its kubeconfig (no workloads)", "외부 스캔용 읽기 권한만 설치하고 그 kubeconfig를 저장(워크로드 없음)"},
	"f_agentless_uninstall": {"remove only the read access for outside scans (bindings, service account), ending its tokens; the namespace too when nothing else is in it", "외부 스캔용 읽기 권한(바인딩, 서비스 계정)만 삭제, 나눠 준 토큰도 못 쓰게 됨. 안에 다른 것이 없으면 네임스페이스도"},
	"f_group":               {"Kubernetes group bound by --agentless", "--agentless로 바인딩할 Kubernetes 그룹 이름"},
	"f_node_selector":       {"schedule scan and dashboard Pods on nodes with this label (KEY=VALUE, repeatable)", "스캔·대시보드 Pod를 이 라벨이 있는 노드에 고정(KEY=VALUE, 반복 가능)"},
	"f_image":               {"image holding kubeseek, scenario-engine and kubeseek-collector (built from the Dockerfile); required unless --agentless (at a terminal it is asked)", "kubeseek, scenario-engine, kubeseek-collector가 든 이미지(Dockerfile로 빌드); --agentless가 아니면 필수(터미널에서는 없으면 물음)"},
	"f_yes_install":         {"do not ask: install with the flags' values. The Secret list is still asked unless --secrets or --no-secrets is given", "묻지 않고 플래그 값으로 설치. Secret 목록 권한은 --secrets나 --no-secrets가 없으면 그래도 물음"},
	"f_yes_uninstall":       {"do not ask: delete the in-cluster install (or what --agentless, --delete-results, --all say)", "묻지 않고 삭제: 클러스터 안 설치(또는 --agentless, --delete-results, --all이 정한 것)"},
	"f_dry_run":             {"print the YAML instead of applying it (kubectl not needed)", "적용하지 않고 YAML만 출력(kubectl 필요 없음)"},
	"f_kubectl_config":      {"kubeconfig file kubectl uses (default: KUBECONFIG, else ~/.kube/config)", "kubectl이 쓸 kubeconfig 파일(기본: KUBECONFIG, 아니면 ~/.kube/config)"},
	"f_kubectl_context":     {"kubeconfig context (default: current context)", "kubeconfig context(기본: 현재 context)"},
	"f_schedule":            {"when the scan runs: cron, UTC", "스캔 시각: cron, UTC"},
	"f_secrets":             {"grant the Secret list permission (with neither this nor --no-secrets, it is asked, even with --yes)", "Secret 목록 권한 주기(이것과 --no-secrets가 모두 없으면 --yes여도 물음)"},
	"f_no_secrets":          {"leave out the Secret list permission: most attack paths stay undetermined, so paths that hold may go undetected", "Secret 목록 권한 빼기: 공격 경로 대부분이 판단 불가로 남아 성립하는 경로도 탐지하지 못할 수 있음"},
	"f_network_policy":      {"add a NetworkPolicy that lets the scan reach the API server only", "스캔이 API 서버에만 나가게 하는 NetworkPolicy 추가"},
	"f_delete_results":      {"also delete the results volume and the kubeseek namespace", "결과 볼륨과 kubeseek 네임스페이스까지 삭제"},
	"inst_target":           {"Cluster: %s", "대상 클러스터: %s"},
	"inst_mode_agentless":   {"Mode: agentless (read-only ClusterRoles, group and service account bindings only)", "방식: 에이전트리스(읽기 전용 ClusterRole, 그룹·서비스 계정 바인딩만)"},
	"inst_group":            {"Group: %s", "그룹: %s"},
	"inst_image":            {"Image: %s", "이미지: %s"},
	"inst_schedule":         {"Scheduled scan: %s (cron, UTC)", "정기 스캔: %s (cron, UTC)"},
	"inst_node_selector":    {"Node selector: %s", "노드 선택기: %s"},
	"warn_ebs_csi_missing": {"Warning: the StorageClass uses AWS EBS, but CSIDriver ebs.csi.aws.com is missing. Volumes will stay Pending until the Amazon EBS CSI driver add-on (aws-ebs-csi-driver) and its IAM role are installed.",
		"경고: StorageClass가 AWS EBS를 쓰지만 CSIDriver ebs.csi.aws.com이 없습니다. Amazon EBS CSI 드라이버 애드온(aws-ebs-csi-driver)과 IAM 역할이 없으면 볼륨이 Pending으로 남습니다."},
	"warn_fargate_ebs": {"Warning: Pod(s) %s are scheduled on EKS Fargate nodes, which cannot mount EBS volumes. Pin KubeSeek to EC2 nodes with --node-selector KEY=VALUE.",
		"경고: Pod %s이(가) EKS Fargate 노드에 배치되었습니다. Fargate 노드는 EBS 볼륨을 붙일 수 없으므로 --node-selector KEY=VALUE로 EC2 노드에 고정하세요."},
	"h_fargate_ebs": {"Fargate node (%s):\tEBS volumes cannot mount on Fargate; reinstall with --node-selector KEY=VALUE targeting EC2 nodes",
		"Fargate 노드(%s):\tFargate에서는 EBS 볼륨을 붙일 수 없으므로 EC2 노드를 가리키는 --node-selector KEY=VALUE로 다시 설치하세요"},
	"inst_update":                 {"KubeSeek is already installed here: the objects below are updated.", "이미 설치되어 있습니다. 아래 리소스를 갱신합니다."},
	"inst_resources":              {"Objects to create or update:", "만들거나 갱신할 리소스:"},
	"inst_grants":                 {"Permissions of the kubeseek service account:", "kubeseek 서비스 계정에 주는 권한:"},
	"inst_grants_group":           {"Permissions of group %s and service account kubeseek/kubeseek-reader:", "그룹 %s와 서비스 계정 kubeseek/kubeseek-reader에 주는 권한:"},
	"grant_read":                  {"kubeseek-read: get and list of the cluster's objects, Secrets excepted", "kubeseek-read: 클러스터 오브젝트 get·list (Secret 제외)"},
	"grant_secrets":               {"kubeseek-secrets-list: list Secrets in every namespace. It asks for metadata only, but this permission can read their values", "kubeseek-secrets-list: 모든 네임스페이스의 Secret 목록. 메타데이터만 요청하지만, 이 권한으로는 값도 읽을 수 있습니다"},
	"grant_no_secrets":            {"No Secret list: most attack paths stay undetermined, so paths that hold may go undetected", "Secret 목록 권한 없음: 공격 경로 대부분이 판단 불가로 남아, 성립하는 경로도 탐지하지 못할 수 있습니다"},
	"warn_no_secrets":             {"Warning: if you answer no, most attack paths stay undetermined and KubeSeek may not detect paths that hold.", "경고: 아니요를 고르면 공격 경로 대부분이 판단 불가로 남아, 성립하는 경로도 탐지하지 못할 수 있습니다."},
	"q_secrets":                   {"Let KubeSeek list Secrets? (no default: answer y or n)", "Secret 목록 권한을 줄까요? (기본값 없음: y나 n으로 답하세요)"},
	"warn_secrets_dry_run":        {"Note: this YAML grants the Secret list. Give --no-secrets to leave it out (then most attack paths stay undetermined).", "참고: 이 YAML에는 Secret 목록 권한이 들어 있습니다. 빼려면 --no-secrets를 주세요(그러면 공격 경로 대부분이 판단 불가로 남습니다)."},
	"q_schedule":                  {"Scan schedule (cron, UTC) [%s]:", "정기 스캔 시각(cron, UTC) [%s]:"},
	"q_scan_now":                  {"Run the first scan right after installing?", "설치가 끝나면 첫 스캔을 바로 돌릴까요?"},
	"f_scan_now":                  {"run the first scan right after installing (asked when not given)", "설치가 끝나면 첫 스캔을 바로 실행(주지 않으면 물음)"},
	"inst_scan_now":               {"First scan: right after installing", "첫 스캔: 설치 직후 바로"},
	"inst_scan_later":             {"First scan: at the next scheduled time", "첫 스캔: 다음 정기 스캔 시각에"},
	"inst_scan_started":           {"Started the first scan: Job %s", "첫 스캔을 시작했습니다: Job %s"},
	"warn_scan_now":               {"Warning: could not start the first scan (%v). KubeSeek is installed; run the command below.", "경고: 첫 스캔을 시작하지 못했습니다(%v). 설치는 끝났으니 아래 명령으로 돌리세요."},
	"q_continue":                  {"Continue?", "계속할까요?"},
	"cancelled":                   {"Cancelled: nothing was changed.", "취소했습니다. 아무것도 바꾸지 않았습니다."},
	"inst_done":                   {"Installed.", "설치했습니다."},
	"next_steps":                  {"Next:", "다음 단계:"},
	"next_first":                  {"First scan now", "첫 스캔 바로 실행"},
	"next_logs":                   {"Watch it", "진행 보기"},
	"next_results":                {"Get the results", "결과 가져오기"},
	"next_remove":                 {"Remove", "삭제"},
	"next_eks_auth_mode":          {"Check EKS auth mode", "EKS 인증 모드 확인"},
	"next_eks_access_entry":       {"Map IAM role (API mode)", "IAM 역할 연결(API 모드)"},
	"next_eks_kubeconfig":         {"Prepare kubeconfig", "kubeconfig 설정"},
	"next_eks_scan":               {"Scan from outside", "외부에서 스캔"},
	"next_eks_configmap_note":     {"If the EKS authenticationMode is CONFIG_MAP, map the IAM role to group %s in kube-system/aws-auth instead of create-access-entry.", "EKS authenticationMode가 CONFIG_MAP이면 create-access-entry 대신 kube-system/aws-auth의 mapRoles에 그룹 %s을(를) 넣으세요."},
	"uninst_delete":               {"To delete (those that exist):", "삭제할 리소스(있는 것만):"},
	"uninst_roles_kept_incluster": {"Kept because the in-cluster install still uses them: %s", "인클러스터가 계속 쓰므로 남깁니다: %s"},
	"uninst_roles_kept_agentless": {"Kept because the agentless group bindings still use them: %s", "에이전트리스 그룹 바인딩이 계속 쓰므로 남깁니다: %s"},
	"uninst_results_kept": {"The volumes kubeseek-results (scan results) and kubeseek-server-data (dashboard data) and the kubeseek namespace stay (--delete-results deletes them).",
		"볼륨 kubeseek-results(스캔 결과)와 kubeseek-server-data(대시보드 데이터), kubeseek 네임스페이스는 남깁니다(--delete-results로 삭제)."},
	"uninst_results_gone": {"The kubeseek namespace goes too, with the results volume and every scan result in it.",
		"kubeseek 네임스페이스도 지웁니다. 결과 볼륨과 그 안의 스캔 결과가 모두 사라집니다."},
	"uninst_done":             {"Removed.", "삭제했습니다."},
	"why_secrets":             {"needed to grant it to KubeSeek; or --no-secrets", "KubeSeek에 주려면 본인에게도 필요; 또는 --no-secrets"},
	"e_agentless_flag":        {"%s cannot be combined with --agentless", "%s는 --agentless와 함께 쓸 수 없습니다"},
	"e_group_needs_agentless": {"--group requires --agentless", "--group은 --agentless와 함께 써야 합니다"},
	"e_group":                 {"%q is not a valid group name", "%q은(는) 올바른 그룹 이름이 아닙니다"},
	"e_group_reserved":        {"%q starts with reserved prefix %q (rejected by EKS access entries)", "%q은(는) 예약 접두어 %q로 시작해 쓸 수 없습니다(EKS 액세스 항목에서 거부)"},
	"e_node_selector":         {"%q is not a valid KEY=VALUE node selector", "%q은(는) 올바른 KEY=VALUE 노드 선택기가 아닙니다"},
	"e_no_image":              {"--image is required: KubeSeek publishes no image", "--image가 필요합니다. KubeSeek은 이미지를 배포하지 않습니다"},
	"e_image":                 {"%q is not an image name", "%q은(는) 이미지 이름이 아닙니다"},
	"e_schedule":              {"%q is not a cron schedule (five fields, or @daily and the like)", "%q은(는) cron 일정이 아닙니다(필드 다섯 개, 또는 @daily 등)"},
	"e_confirm":               {"cannot ask for confirmation here (not a terminal)", "여기서는 확인을 물을 수 없습니다(터미널이 아님)"},
	"e_secrets_choice":        {"choose whether to grant the Secret list: give --secrets or --no-secrets (it cannot be asked here: not a terminal)", "Secret 목록 권한을 줄지 정하세요: --secrets나 --no-secrets를 주세요(여기서는 물을 수 없습니다: 터미널이 아님)"},
	"e_secrets_both":          {"--secrets and --no-secrets cannot be combined", "--secrets와 --no-secrets는 함께 쓸 수 없습니다"},
	"h_secrets_yes":           {"With the Secret list:\t%s --yes --secrets", "Secret 목록 권한과 함께:\t%s --yes --secrets"},
	"h_secrets_no":            {"Without it (most attack paths stay undetermined):\t%s --yes --no-secrets", "빼고(공격 경로 대부분이 판단 불가로 남음):\t%s --yes --no-secrets"},
	"e_no_context":            {"kubectl has no cluster to use: %v", "kubectl이 쓸 클러스터가 없습니다: %v"},
	"e_cluster":               {"cannot check permissions in the cluster: %v", "클러스터에서 권한을 확인할 수 없습니다: %v"},
	"e_permissions":           {"you lack permissions install needs: %s", "설치에 필요한 권한이 없습니다: %s"},
	"e_kubectl_failed":        {"kubectl failed (exit %d); its message is above", "kubectl이 실패했습니다(종료 코드 %d). 위의 메시지를 보세요"},
	"h_image_build":           {"Build it:\tdocker build -t REGISTRY/kubeseek:TAG .   (repository root)", "빌드:\tdocker build -t REGISTRY/kubeseek:TAG .   (저장소 최상위에서)"},
	"h_image_flag":            {"Then:\tkubeseek install --image REGISTRY/kubeseek:TAG", "그다음:\tkubeseek install --image REGISTRY/kubeseek:TAG"},
	"h_schedule":              {"Example:\t--schedule \"0 3 * * *\"   (daily 03:00 UTC)", "예:\t--schedule \"0 3 * * *\"   (매일 03:00 UTC)"},
	"h_yes":                   {"Without questions:\t%s --yes", "묻지 않고 실행:\t%s --yes"},
	"h_dry_run":               {"YAML only:\tkubeseek install --image IMAGE --dry-run", "YAML만 받기:\tkubeseek install --image IMAGE --dry-run"},
	"h_dry_run_agentless":     {"YAML only:\tkubeseek install --agentless --dry-run", "YAML만 받기:\tkubeseek install --agentless --dry-run"},
	"h_kubectl":               {"Install kubectl:\thttps://kubernetes.io/docs/tasks/tools/ (or set KUBESEEK_KUBECTL to its path)", "kubectl 설치:\thttps://kubernetes.io/docs/tasks/tools/ (또는 KUBESEEK_KUBECTL에 경로 지정)"},
	"h_kubectl_windows":       {"Install kubectl:\twinget install -e --id Kubernetes.kubectl", "kubectl 설치:\twinget install -e --id Kubernetes.kubectl"},
	"h_kubectl_darwin":        {"Install kubectl:\tbrew install kubectl", "kubectl 설치:\tbrew install kubectl"},
	"h_kubectl_linux": {"Install kubectl:\tcurl -LO \"https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/%s/kubectl\" && sudo install -m 0755 kubectl /usr/local/bin/kubectl",
		"kubectl 설치:\tcurl -LO \"https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/%s/kubectl\" && sudo install -m 0755 kubectl /usr/local/bin/kubectl"},
	"h_kubectl_skew_pkg": {"Version:\tuse a kubectl within one minor version of the cluster; this command installs the latest",
		"버전:\t클러스터와 마이너 버전 차이가 1 이하인 kubectl을 쓰세요. 이 명령은 최신 버전을 설치합니다"},
	"h_kubectl_skew_linux": {"Version:\tuse a kubectl within one minor version of the cluster; for another one put it (e.g. v1.30.6) in place of $(curl ...)",
		"버전:\t클러스터와 마이너 버전 차이가 1 이하인 kubectl을 쓰세요. 다른 버전은 $(curl ...) 자리에 적습니다(예: v1.30.6)"},
	"h_kubectl_more":    {"Other ways:\thttps://kubernetes.io/docs/tasks/tools/ (or set KUBESEEK_KUBECTL to its path)", "다른 방법:\thttps://kubernetes.io/docs/tasks/tools/ (또는 KUBESEEK_KUBECTL에 경로 지정)"},
	"h_context":         {"Check:\tkubectl config get-contexts", "확인:\tkubectl config get-contexts"},
	"h_admin":           {"Ask a cluster admin to run it, or:\tkubeseek install --image IMAGE --dry-run", "클러스터 관리자에게 실행을 부탁하거나:\tkubeseek install --image IMAGE --dry-run"},
	"h_admin_agentless": {"Ask a cluster admin to run it, or:\tkubeseek install --agentless --dry-run", "클러스터 관리자에게 실행을 부탁하거나:\tkubeseek install --agentless --dry-run"},
	"start_more":        {"All commands and flags: %s", "전체 명령과 플래그: %s"},
	"root_long": {"KubeSeek finds the Kubernetes attack paths that a cluster's configuration allows.\nIt collects with GET requests only and evaluates offline.",
		"KubeSeek은 클러스터 구성이 허용하는 Kubernetes 공격 경로를 찾습니다.\n수집은 GET 요청만 쓰고, 판정은 오프라인으로 합니다."},
	"ex_root": {"  # Scan the cluster of the current context\n  kubeseek scan\n\n  # Collect and scan separately\n  kubeseek collect -o snap/\n  kubeseek scan snap/\n\n  # Make an HTML report from saved results\n  kubeseek report kubeseek-results/<dir> --format html",
		"  # 현재 context의 클러스터 스캔\n  kubeseek scan\n\n  # 수집과 스캔을 따로\n  kubeseek collect -o snap/\n  kubeseek scan snap/\n\n  # 저장한 결과로 HTML 보고서 만들기\n  kubeseek report kubeseek-results/<디렉터리> --format html"},
	"scan_short": {"Scan a cluster (or a saved collection) and print a summary", "클러스터(또는 저장한 수집본)를 스캔하고 요약 출력"},
	"scan_long": {"Without DIR: collect the cluster through the API (GET only), evaluate the scenarios offline and write the results to a new directory.\nWith DIR: scan the collection saved in DIR (kubeseek collect), without the cluster; the report goes into DIR, or into -o DIR.\n\nWrites into the results directory:\n  snapshot.json, supplement.json   what was collected\n  report.json                      the verdicts\n  action-recommendations.json      what to fix first, per path that holds (not with --no-recommend)\n  report.html                      with --html\n  admission-probes.json            with --probe-admission\n\nA directory that already holds report.json is not overwritten.\n\nThe action recommendation ranks, for every path that holds, the fixes of its fix points by four criteria (risk, service impact, blocking effect, ease) and those of --criteria. The summary shows the first by each criterion; --criterion shows one criterion with its ranks. When action-recommendation fails, the report is kept and a warning is printed.",
		"DIR이 없으면 API로 클러스터를 수집하고(GET만 사용) 시나리오를 오프라인으로 판정해 결과를 새 디렉터리에 씁니다.\nDIR을 주면 클러스터 없이 DIR에 저장한 수집본(kubeseek collect)을 스캔하고, 보고서는 DIR이나 -o DIR에 씁니다.\n\n결과 디렉터리에 쓰는 파일:\n  snapshot.json, supplement.json   수집한 내용\n  report.json                      판정 결과\n  action-recommendations.json      성립 경로마다 먼저 고칠 조치 (--no-recommend이면 안 만듦)\n  report.html                      --html을 주면\n  admission-probes.json            --probe-admission을 주면\n\nreport.json이 이미 있는 디렉터리에는 덮어쓰지 않습니다.\n\n조치 추천은 성립한 경로마다 고칠 지점의 조치를 네 기준(위험도, 서비스 영향, 차단 효과, 조치 용이성)과 --criteria의 기준으로 순위를 매깁니다. 요약에는 기준별 1순위를, --criterion을 주면 그 기준 하나를 순위까지 보여 줍니다. action-recommendation이 실패해도 보고서는 남기고 경고만 냅니다."},
	"collect_long": {"Read the cluster through the API with GET requests only and write snapshot.json and supplement.json into a new results directory (or -o DIR). Secret values, ConfigMap data and Pod logs are not collected.\n\nThe directory can be scanned later, on another machine too: kubeseek scan DIR.",
		"GET 요청만으로 API에서 클러스터를 읽어 snapshot.json과 supplement.json을 새 결과 디렉터리(또는 -o DIR)에 씁니다. Secret 값, ConfigMap 데이터, Pod 로그는 수집하지 않습니다.\n\n이 디렉터리는 나중에 다른 컴퓨터에서도 스캔할 수 있습니다: kubeseek scan DIR."},
	"ex_collect": {"  # Collect the cluster of the current context\n  kubeseek collect\n\n  # Choose the context and the directory\n  kubeseek collect --context prod -o snap/",
		"  # 현재 context의 클러스터 수집\n  kubeseek collect\n\n  # context와 디렉터리 지정\n  kubeseek collect --context prod -o snap/"},
	"analyze_long": {"Same as kubeseek scan DIR (kept for older scripts).",
		"kubeseek scan DIR과 같습니다(예전 스크립트용)."},
	"report_long": {"Show or convert the results of scan without computing them again.\n\nReads DIR/report.json (or the report.json given), and for --format html also snapshot.json next to it, to show object names. Without DIR: the results of the last scan in this kubeseek session, else the newest in " + resultsBase + ".",
		"scan의 결과를 다시 계산하지 않고 보여 주거나 변환합니다.\n\nDIR/report.json(또는 주어진 report.json)을 읽고, --format html이면 오브젝트 이름을 보이려고 옆의 snapshot.json도 읽습니다. DIR이 없으면 이 kubeseek 세션에서 마지막으로 한 scan의 결과를, 없으면 " + resultsBase + "에서 가장 최근 결과를 읽습니다."},
	"scenarios_long": {"The scenarios are the attack paths KubeSeek looks for. Without ID: the list. With ID: that scenario's paths and steps.\n\nBuilt-in scenarios ship with the binary; your own go in a directory given with --scenarios-dir.",
		"시나리오는 KubeSeek이 찾는 공격 경로입니다. ID가 없으면 목록을, 있으면 그 시나리오의 경로와 단계를 보입니다.\n\n기본 시나리오는 바이너리에 들어 있고, 직접 만든 정의는 --scenarios-dir로 준 디렉터리에 둡니다."},
	"ex_scenarios": {"  # The list\n  kubeseek scenarios\n\n  # One scenario\n  kubeseek scenarios KubeSeek-014",
		"  # 목록\n  kubeseek scenarios\n\n  # 시나리오 하나\n  kubeseek scenarios KubeSeek-014"},
	"ex_scan": {"  # Scan the cluster of the current context\n  kubeseek scan\n\n  # Choose the context and the results directory\n  kubeseek scan --context prod -o out/prod\n\n  # Scan a saved collection (kubeseek collect -o snap/)\n  kubeseek scan snap/\n\n  # One scenario, with an HTML report\n  kubeseek scan --scenario KubeSeek-014 --html\n\n  # In CI: exit 1 when an attack path holds\n  kubeseek scan --fail-on-paths\n\n  # What to fix first on each path, by ease\n  kubeseek scan --criterion ease",
		"  # 현재 context의 클러스터 스캔\n  kubeseek scan\n\n  # context와 결과 디렉터리 지정\n  kubeseek scan --context prod -o out/prod\n\n  # 저장한 수집본 스캔 (kubeseek collect -o snap/)\n  kubeseek scan snap/\n\n  # 시나리오 하나만, HTML 보고서도 같이\n  kubeseek scan --scenario KubeSeek-014 --html\n\n  # CI에서: 성립한 공격 경로가 있으면 exit 1\n  kubeseek scan --fail-on-paths\n\n  # 경로마다 먼저 고칠 조치를 조치 용이성 기준으로\n  kubeseek scan --criterion ease"},
	"collect_short":  {"Collect a cluster only (scan it later with scan DIR)", "클러스터 수집만 (나중에 scan DIR로 스캔)"},
	"analyze_short":  {"Same as scan DIR", "scan DIR과 같음"},
	"e_offline_flag": {"%s is for collecting a cluster; with DIR kubeseek scan scans the saved collection and collects nothing", "%s는 클러스터를 수집할 때 쓰는 플래그입니다. DIR을 주면 저장한 수집본을 스캔하고 수집은 하지 않습니다"},
	"report_short":   {"Show or convert saved results (nothing computed again)", "저장한 결과 보기·변환 (다시 계산하지 않음)"},
	"ex_report": {"  # Summary\n  kubeseek report out/prod\n\n  # HTML report (out/prod/report.html)\n  kubeseek report out/prod --format html\n\n  # Detail of one scenario as JSON\n  kubeseek report out/prod --format json --scenario KubeSeek-014\n\n  # Action recommendation by risk, every path\n  kubeseek report out/prod --criterion risk\n\n  # Every path as CSV, the paths that hold as OCSF findings\n  kubeseek report out/prod --format csv -o paths.csv\n  kubeseek report out/prod --format ocsf -o findings.json\n\n  # AWS Security Hub (ASFF)\n  kubeseek report out/prod --format asff --aws-account-id 123456789012 \\\n    --aws-region ap-northeast-2 --aws-product-arn arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default",
		"  # 요약\n  kubeseek report out/prod\n\n  # HTML 보고서 (out/prod/report.html)\n  kubeseek report out/prod --format html\n\n  # 시나리오 하나의 상세 JSON\n  kubeseek report out/prod --format json --scenario KubeSeek-014\n\n  # 모든 경로의 조치 추천을 위험도 기준으로\n  kubeseek report out/prod --criterion risk\n\n  # 모든 경로를 CSV로, 성립 경로를 OCSF 결과로\n  kubeseek report out/prod --format csv -o paths.csv\n  kubeseek report out/prod --format ocsf -o findings.json\n\n  # AWS Security Hub (ASFF)\n  kubeseek report out/prod --format asff --aws-account-id 123456789012 \\\n    --aws-region ap-northeast-2 --aws-product-arn arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"},
	"scenarios_short": {"List the scenarios, or show one", "시나리오 목록 보기, ID를 주면 내용 보기"},
	"list_short":      {"List the scenarios", "시나리오 목록"},
	"show_short":      {"Show a scenario's paths and steps", "시나리오의 경로와 단계 보기"},
	"new_short":       {"Write a new scenario definition skeleton", "새 시나리오 정의 틀 만들기"},
	"probe_short":     {"Measurements that send requests to the cluster", "클러스터에 요청을 보내는 측정"},
	"admission_short": {"Measure Pod Security exemptions with dry-run requests", "dry-run 요청으로 Pod Security 면제 측정"},
	"admission_long": {"Without --execute only the plan is printed. With it, server-side dry-run Pod creates are sent: they persist nothing but need RBAC and are written to the audit log. The result is saved as admission-probes.json in DIR and used by scan DIR. kubeseek collect --probe-admission does the same while collecting.",
		"--execute가 없으면 계획만 출력합니다. 있으면 서버 측 dry-run Pod 생성 요청을 보냅니다. 아무것도 저장되지 않지만 RBAC 권한이 필요하고 감사 로그에 남습니다. 결과는 DIR의 admission-probes.json으로 저장되고 scan DIR이 사용합니다. kubeseek collect --probe-admission이 수집하면서 같은 일을 합니다."},
	"version_short":    {"Print the version", "버전 출력"},
	"help_short":       {"Help about a command", "명령 도움말"},
	"completion_short": {"Generate a shell completion script", "셸 자동완성 스크립트 만들기"},
	"debug_short":      {"Diagnostics", "진단"},

	// flags of kubeseek itself
	"f_output_scan":    {"results directory (default: DIR, or a new ./kubeseek-results/<cluster>-<time>)", "결과 디렉터리(기본: DIR, 없으면 새 ./kubeseek-results/<cluster>-<시각>)"},
	"f_output_collect": {"results directory (default: ./kubeseek-results/<cluster>-<time>)", "결과 디렉터리(기본: ./kubeseek-results/<cluster>-<시각>)"},
	"f_scenario":       {"scan only these scenarios (repeatable, comma-separated)", "이 시나리오만 스캔(반복, 쉼표 구분 가능)"},
	"f_scenario_rep":   {"only these scenarios (repeatable, comma-separated)", "이 시나리오만(반복, 쉼표 구분 가능)"},
	"f_html":           {"also write report.html", "report.html도 만듦"},
	"f_fail_on_paths":  {"exit 1 when an attack path holds", "성립한 공격 경로가 있으면 exit 1"},
	"f_probe":          {"also measure Pod Security exemptions with dry-run requests (audit-logged)", "dry-run 요청으로 Pod Security 면제도 측정(감사 로그에 남음)"},
	"f_progress_json":  {"write the raw JSON progress events to stderr", "진행 JSON 이벤트를 stderr에 그대로 씀"},
	"f_criterion":      {"show the action recommendation by this criterion only, with its first ranks: risk, service-impact, blocking-effect, ease or an id of --criteria", "조치 추천을 이 기준으로만 순위까지 보여 줌: risk, service-impact, blocking-effect, ease 또는 --criteria의 id"},
	"f_criteria":       {"user criteria file of the action recommendation (kubeseek.recommend.criteria.v1)", "조치 추천 사용자 기준 파일(kubeseek.recommend.criteria.v1)"},
	"f_no_recommend":   {"do not write the action recommendation (action-recommendations.json)", "조치 추천(action-recommendations.json)을 만들지 않음"},
	"f_format_report":  {"output format: text, json, html, csv (every path), ocsf or asff (paths that hold as findings)", "출력 형식: text, json, html, csv(모든 경로), ocsf·asff(성립 경로를 표준 결과로)"},
	"f_aws_account":    {"asff: AWS account id (12 digits; default $KUBESEEK_AWS_ACCOUNT_ID)", "asff: AWS 계정 ID(12자리, 기본: $KUBESEEK_AWS_ACCOUNT_ID)"},
	"f_aws_region":     {"asff: AWS region, e.g. ap-northeast-2 (default $KUBESEEK_AWS_REGION, $AWS_REGION, $AWS_DEFAULT_REGION)", "asff: AWS 리전, 예: ap-northeast-2(기본: $KUBESEEK_AWS_REGION, $AWS_REGION, $AWS_DEFAULT_REGION)"},
	"f_aws_product":    {"asff: Security Hub product ARN (default $KUBESEEK_AWS_PRODUCT_ARN, else the account's own: arn:aws:securityhub:REGION:ACCOUNT:product/ACCOUNT/default)", "asff: Security Hub 제품 ARN(기본: $KUBESEEK_AWS_PRODUCT_ARN, 없으면 계정 자신의 arn:aws:securityhub:리전:계정:product/계정/default)"},
	"f_output_file":    {"output file (default: stdout; html: report.html next to the report)", "출력 파일(기본: stdout, html은 보고서 옆 report.html)"},
	"f_output_plain":   {"output file (default: stdout)", "출력 파일(기본: stdout)"},
	"f_scenarios_dir":  {"user scenario directory (repeatable)", "사용자 시나리오 디렉터리(반복 가능)"},
	"f_format_list":    {"output format: table or json", "출력 형식: table 또는 json"},
	"f_new_id":         {"scenario id", "시나리오 id"},
	"f_new_name":       {"scenario name", "시나리오 이름"},
	"f_new_output":     {"output file (default: stdout; never overwritten)", "출력 파일(기본: stdout, 있으면 덮어쓰지 않음)"},
	// options passed to scenario-engine and kubeseek-collector (opts.go)
	"f_timeout":            {"stop the scan after this long (default: no limit)", "이 시간이 지나면 스캔을 멈춤(기본: 제한 없음)"},
	"f_models":             {"models to evaluate: AUTO (general and vulnerable), GENERAL, VULNERABLE or NONE", "판정에 쓸 모델: AUTO(general과 vulnerable), GENERAL, VULNERABLE, NONE"},
	"f_selection":          {"selection file (paths to evaluate)", "선택 파일(판정할 경로)"},
	"f_cloud_paths":        {"cloud identity paths: auto (from cluster evidence), on, or off", "클라우드 신원 경로: auto(클러스터 근거 기준), on, off"},
	"f_aws":                {"also collect read-only AWS EKS supplement via aws CLI (agentless only; cluster name, region and profile inferred from kubeconfig exec)", "aws CLI로 읽기 전용 AWS EKS 보충 자료도 수집(에이전트리스 전용; 클러스터 이름·리전·프로필은 kubeconfig exec에서 자동 추출)"},
	"f_aws_cluster":        {"EKS cluster name override for AWS supplement collection (implies --aws)", "AWS 보충 수집에 쓸 EKS 클러스터 이름 덮어쓰기(--aws 포함)"},
	"f_aws_collect_region": {"AWS region override for AWS supplement collection", "AWS 보충 수집에 쓸 AWS 리전 덮어쓰기"},
	"f_aws_profile":        {"AWS CLI profile override for AWS supplement collection", "AWS 보충 수집에 쓸 AWS CLI 프로필 덮어쓰기"},
	"f_aws_input_dir":      {"directory of saved AWS CLI JSON outputs to build aws-supplement.json offline", "오프라인으로 aws-supplement.json을 만들 저장된 AWS CLI JSON 출력 디렉터리"},
	"f_aws_supplement":     {"pre-built aws-supplement.json file to attach to the scan", "스캔에 연결할 기존 aws-supplement.json 파일"},
	"f_detail":             {"report detail: findings or full", "보고서 상세 수준: findings 또는 full"},
	"f_workers":            {"definitions evaluated at a time: 0 (auto), 1, 2 or 4", "동시에 판정할 정의 수: 0(자동), 1, 2, 4"},
	"f_max_candidates":     {"candidate budget per path and model (1..10000)", "경로·모델당 후보 한도(1..10000)"},
	"f_input_limit_scale":  {"raise the input decode limits for large clusters (1..64)", "큰 클러스터용 입력 한도 배수(1..64)"},
	"f_controller_catalog": {"controller behavior catalog laid over the built-in one (KubeSeek-070/071)", "내장 컨트롤러 동작 카탈로그에 덧씌울 파일(KubeSeek-070/071)"},
	"f_native":             {"native helper option of scenario-engine run", "scenario-engine run의 native helper 옵션"},
	"f_kubeconfig":         {"kubeconfig file (default: KUBECONFIG, else the Pod's service account in a Pod, else ~/.kube/config)", "kubeconfig 파일(기본: KUBECONFIG, Pod 안이면 그 Pod의 서비스 계정, 아니면 ~/.kube/config)"},
	"f_context":            {"kubeconfig context (default: current context)", "kubeconfig context(기본: 현재 context)"},
	"f_request_timeout":    {"time limit of one API request", "API 요청 하나의 시간 제한"},
	"f_page_size":          {"objects per LIST page", "LIST 한 페이지의 오브젝트 수"},
	"f_allow_insecure":     {"accept a context that disables server certificate verification", "서버 인증서 검증을 끈 context도 허용"},
	"f_exclude_self":       {"only in a KubeSeek Pod (needs KUBESEEK_SELF_NAMESPACE and KUBESEEK_SELF_SERVICE_ACCOUNT): leave out KubeSeek's own ServiceAccount, the Pods, Jobs and CronJobs running as it and the bindings granting it alone (default: keep and mark them)", "KubeSeek Pod 안에서만 동작(KUBESEEK_SELF_NAMESPACE·KUBESEEK_SELF_SERVICE_ACCOUNT 필요): KubeSeek 자신의 ServiceAccount, 그 SA로 도는 Pod·Job·CronJob, 그 SA에게만 권한을 주는 바인딩을 수집에서 뺌(기본: 남기고 표시)"},
	"f_execute":            {"send the dry-run requests (without it only the plan is printed)", "dry-run 요청을 실제로 보냄(없으면 계획만 출력)"},
	"f_namespace":          {"probe only these namespaces (repeatable)", "이 namespace만 측정(반복 가능)"},
	"f_user":               {"also probe as this user (repeatable)", "이 사용자로도 측정(반복 가능)"},
	"f_serviceaccounts":    {"also probe as every observed ServiceAccount", "관측된 모든 ServiceAccount로도 측정"},
	"f_self_user":          {"the prober's username when SelfSubjectReview is unavailable", "SelfSubjectReview를 못 쓸 때 측정하는 사용자 이름"},
	"f_max_probes":         {"refuse plans with more probes", "이보다 많은 측정 계획은 거부"},
	"f_registry":           {"native helper registry file", "native 헬퍼 등록 파일"},
	"f_helper":             {"helper id", "헬퍼 id"},
	"f_protocol":           {"protocol", "프로토콜"},
	"f_request":            {"raw request line", "요청 한 줄"},

	// progress and results
	"target":                   {"Target: context %s (%s)", "대상: context %s (%s)"},
	"step_collect":             {"Collect", "수집"},
	"step_collect_aws":         {"AWS", "AWS 수집"},
	"step_collect_aws_skipped": {"skipped (in-cluster)", "건너뜀 (클러스터 안 실행)"},
	"step_probe":               {"Probe", "측정"},
	"step_eval":                {"Evaluate", "판정"},
	"step_report":              {"Report", "보고서"},
	"step_running_for":         {"running ... %s", "진행 중 ... %s"},
	"step_collect_done":        {"%d collections, %d incomplete (%s)", "수집 항목 %d개, 미완료 %d개 (%s)"},
	"step_eval_done":           {"%d paths (%s)", "경로 %d개 (%s)"},
	"prog_collect":             {"%d/%d collections · %s", "수집 항목 %d/%d · %s"},
	"prog_reading":             {"reading %s", "%s 읽는 중"},
	"prog_objects":             {"%d objects so far", "지금까지 오브젝트 %d개"},
	"prog_loading":             {"reading the inputs ... %s", "입력 읽는 중 ... %s"},
	"prog_paths":               {"paths done %d · left %d · %s", "완료 경로 %d · 남은 경로 %d · %s"},
	"prog_found":               {"so far: %s hold, %s undetermined", "지금까지 성립 %s · 판단 불가 %s"},
	"prog_now":                 {"running longest: %s (%s)", "가장 오래 도는 경로 %s (%s)"},
	"results_dir":              {"Results: %s", "결과: %s"},
	"next_analyze":             {"Next: kubeseek scan %s", "다음: kubeseek scan %s"},
	"wrote":                    {"Wrote %s", "만듦: %s"},
	"html_stats":               {"Wrote %s: %d paths, %d connections", "만듦 %s: 경로 %d개, 연결 %d개"},
	"w_aws_role_not_assumed": {"kubeconfig signs in to Kubernetes as role %s, but AWS collection ran with the base AWS profile, not that role. To collect as the role, pass --aws-profile with a profile for it (role_arn and source_profile in ~/.aws/config).",
		"kubeconfig는 역할 %s(으)로 Kubernetes에 로그인하지만, AWS 수집은 이 역할이 아니라 기본 AWS 프로필로 실행했습니다. 이 역할로 수집하려면 그 역할용 프로필(~/.aws/config의 role_arn·source_profile)을 --aws-profile로 지정하세요."},
	"w_aws_endpoint_not_eks": {"The Kubernetes API server %s is not an EKS endpoint (a tunnel or proxy?), so the AWS data cannot be matched to this cluster: only the EKS cluster section was kept; access entries, Pod Identity, IAM roles, EC2 instances, instance profiles and the OIDC provider were not collected.",
		"Kubernetes API 서버 %s은(는) EKS 엔드포인트가 아니어서(터널이나 프록시?) AWS 정보를 이 클러스터와 대조할 수 없습니다. EKS 클러스터 정보만 남기고 액세스 항목, Pod Identity, IAM 역할, EC2 인스턴스, 인스턴스 프로파일, OIDC 공급자는 수집하지 않았습니다."},
	"w_aws_endpoint_absent": {"The snapshot does not record the Kubernetes API server it was collected from (an older collection), so the AWS data cannot be matched to this cluster: only the EKS cluster section was kept; access entries, Pod Identity, IAM roles, EC2 instances, instance profiles and the OIDC provider were not collected. Collect again with this version.",
		"스냅샷에 수집한 Kubernetes API 서버가 기록되어 있지 않아(이전 버전 수집) AWS 정보를 이 클러스터와 대조할 수 없습니다. EKS 클러스터 정보만 남기고 액세스 항목, Pod Identity, IAM 역할, EC2 인스턴스, 인스턴스 프로파일, OIDC 공급자는 수집하지 않았습니다. 이 버전으로 다시 수집하세요."},

	// summary
	"sum_title":      {"KubeSeek attack paths", "KubeSeek 공격 경로"},
	"sum_cluster":    {"Cluster %s · collected %s", "클러스터 %s · 수집 %s"},
	"sum_mismatch":   {"snapshot.json is not the snapshot of this report: objects are shown by uid", "snapshot.json이 이 보고서의 스냅샷이 아닙니다. 오브젝트는 uid로 보입니다"},
	"sum_evaluated":  {"Evaluated paths", "판정한 경로"},
	"sum_true":       {"Hold", "성립"},
	"sum_unknown":    {"Undetermined", "판단 불가"},
	"sum_false":      {"Do not hold", "불성립"},
	"sum_holding":    {"Attack paths that hold", "성립한 공격 경로"},
	"sum_undet":      {"Undetermined paths", "판단 불가 경로"},
	"sum_counts":     {"%d scenarios · %d paths", "시나리오 %d개 · 경로 %d개"},
	"sum_undet_why":  {"%d paths · what was missing to decide", "경로 %d개 · 판정에 모자랐던 것"},
	"sum_paths":      {"%d paths", "경로 %d개"},
	"sum_risk_max":   {"highest risk %d", "최고 위험도 %d"},
	"sum_none":       {"No path holds.", "성립한 경로가 없습니다."},
	"sum_more":       {"... and %d more scenarios", "... 외 시나리오 %d개"},
	"sum_more_conns": {"... and %d more connections", "... 외 연결 %d개"},
	"sum_more_why":   {"... and %d more reasons", "... 외 이유 %d개"},
	"sum_more_ids":   {"and %d more", "외 %d개"},
	"sum_no_conn":    {"(no connection could be shown for this scenario)", "(이 시나리오는 보여 줄 연결이 없음)"},
	"sum_via":        {"via", "경유"},
	"sum_self_tag":   {"[KubeSeek itself]", "[KubeSeek 자신]"},
	"sum_self_marked": {"%d connections start from KubeSeek's own permissions (ServiceAccount %s), marked [KubeSeek itself]: they exist because KubeSeek is installed here.",
		"연결 %d개는 KubeSeek 자신의 권한(ServiceAccount %s)에서 출발합니다. [KubeSeek 자신]으로 표시했고, KubeSeek을 설치해서 생긴 경로입니다."},
	"sum_self_none": {"No connection starts from KubeSeek's own ServiceAccount %s.", "KubeSeek 자신(ServiceAccount %s)에서 출발하는 연결은 없습니다."},
	"sum_self_excluded": {"KubeSeek's own objects (ServiceAccount %s) were left out of the collection (%s): paths through its permissions are not in this report.",
		"KubeSeek 자신(ServiceAccount %s)의 객체를 수집에서 뺐습니다(%s). 그 권한으로 생기는 경로는 이 보고서에 없습니다."},

	// action recommendation
	"rec_title":        {"Action recommendations", "조치 추천"},
	"rec_counts":       {"%d paths that hold · first by each criterion", "성립 경로 %d개 · 기준별 1순위"},
	"rec_counts_one":   {"%d paths that hold · by %s", "성립 경로 %d개 · 기준: %s"},
	"rec_note":         {"Estimated from the observed cases: scan again after the fix to know whether the path is really cut.", "관측 사례로 계산한 추정입니다. 고친 뒤 실제로 끊기는지는 다시 스캔해야 알 수 있습니다."},
	"rec_no_candidate": {"(no candidate: no fix point was found)", "(조치 후보 없음: 고칠 지점을 찾지 못함)"},
	"rec_tied":         {"and %d tied", "외 동순위 %d개"},
	"rec_more_cands":   {"... and %d more candidates", "... 외 후보 %d개"},
	"rec_by_risk":      {"highest risk first", "위험도 높은 순"},
	"rec_risk":         {"risk %d (%s)", "위험도 %d (%s)"},
	"rec_risk_x":       {"risk %d (impact %d × likelihood %d)", "위험도 %d (영향 %d × 가능성 %d)"},
	"rec_risk_n":       {"risk %d", "위험도 %d"},
	"rec_risk_none":    {"risk not graded", "위험도 등급 없음"},
	"rec_deciding":     {"ranks decided by: %s", "순위를 가른 지표: %s"},
	"met_score":        {"weighted score", "가중 점수"},
	// metrics of the built-in criteria (recommend metric_catalog)
	"met_risk.setting_score":       {"highest impact score of the settings it removes", "없애는 설정의 최고 영향 점수"},
	"met_risk.scope":               {"how widely the settings apply (1 one object or node, 2 a namespace or several nodes, 3 the cluster or every node)", "설정이 미치는 범위(1 하나, 2 네임스페이스·여러 노드, 3 클러스터·모든 노드)"},
	"met_risk.max_impact":          {"highest scenario impact score of the paths it cuts", "끊는 경로의 시나리오 최고 영향 점수"},
	"met_risk.max_score":           {"highest risk of the paths it cuts (reference)", "끊는 경로의 최고 경로 위험도(참고용)"},
	"met_risk.paths_at_max":        {"paths at the highest risk it cuts (reference)", "최고 위험도인 끊는 경로 수(참고용)"},
	"met_risk.max_score_touched":   {"highest risk of the paths it covers in part (reference)", "일부만 덮는 경로까지 포함한 최고 경로 위험도(참고용)"},
	"met_risk.graded_paths":        {"graded paths it covers (reference)", "위험도 등급이 있는 덮는 경로 수(참고용)"},
	"met_service.services":         {"Services affected", "영향받는 Service 수"},
	"met_service.workloads":        {"workloads affected", "영향받는 워크로드 수"},
	"met_service.subjects":         {"subjects whose permissions change", "권한이 바뀌는 subject 수"},
	"met_service.removed_verbs":    {"verbs removed", "빼는 verb 수"},
	"met_service.restarted_pods":   {"Pods recreated or stopped", "다시 만들어지거나 멈추는 Pod 수"},
	"met_service.pods":             {"running Pods affected", "영향받는 실행 중 Pod 수"},
	"met_service.removed_settings": {"settings removed", "빼는 설정 수"},
	"met_service.service_accounts": {"ServiceAccounts affected", "영향받는 ServiceAccount 수"},
	"met_blocking.cut_paths":       {"paths it cuts alone", "혼자 끊는 경로 수"},
	"met_blocking.path_share":      {"share of the observed cases it covers", "덮는 관측 사례 비율의 합"},
	"met_blocking.touched_paths":   {"paths it covers in part", "일부라도 덮는 경로 수"},
	// metrics of a path's own ranks, not in metric_catalog
	"met_cuts_this_path":           {"cuts this path alone", "이 경로를 혼자 끊는지"},
	"met_share_of_this_path":       {"share of this path's observed cases it covers", "이 경로 관측 사례 중 덮는 비율"},
	"met_ease.grade":               {"procedure grade", "절차 등급"},
	"met_ease.resources":           {"objects changed", "바꾸는 객체 수"},
	"met_ease.steps":               {"apply, verify and recover steps", "적용·확인·복구 단계 수"},
	"met_ease.changes":             {"separate tasks a person does", "사람이 하는 작업 수"},
	"rec_unknown":                  {"undetermined (a metric is unknown)", "판단 불가 (지표 미상)"},
	"rec_unclassified":             {"not graded (its settings are not in the setting impact table)", "등급 없음 (미분류 설정)"},
	"rec_unclassified_n":           {"%d more not graded (settings not in the setting impact table)", "등급 없는 후보 %d개 (미분류 설정)"},
	"rec_user":                     {"user", "사용자"},
	"rec_assumed":                  {"assumes the node setting", "노드 설정 가정"},
	"rec_more_paths":               {"... and %d more paths: kubeseek report %s", "... 외 경로 %d개: kubeseek report %s"},
	"crit_RISK":                    {"Highest risk first", "위험도 우선"},
	"crit_SERVICE_IMPACT":          {"Least service impact", "서비스 영향 최소"},
	"crit_BLOCKING_EFFECT":         {"Most blocking", "차단 효과 최대"},
	"crit_EASE":                    {"Easiest first", "조치 용이성 우선"},
	"fam_rbac.binding.remove":      {"Remove RBAC binding", "RBAC 바인딩 제거"},
	"fam_rbac.rule.narrow":         {"Narrow RBAC rule", "RBAC 규칙 축소"},
	"fam_node.setting":             {"Change node kubelet setting", "노드 kubelet 설정 변경"},
	"fam_workload.security":        {"Remove workload host access", "워크로드 호스트 접근 설정 제거"},
	"fam_admission.psa":            {"Pod Security Admission label", "Pod Security Admission 라벨"},
	"fam_networkpolicy.create":     {"Add NetworkPolicy", "NetworkPolicy 추가"},
	"fam_cloud.pod_identity":       {"Delete unused Pod Identity association", "쓰이지 않는 Pod Identity 연결 삭제"},
	"fam_cloud.iam_trust":          {"Narrow IAM role trust policy", "IAM 역할 신뢰 정책 좁히기"},
	"fam_serviceaccount.automount": {"ServiceAccount token automount", "서비스 계정 토큰 자동 마운트"},
	"warning":                      {"Warning", "경고"},
	"w_rec_missing":                {"%s not found: no action recommendation (put it next to kubeseek or set %s; --no-recommend turns it off)", "%s 프로그램을 찾지 못해 조치 추천을 만들지 않았습니다 (kubeseek와 같은 곳에 두거나 %s에 경로 지정, 끄려면 --no-recommend)"},
	"w_rec_input":                  {"no action recommendation: input error (exit 2): %s", "조치 추천을 만들지 못했습니다. 입력 오류(종료 2): %s"},
	"w_rec_defect":                 {"no action recommendation: report or recommendation fault (exit %d): %s", "조치 추천을 만들지 못했습니다. 보고서·추천 쪽 결함(종료 %d): %s"},
	"w_rec_failed":                 {"no action recommendation: %v", "조치 추천을 만들지 못했습니다: %v"},

	// objects in a connection
	"obj_sa":             {"SA %s", "SA %s"},
	"obj_pod":            {"Pod %s", "Pod %s"},
	"obj_ns":             {"namespace %s", "네임스페이스 %s"},
	"obj_hostfile":       {"%s on node %s", "노드 %[2]s의 %[1]s"},
	"obj_no_path":        {"(path not collected)", "(경로 미수집)"},
	"obj_receiver":       {"external receiver %s", "외부 수신기 %s"},
	"obj_node":           {"node %s credentials", "노드 %s 자격"},
	"obj_cloud_identity": {"cloud identity %s", "클라우드 신원 %s"},
	"obj_k8s_node":       {"node %s", "노드 %s"},
	"obj_external":       {"outside the cluster", "클러스터 외부"},
	"obj_user":           {"user %s", "사용자 %s"},
	"obj_backend":        {"%s, backend %s", "%s, 백엔드 %s"},

	"sum_notes":                          {"Notes", "참고"},
	"sum_config":                         {"This is a configuration evaluation: nothing was executed in the cluster.", "설정만 보고 판정한 결과입니다. 클러스터에서 실제로 실행한 것은 없습니다."},
	"sum_cloud_paths_applied":            {"Cloud identity paths: applied (%d paths).", "클라우드 신원 경로: 적용됨 (경로 %d개)."},
	"sum_cloud_paths_applied_unverified": {"Cloud identity paths: applied (%d paths, unverified on live EKS).", "클라우드 신원 경로: 적용됨 (경로 %d개, 실제 EKS 미검증)."},
	"sum_cloud_paths_no_evidence":        {"Cloud identity paths: not applicable (no cloud evidence).", "클라우드 신원 경로: 적용 안 됨 (클라우드 근거 없음)."},
	"sum_cloud_paths_no_adapter":         {"Cloud identity paths: not applicable (%s adapter not implemented).", "클라우드 신원 경로: 적용 안 됨 (%s 어댑터 미구현)."},
	"sum_cloud_paths_no_adapter_generic": {"Cloud identity paths: not applicable (adapter not implemented).", "클라우드 신원 경로: 적용 안 됨 (어댑터 미구현)."},
	"sum_cloud_paths_forced_off":         {"Cloud identity paths: not applicable (disabled with --cloud-paths off).", "클라우드 신원 경로: 적용 안 됨 (--cloud-paths off로 비활성화)."},
	"sum_aws_supplement":                 {"AWS EKS supplement: applied (cluster %s, %d access entries, %d IAM roles (trust policies), unverified on live EKS).", "AWS EKS 보충: 적용됨 (클러스터 %s, 액세스 항목 %d건, IAM 역할(신뢰 정책) %d건, 실제 EKS 미검증)."},
	"sum_aws_supplement_gaps":            {"AWS EKS supplement: applied with gaps (cluster %s, %d access entries, %d IAM roles (trust policies), incomplete: %s, unverified on live EKS).", "AWS EKS 보충: 일부 공백 포함 적용 (클러스터 %s, 액세스 항목 %d건, IAM 역할(신뢰 정책) %d건, 미완료: %s, 실제 EKS 미검증)."},
	"sum_aws_supplement_ext":             {"AWS EKS supplement: applied (cluster %s, %d access entries, %d IAM roles (trust policies), %d Pod Identity, %d EC2, %d instance profiles, unverified on live EKS).", "AWS EKS 보충: 적용됨 (클러스터 %s, 액세스 항목 %d건, IAM 역할(신뢰 정책) %d건, Pod Identity %d건, EC2 %d건, 인스턴스 프로파일 %d건, 실제 EKS 미검증)."},
	"sum_aws_supplement_ext_gaps":        {"AWS EKS supplement: applied with gaps (cluster %s, %d access entries, %d IAM roles (trust policies), %d Pod Identity, %d EC2, %d instance profiles, incomplete: %s, unverified on live EKS).", "AWS EKS 보충: 일부 공백 포함 적용 (클러스터 %s, 액세스 항목 %d건, IAM 역할(신뢰 정책) %d건, Pod Identity %d건, EC2 %d건, 인스턴스 프로파일 %d건, 미완료: %s, 실제 EKS 미검증)."},
	"sum_aws_endpoint_unverified":        {"the EKS cluster in the AWS data could not be matched to the Kubernetes API server of this scan, so the AWS sections that depend on it were not collected (cluster_endpoint_unverified).", "AWS 정보의 EKS 클러스터를 이 스캔의 Kubernetes API 서버와 대조하지 못해, 이에 기대는 AWS 섹션은 수집하지 않았습니다(cluster_endpoint_unverified)."},
	"sum_undet_note":                     {"Undetermined: the input or the model could not decide the path.", "판단 불가: 입력이나 모델로 판정하지 못한 경로입니다."},
	"sum_share":                          {"The results contain cluster object names and settings. Share them only within the cluster's audience.", "결과에는 클러스터 오브젝트 이름과 설정이 들어 있습니다. 클러스터를 볼 수 있는 범위 안에서만 공유하세요."},
	"sum_next":                           {"Next steps", "다음 단계"},
	"sum_next_html":                      {"HTML report", "HTML 보고서"},
	"sum_next_json":                      {"details as JSON", "상세 JSON"},
	"sum_next_open":                      {"HTML report (open in a browser)", "HTML 보고서 (브라우저로 열기)"},

	// scenarios
	"col_id":     {"ID", "ID"},
	"col_paths":  {"PATHS", "경로"},
	"col_name":   {"NAME", "이름"},
	"list_total": {"%d scenarios · %d paths", "시나리오 %d개 · 경로 %d개"},
	"list_hint":  {"Show one: kubeseek scenarios <ID>", "내용 보기: kubeseek scenarios <ID>"},
	"show_ref":   {"Reference", "참조"},
	"show_file":  {"File", "파일"},
	"show_start": {"Start", "시작 조건"},
	"show_paths": {"Paths (%d)", "경로 (%d개)"},

	// errors
	"e_dir_not_empty": {"%s already holds results (%s)", "%s에 이미 결과가 있습니다(%s)"},
	"e_no_snapshot":   {"%s has no snapshot.json", "%s에 snapshot.json이 없습니다"},
	"e_no_report":     {"no report.json in %s", "%s에 report.json이 없습니다"},
	"e_format":        {"unknown --format %q", "알 수 없는 --format %q"},
	"e_json_one":      {"--format json takes one --scenario", "--format json에는 --scenario 하나만 줄 수 있습니다"},
	"w_export_no_snapshot": {"no %s next to the report: objects are named by uid and the cluster id is empty",
		"보고서 옆에 %s가 없어서 오브젝트를 uid로 적고 클러스터 ID는 비웁니다"},
	"e_flag_format":             {"%s does not apply to --format %s", "%s는 --format %s에 쓸 수 없습니다"},
	"e_asff_value":              {"--format asff needs %s (got %q)", "--format asff에는 올바른 %s가 필요합니다(받은 값 %q)"},
	"e_scenario_none":           {"scenario %s is not in the report", "보고서에 시나리오 %s가 없습니다"},
	"e_unknown_scen":            {"unknown scenario %q", "알 수 없는 시나리오 %q"},
	"e_tool_missing":            {"%s not found", "%s 프로그램을 찾을 수 없습니다"},
	"e_criteria_invalid":        {"the criteria file %s is not valid: %v", "기준 파일 %s이(가) 올바르지 않습니다: %v"},
	"e_no_recommend_with":       {"%s cannot be combined with --no-recommend", "%s와 --no-recommend는 함께 쓸 수 없습니다"},
	"e_unknown_criterion":       {"unknown criterion %q", "알 수 없는 기준 %q"},
	"e_no_rec_file":             {"no action-recommendations.json in %s", "%s에 action-recommendations.json이 없습니다"},
	"h_report_kept":             {"The report is kept:\t%s", "보고서는 남아 있음:\t%s"},
	"e_interrupted":             {"interrupted", "중단했습니다"},
	"e_scenario_selection":      {"--scenario cannot be combined with --selection", "--scenario와 --selection은 함께 쓸 수 없습니다"},
	"e_cloud_paths_conflict":    {"--cloud-paths off cannot be combined with cloud identity scenarios", "--cloud-paths off는 클라우드 신원 시나리오 선택과 함께 쓸 수 없습니다"},
	"e_aws_supplement_conflict": {"--aws-supplement cannot be combined with AWS collection flags (--aws, --aws-cluster, --aws-region, --aws-profile, --aws-input-dir)", "--aws-supplement는 AWS 수집 플래그(--aws, --aws-cluster, --aws-region, --aws-profile, --aws-input-dir)와 함께 쓸 수 없습니다"},
	"e_aws_mode_conflict":       {"--aws-input-dir (offline saved files) cannot be combined with --aws or --aws-profile", "--aws-input-dir(저장된 파일 입력)은 --aws 또는 --aws-profile과 함께 쓸 수 없습니다"},
	"h_tool":                    {"Put it next to kubeseek:\t%s (or set %s to its path)", "kubeseek와 같은 곳에 두기:\t%s (또는 %s에 경로 지정)"},
	"e_no_path":                 {"%s does not exist", "%s가 없습니다"},
	"e_unknown_cmd":             {"unknown command %q", "알 수 없는 명령 %q"},
	"e_nargs":                   {"%s takes %d argument(s), got %d", "%s에는 인자가 %d개 필요합니다(받은 인자 %d개)"},
	"e_nargs_max":               {"%s takes at most %d argument(s), got %d", "%s에는 인자를 %d개까지 줄 수 있습니다(받은 인자 %d개)"},
	"e_nargs_min":               {"%s takes at least %d argument(s), got %d", "%s에는 인자가 %d개 이상 필요합니다(받은 인자 %d개)"},
	"e_nargs_between":           {"%s takes %s to %s arguments, got %s", "%s에는 인자가 %s~%s개 필요합니다(받은 인자 %s개)"},
	"e_unknown_flag":            {"unknown flag %s", "알 수 없는 플래그 %s"},
	"e_unknown_short":           {"unknown flag %s (in %s)", "알 수 없는 플래그 %s (%s 안)"},
	"e_flag_needs":              {"%s needs a value", "%s에 값이 필요합니다"},
	"e_flag_invalid":            {"invalid value %[2]q for %[1]s: %[3]s", "%[1]s 값 %[2]q가 올바르지 않습니다: %[3]s"},
	"e_why_parse":               {"not a valid value", "형식이 맞지 않음"},
	"e_why_range":               {"out of range", "범위를 벗어남"},

	// next-step hints: label, a tab, then the command
	"e_eval_timeout": {"the scan did not finish within --timeout %s (%d of %d paths); no report was written", "스캔이 --timeout %s 안에 끝나지 않았습니다(경로 %d/%d). 보고서는 쓰지 않았습니다"},
	"h_timeout":      {"Allow more time:\t--timeout %s", "시간 늘리기:\t--timeout %s"},
	"h_view":         {"View the results:\tkubeseek report %s", "결과 보기:\tkubeseek report %s"},
	"h_other_dir":    {"Write elsewhere:\t-o <another DIR>", "다른 곳에 쓰기:\t-o <다른 디렉터리>"},
	"h_analyze_to":   {"Scan again into another folder:\tkubeseek scan %s -o <DIR>", "다른 폴더로 다시 스캔:\tkubeseek scan %s -o <DIR>"},
	"h_collect":      {"Collect first:\tkubeseek collect -o %s", "먼저 수집:\tkubeseek collect -o %s"},
	"h_analyze":      {"Scan first:\tkubeseek scan %s", "먼저 스캔:\tkubeseek scan %s"},
	"h_scan":         {"Scan a cluster:\tkubeseek scan", "클러스터 스캔:\tkubeseek scan"},
	"h_results_dirs": {"Results of scan:\t%s/<cluster>-<time>", "scan 결과 위치:\t%s/<cluster>-<시각>"},
	"h_list":         {"Scenario ids:\tkubeseek scenarios", "시나리오 id 보기:\tkubeseek scenarios"}, "h_values": {"Values:\t%s", "가능한 값:\t%s"},
	"h_asff": {"ASFF needs:\t--aws-account-id 123456789012 --aws-region ap-northeast-2 (product ARN: the account's own unless --aws-product-arn)",
		"ASFF에 필요한 값:\t--aws-account-id 123456789012 --aws-region ap-northeast-2 (제품 ARN은 --aws-product-arn이 없으면 계정 기본값)"},
	"h_asff_env": {"Or keep them in the environment:\tKUBESEEK_AWS_ACCOUNT_ID, KUBESEEK_AWS_REGION, KUBESEEK_AWS_PRODUCT_ARN",
		"환경 변수에 저장해 두려면:\tKUBESEEK_AWS_ACCOUNT_ID, KUBESEEK_AWS_REGION, KUBESEEK_AWS_PRODUCT_ARN"},
	"h_report_text":  {"Scenarios in the report:\tkubeseek report %s", "보고서의 시나리오:\tkubeseek report %s"},
	"h_did_you_mean": {"Did you mean:\t%s", "혹시:\t%s"},
	"h_commands":     {"Commands:\t%s --help", "명령 목록:\t%s --help"},
	"h_flags":        {"Flags:\t%s --help", "플래그 목록:\t%s --help"},
	"h_usage":        {"Usage:\t%s", "사용법:\t%s"},
	"h_help":         {"Help:\t%s --help", "도움말:\t%s --help"},
	"h_flag_form":    {"Form:\t%s   %s", "형식:\t%s   %s"},
	"e_html_no_snap": {"no snapshot.json next to the report: object names are shown as uids", "보고서 옆에 snapshot.json이 없어 오브젝트를 uid로 표시합니다"},
}

// t returns the message in the app's language; a missing key panics in
// tests (TestMessages) and is shown as the key otherwise.
func (a *app) t(key string) string {
	m, ok := messages[key]
	if !ok {
		return key
	}
	if a.lang == "ko" && m[1] != "" {
		return m[1]
	}
	return m[0]
}

func (a *app) tf(key string, args ...any) string { return fmt.Sprintf(a.t(key), args...) }
