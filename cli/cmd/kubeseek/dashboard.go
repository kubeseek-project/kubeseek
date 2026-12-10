package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// dashboard opens the in-cluster dashboard that kubeseek install --dashboard
// set up: kubectl port-forward from
// 127.0.0.1 on this computer to the server's ClusterIP Service, until
// Ctrl+C. The server has no login yet, so the forward listens on loopback
// only and kubeseek offers no other address.

func init() {
	for k, v := range dashboardMessages {
		messages[k] = v
	}
	ownArgs["f_dash_port"] = "PORT"
	ownArgs["f_storage_class"] = "NAME"
}

var dashboardMessages = map[string][2]string{
	"dashboard_short": {"Open the in-cluster dashboard (kubectl port-forward)", "클러스터 안 대시보드 열기(kubectl port-forward)"},
	"dashboard_long": {"Opens the dashboard that kubeseek install --dashboard put in the cluster. kubectl forwards a port on this computer (127.0.0.1 only) to the " + dashboardService + " Service; open the address it prints in a browser. Ctrl+C stops the forward; the server keeps running in the cluster.\n\nThe dashboard has no login yet: anyone who can open the forwarded port can read the evaluations and start new ones.",
		"kubeseek install --dashboard가 클러스터에 띄운 대시보드를 엽니다. kubectl이 이 컴퓨터의 포트(127.0.0.1에서만)를 " + dashboardService + " Service로 이어 줍니다. 출력한 주소를 브라우저에서 여세요. Ctrl+C로 연결을 끊어도 서버는 클러스터에서 계속 돕니다.\n\n대시보드에는 아직 로그인이 없습니다. 이어 준 포트에 접속할 수 있는 사람은 누구나 평가를 보고 새로 시작할 수 있습니다."},
	"ex_dashboard": {"  kubeseek dashboard\n\n  # Another local port\n  kubeseek dashboard --port 18080",
		"  kubeseek dashboard\n\n  # 다른 로컬 포트\n  kubeseek dashboard --port 18080"},
	"f_dash_port":            {"local port to forward (on 127.0.0.1)", "이어 줄 로컬 포트(127.0.0.1)"},
	"dash_open":              {"Dashboard: %s", "대시보드: %s"},
	"dash_stop":              {"Open it in a browser. Ctrl+C stops the forward (the server keeps running).", "브라우저에서 여세요. Ctrl+C로 연결을 끊습니다(서버는 계속 돕니다)."},
	"e_dash_cluster":         {"cannot reach the cluster: %v", "클러스터에 접속할 수 없습니다: %v"},
	"e_no_dashboard":         {"no dashboard in this cluster (deployment %s/%s)", "이 클러스터에 대시보드가 없습니다(deployment %s/%s)"},
	"e_dash_port":            {"--port %d is not a port (1-65535)", "--port %d는 포트 번호가 아닙니다(1-65535)"},
	"e_dash_forward":         {"the port forward ended (kubectl exit %d); its message is above", "포트 연결이 끝났습니다(kubectl 종료 코드 %d). 위의 메시지를 보세요"},
	"h_install_dash":         {"Install it:\tkubeseek install --image IMAGE --dashboard", "설치:\tkubeseek install --image IMAGE --dashboard"},
	"h_dash_port":            {"Port in use? Another one:\tkubeseek dashboard --port 18080", "포트가 쓰이고 있으면:\tkubeseek dashboard --port 18080"},
	"h_dash_pods":            {"Is the server running?\t%s", "서버가 돌고 있나요?\t%s"},
	"f_dashboard":            {"also run the dashboard server in the cluster (asked when not given)", "대시보드 서버도 클러스터에 띄우기(주지 않으면 물음)"},
	"f_no_dashboard":         {"no dashboard server (scheduled scan only)", "대시보드 서버 없이(정기 스캔만)"},
	"f_install_exclude_self": {"leave KubeSeek's own objects out of the scan and the dashboard's evaluations (kubeseek scan --exclude-self)", "정기 스캔과 대시보드 평가에서 KubeSeek 자신의 객체 빼기(kubeseek scan --exclude-self)"},
	"f_storage_class":        {"StorageClass of the volumes (default: the cluster's default class)", "볼륨의 StorageClass(기본: 클러스터 기본 클래스)"},
	"e_dashboard_both":       {"--dashboard and --no-dashboard cannot be combined", "--dashboard와 --no-dashboard는 함께 쓸 수 없습니다"},
	"e_storage_class":        {"%q is not a StorageClass name", "%q은(는) StorageClass 이름이 아닙니다"},
	"q_dashboard":            {"Also run the dashboard in the cluster? (open it later with kubeseek dashboard)", "대시보드도 클러스터에 띄울까요? (나중에 kubeseek dashboard로 엽니다)"},
	"inst_dashboard_on":      {"Dashboard: yes (server Deployment, Service, data volume)", "대시보드: 띄움 (서버 Deployment, Service, 데이터 볼륨)"},
	"inst_dashboard_off":     {"Dashboard: no (kubeseek install --dashboard adds it later)", "대시보드: 띄우지 않음 (나중에 kubeseek install --dashboard로 추가)"},
	"inst_exclude_self":      {"KubeSeek's own objects: left out of the results (--exclude-self)", "KubeSeek 자신의 객체: 결과에서 뺌 (--exclude-self)"},
	"inst_storage_class":     {"Volumes: StorageClass %s", "볼륨: StorageClass %s"},
	"grant_dashboard":        {"The dashboard server runs as the same service account: it collects and evaluates with the same read access", "대시보드 서버도 같은 서비스 계정으로 돕니다. 같은 읽기 권한으로 수집하고 평가합니다"},
	"warn_no_default_storage": {"This cluster has no default StorageClass: the volumes may stay Pending. Choose one with --storage-class, or create PersistentVolumes for them first.",
		"이 클러스터에는 기본 StorageClass가 없습니다. 볼륨이 Pending으로 남을 수 있습니다. --storage-class로 고르거나 PersistentVolume을 먼저 만드세요."},
	"warn_storage_class_missing": {"StorageClass %s does not exist: the volumes bind only to PersistentVolumes of that class made by hand.",
		"StorageClass %s가 없습니다. 볼륨은 직접 만든 그 클래스의 PersistentVolume에만 붙습니다."},
	"inst_wait_dashboard":   {"Waiting for the dashboard server ...", "대시보드 서버가 뜨기를 기다리는 중 ..."},
	"e_dashboard_not_ready": {"the dashboard server is not ready (the scheduled scan is installed)", "대시보드 서버가 뜨지 않았습니다(정기 스캔은 설치됨)"},
	"h_pvc_pending":         {"Volume %s is Pending:\t%s", "볼륨 %s가 Pending입니다:\t%s"},
	"h_storage_class":       {"No default StorageClass? Choose one:\tkubeseek install --image IMAGE --dashboard --storage-class NAME", "기본 StorageClass가 없으면:\tkubeseek install --image IMAGE --dashboard --storage-class NAME"},
	"h_dashboard_pods":      {"The server Pod:\t%s", "서버 Pod:\t%s"},
	"next_dashboard":        {"Open the dashboard", "대시보드 열기"},
}

func (a *app) dashboardCmd() *cobra.Command {
	var kubeconfig, context string
	port := dashboardPort
	c := &cobra.Command{
		Use:     "dashboard",
		Short:   a.t("dashboard_short"),
		Long:    a.t("dashboard_long"),
		Example: a.t("ex_dashboard"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if port < 1 || port > 65535 {
				return usageErr(errors.New(a.tf("e_dash_port", port)))
			}
			k, err := a.newKube(kubeconfig, context)
			if err != nil {
				return err
			}
			target, err := k.target()
			if err != nil {
				return err
			}
			fmt.Fprintln(a.stderr, a.tf("inst_target", target))
			out, err := k.out("-n", installNamespace, "get", "deployment", dashboardDeployment, "--ignore-not-found", "-o", "name")
			if err != nil {
				return withHints(runtimeErr(errors.New(a.tf("e_dash_cluster", err))), a.hint("h_context"))
			}
			if strings.TrimSpace(out) == "" {
				return withHints(runtimeErr(errors.New(a.tf("e_no_dashboard", installNamespace, dashboardDeployment))), a.hint("h_install_dash"))
			}
			fmt.Fprintln(a.stdout, a.c(cGreen, a.tf("dash_open", fmt.Sprintf("http://127.0.0.1:%d", port))))
			fmt.Fprintln(a.stdout, a.t("dash_stop"))
			fwd := k.cmd(nil, "-n", installNamespace, "port-forward", "--address", "127.0.0.1",
				"svc/"+dashboardService, fmt.Sprintf("%d:%d", port, dashboardPort))
			fwd.Stdout, fwd.Stderr = a.stderr, a.stderr
			err = fwd.Run()
			if a.ctx.Err() != nil {
				return nil // Ctrl+C
			}
			if err != nil {
				code := -1
				var ee interface{ ExitCode() int }
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				}
				return withHints(runtimeErr(errors.New(a.tf("e_dash_forward", code))), a.hint("h_dash_port"),
					a.hint("h_dash_pods", k.line("-n", installNamespace, "get", "pods", "-l", "app.kubernetes.io/component=dashboard")))
			}
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "port", "", "f_dash_port", &port)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &context)
	return c
}
