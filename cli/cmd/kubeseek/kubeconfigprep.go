package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// No kubeconfig at all: right after the release is unpacked or built, on a
// computer that never reached the cluster. The first screen says so, in
// place of the scan, and a page shows where a kubeconfig comes from; scan
// and doctor say the same instead of the file system's error (ux-design
// 11.2).

func init() {
	for k, v := range kcPrepMessages {
		messages[k] = v
	}
}

var kcPrepMessages = map[string][2]string{
	"kc_none":       {"no kubeconfig · looked for %s", "kubeconfig가 없습니다 · 찾아본 곳: %s"},
	"kc_none_need":  {"A scan needs a kubeconfig file that reaches the cluster's API server.", "스캔하려면 클러스터 API 서버에 접속할 kubeconfig 파일이 있어야 합니다."},
	"home_g_start":  {"Get started", "시작하기"},
	"kc_prep":       {"Get a kubeconfig", "kubeconfig 준비하기"},
	"kc_d_prep":     {"Choose a kubeconfig file you have, or see how to get one", "가지고 있는 kubeconfig 파일을 고르거나, 받는 방법을 봅니다"},
	"kc_g_have":     {"A file you have", "가지고 있는 파일"},
	"kc_path":       {"Enter the path of a kubeconfig file", "kubeconfig 파일 경로 입력"},
	"kc_recheck":    {"Look again (after writing ~/.kube/config)", "다시 찾기 (~/.kube/config에 받은 뒤)"},
	"kc_found":      {"Found a kubeconfig: a scan can run.", "kubeconfig를 찾았습니다. 이제 스캔할 수 있습니다."},
	"kc_still_none": {"still no kubeconfig: looked for %s", "아직 kubeconfig가 없습니다. 찾아본 곳: %s"},
	"kc_g_get":      {"How to get a kubeconfig", "kubeconfig 받는 방법"},
	"kc_admin":      {"From the cluster admin: a kubeconfig for scans", "관리자에게 스캔용 kubeconfig 받기"},
	"kc_cloud":      {"From EKS, GKE or AKS", "EKS · GKE · AKS에서 받기"},
	"kc_self":       {"From a cluster you run (kubeadm, k3s, RKE2)", "직접 운영하는 클러스터 (kubeadm · k3s · RKE2)"},
	"kc_admin_text": {"The cluster admin runs, on a computer with an admin kubeconfig:\n  kubeseek install --agentless\nIt makes read-only access in the cluster (no Pods, no images) and writes a kubeconfig file for scans that only has that access: kubeseek-reader-<context>.kubeconfig.\n\nPut the file on this computer and choose it in Enter the path of a kubeconfig file. A file in the folder kubeseek runs from is listed on this page by itself.",
		"클러스터 관리자가 관리자 kubeconfig가 있는 컴퓨터에서 다음을 실행합니다.\n  kubeseek install --agentless\n클러스터에 읽기 전용 권한이 만들어지고(Pod나 이미지는 설치하지 않음), 그 권한만 가진 스캔용 kubeconfig 파일 kubeseek-reader-<context>.kubeconfig가 생깁니다.\n\n그 파일을 이 컴퓨터로 옮긴 뒤 \"kubeconfig 파일 경로 입력\"에서 고릅니다. kubeseek을 실행한 폴더에 두면 이 화면 목록에 바로 나옵니다."},
	"kc_cloud_text": {"The cloud's CLI writes the kubeconfig into ~/.kube/config. Then choose Look again.\n  EKS  aws eks update-kubeconfig --name <cluster> --region <region>\n  GKE  gcloud container clusters get-credentials <cluster> --region <region>\n  AKS  az aks get-credentials --resource-group <group> --name <cluster>\n\nThat kubeconfig calls a sign-in program, so it has to be on this computer too: the aws CLI for EKS, gke-gcloud-auth-plugin for GKE, kubelogin for AKS.",
		"클라우드 CLI가 ~/.kube/config에 kubeconfig를 써 줍니다. 쓴 뒤 \"다시 찾기\"를 누릅니다.\n  EKS  aws eks update-kubeconfig --name <클러스터> --region <리전>\n  GKE  gcloud container clusters get-credentials <클러스터> --region <리전>\n  AKS  az aks get-credentials --resource-group <리소스 그룹> --name <클러스터>\n\n이 kubeconfig는 로그인 프로그램을 부르므로 이 컴퓨터에도 있어야 합니다. EKS는 aws CLI, GKE는 gke-gcloud-auth-plugin, AKS는 kubelogin입니다."},
	"kc_self_text": {"The admin kubeconfig is on a control plane node:\n  kubeadm  /etc/kubernetes/admin.conf\n  k3s      /etc/rancher/k3s/k3s.yaml\n  RKE2     /etc/rancher/rke2/rke2.yaml\nCopy it to this computer. If its server address is 127.0.0.1, change it to the API server address this computer reaches.\n\nIt is an admin credential: to keep scanning, it is safer to install Agentless with it once and scan with the read-only kubeconfig the install writes.",
		"관리자 kubeconfig는 컨트롤 플레인 노드에 있습니다.\n  kubeadm  /etc/kubernetes/admin.conf\n  k3s      /etc/rancher/k3s/k3s.yaml\n  RKE2     /etc/rancher/rke2/rke2.yaml\n이 파일을 이 컴퓨터로 복사합니다. 파일 안 server 주소가 127.0.0.1이면 이 컴퓨터에서 닿는 API 서버 주소로 바꿉니다.\n\n관리자 권한 파일이므로, 계속 스캔할 거라면 이 파일로 에이전트리스를 한 번 설치하고 그때 생기는 읽기 전용 kubeconfig로 스캔하는 편이 안전합니다."},
	"e_no_kubeconfig": {"no kubeconfig: looked for %s", "kubeconfig가 없습니다. 찾아본 곳: %s"},
	"h_kc_file":       {"With a kubeconfig file received:\tkubeseek scan --kubeconfig <file>", "받은 kubeconfig 파일로:\tkubeseek scan --kubeconfig <파일>"},
	"h_kc_admin":      {"A kubeconfig for scans (run by the admin):\tkubeseek install --agentless", "스캔용 kubeconfig 만들기(관리자가 실행):\tkubeseek install --agentless"},
	"h_kc_cloud":      {"EKS, GKE, AKS:\taws eks update-kubeconfig · gcloud container clusters get-credentials · az aks get-credentials", "EKS · GKE · AKS:\taws eks update-kubeconfig · gcloud container clusters get-credentials · az aks get-credentials"},
	"h_kc_screen":     {"Step by step:\tkubeseek (first screen → Get a kubeconfig)", "차례대로 보기:\tkubeseek (첫 화면 → kubeconfig 준비하기)"},
}

// homeAnchor names the first screen for the actions that go back to it.
const homeAnchor = "home"

// serviceAccountToken is where a Pod's own service account token is.
const serviceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// missingKubeconfig: the places a scan looks for its kubeconfig when none
// of them is there (nil: there is one), in kubeseek-collector's order: the
// file given, else the KUBECONFIG list, else a Pod's own service account,
// else ~/.kube/config. kubectl is not needed.
func (a *app) missingKubeconfig(file string) []string {
	exists := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && !fi.IsDir()
	}
	var look []string
	if file != "" {
		look = []string{file}
	} else {
		for _, p := range filepath.SplitList(a.getenv("KUBECONFIG")) {
			if p != "" {
				look = append(look, p)
			}
		}
	}
	if len(look) == 0 {
		if a.getenv("KUBERNETES_SERVICE_HOST") != "" && a.getenv("KUBERNETES_SERVICE_PORT") != "" && exists(serviceAccountToken) {
			return nil
		}
		look = []string{filepath.Join(a.homeDir(), ".kube", "config")}
	}
	for _, p := range look {
		if exists(p) {
			return nil
		}
	}
	return look
}

func (a *app) homeDir() string {
	v := "HOME"
	if runtime.GOOS == "windows" {
		v = "USERPROFILE"
	}
	if h := a.getenv(v); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// noKubeconfigErr is the error of scan and doctor without a kubeconfig,
// with where one comes from.
func (a *app) noKubeconfigErr(look []string) error {
	return withHints(runtimeErr(errors.New(a.tf("e_no_kubeconfig", strings.Join(look, ", ")))), a.kcHints()...)
}

func (a *app) kcHints() [][2]string {
	return [][2]string{a.hint("h_kc_file"), a.hint("h_kc_admin"), a.hint("h_kc_cloud"), a.hint("h_kc_screen")}
}

// kcPrepPage: a kubeconfig file this computer has, or where one comes from.
func (a *app) kcPrepPage(st *homeState) *xPage {
	c := a.c
	st.mu.Lock()
	look := a.missingKubeconfig(st.file)
	st.mu.Unlock()
	p := &xPage{title: a.t("kc_prep")}
	if len(look) > 0 {
		p.head = []string{c(cYellow, "▲") + " " + a.tf("kc_none", strings.Join(look, ", ")), "  " + a.t("kc_none_need")}
	}
	text := func(title, key string) xItem {
		return xItem{label: a.t(title), open: func() (*xPage, error) {
			lines := strings.Split(a.t(key), "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, "  ") {
					lines[i] = "  " + c(cCyan, strings.TrimSpace(l))
				}
			}
			return &xPage{title: a.t(title), text: lines}, nil
		}}
	}
	p.items = append(p.items, groupItem(c(cBold, a.t("kc_g_have"))))
	// the files kubeseek access writes, in the folder kubeseek runs from
	for _, f := range accessFiles(a.path(".")) {
		p.items = append(p.items, xItem{label: a.tf("home_ctx_file", filepath.Base(f)), find: filepath.Base(f), upTo: homeAnchor, act: func() (string, error) {
			return a.useKubeconfig(st, f)
		}})
	}
	p.items = append(p.items,
		xItem{label: a.t("kc_path"), open: func() (*xPage, error) {
			return &xPage{title: a.t("kc_path"), input: &xInput{
				prompt: a.t("home_ctx_other_q"),
				check: func(v string) string {
					if v == "" {
						return a.t("home_bad_path")
					}
					return ""
				},
				upTo: homeAnchor,
				act:  func(v string) (string, error) { return a.useKubeconfig(st, strings.Trim(v, `"'`)) },
			}}, nil
		}},
		xItem{label: a.t("kc_recheck"), upTo: homeAnchor, act: func() (string, error) {
			if look := a.missingKubeconfig(""); len(look) > 0 {
				return "", errors.New(a.tf("kc_still_none", strings.Join(look, ", ")))
			}
			if _, err := a.useKubeconfig(st, ""); err != nil {
				return "", err
			}
			return a.t("kc_found"), nil
		}},
		noteItem(""), groupItem(c(cBold, a.t("kc_g_get"))),
		text("kc_admin", "kc_admin_text"),
		text("kc_cloud", "kc_cloud_text"),
		text("kc_self", "kc_self_text"))
	return p
}
