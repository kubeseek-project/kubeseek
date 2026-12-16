package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// After the read access for outside scans is deleted (uninstall
// --agentless, --all, or the part chosen at the terminal), what this
// computer still has of the cluster: the kubeconfig files for scans in the
// folder kubeseek runs from (their token no longer works), the scan results
// in kubeseek-results (snapshot.json holds the cluster's configuration),
// and KubeSeek's own settings in the config directory (the language, the
// ASFF export target, every cluster's scan options). The cluster is known
// by its API server: the kubeconfig file's server, the results'
// target.json. At a terminal one question deletes all KubeSeek made here
// but the results (yes by default); the results are never deleted, they
// are often kept as records. Last of all it prints how to delete what is
// left.

func init() {
	for k, v := range uninstLocalMessages {
		messages[k] = v
	}
}

var uninstLocalMessages = map[string][2]string{
	"local_left":         {"Left on this computer for this cluster (%s):", "이 컴퓨터에 남은 이 클러스터(%s)의 것:"},
	"local_kc":           {"kubeconfig for scans (its token no longer works)", "스캔용 kubeconfig (토큰은 이미 끊김)"},
	"local_res":          {"scan result (snapshot.json holds the cluster's configuration)", "스캔 결과 (snapshot.json에 클러스터 구성이 들어 있음)"},
	"local_conf":         {"KubeSeek's settings (%s)", "KubeSeek 설정 (%s)"},
	"conf_lang":          {"language and the kubeconfig file picked", "언어와 고른 kubeconfig 파일"},
	"conf_asff":          {"ASFF export target", "ASFF 내보내기 대상"},
	"conf_opts":          {"scan options", "스캔 옵션"},
	"q_local":            {"Delete what KubeSeek made on this computer, all but the scan results?", "스캔 결과 말고 KubeSeek이 이 컴퓨터에 만든 것을 모두 지울까요?"},
	"local_deleted":      {"Deleted: %s", "지웠습니다: %s"},
	"e_local_delete":     {"could not delete %s: %s", "지우지 못했습니다: %s (%s)"},
	"local_results_kept": {"The scan results are not deleted: they are often kept as records.", "스캔 결과는 보관하는 경우가 많아 지우지 않았습니다."},
	"local_cmds":         {"To delete what is left on this computer:", "이 컴퓨터에 남은 것을 지우려면:"},
}

// server is the API server kubectl would use.
func (k *kube) server() string {
	out, err := k.out("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// kubeconfigServer is the server of a kubeconfig file kubeseek access
// wrote (one cluster, the value quoted).
func kubeconfigServer(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "server:")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
		return strings.Trim(v, `'`)
	}
	return ""
}

// leftovers are what this computer has of a cluster.
type leftovers struct {
	server      string
	kubeconfigs []string // absolute paths
	results     []string // absolute paths
}

func (l leftovers) empty() bool {
	return len(l.kubeconfigs) == 0 && len(l.results) == 0
}

func (a *app) leftoversOf(server string) leftovers {
	l := leftovers{server: server}
	if server == "" {
		return l
	}
	for _, f := range accessFiles(a.path(".")) {
		if kubeconfigServer(f) == server {
			l.kubeconfigs = append(l.kubeconfigs, f)
		}
	}
	for _, r := range resultsAt(savedResults(), server) {
		dir := r.dir
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		l.results = append(l.results, dir)
	}
	return l
}

// settings are KubeSeek's own files in the config directory: the
// language, the ASFF export target, the scan options of every cluster.
// what names them.
func (a *app) settings() (dir string, files, what []string) {
	dir, err := configDir(a.getenv)
	if err != nil {
		return "", nil, nil
	}
	for _, f := range []struct{ name, what string }{
		{"prefs.json", "conf_lang"}, {"asff.json", "conf_asff"}, {"scan-options.json", "conf_opts"},
	} {
		if p := filepath.Join(dir, f.name); exists(p) {
			files, what = append(files, p), append(what, a.t(f.what))
		}
	}
	return dir, files, what
}

// removeCmd is the command that deletes path, for this computer's shell.
func removeCmd(path string) string {
	if runtime.GOOS == "windows" {
		return "Remove-Item -Recurse -Force -LiteralPath '" + strings.ReplaceAll(path, "'", "''") + "'"
	}
	return "rm -rf '" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// cleanLocal shows what this computer still has of the cluster k reaches
// and KubeSeek's settings; when asked (q not nil) it deletes all of it but
// the scan results. Last it prints how to delete what is left.
func (a *app) cleanLocal(k *kube, q *prompter) {
	l := a.leftoversOf(k.server())
	confDir, conf, confWhat := a.settings()
	if l.empty() && len(conf) == 0 {
		return
	}
	w := a.stdout
	fmt.Fprintln(w)
	fmt.Fprintln(w, a.tf("local_left", l.server))
	t := &table{}
	for _, f := range l.kubeconfigs {
		t.add(a.t("local_kc"), f)
	}
	if len(conf) > 0 {
		t.add(a.tf("local_conf", strings.Join(confWhat, ", ")), confDir)
	}
	for _, d := range l.results {
		t.add(a.t("local_res"), d)
	}
	t.print(w, "  ")
	fmt.Fprintln(w)

	// all KubeSeek made here but the results: the kubeconfig files, then
	// the settings
	made := append(append([]string{}, l.kubeconfigs...), conf...)
	kept := made
	if q != nil && len(made) > 0 && q.yes(a.t("q_local"), true) {
		kept = nil
		for _, f := range made {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("e_local_delete", f, err))
				kept = append(kept, f)
				continue
			}
			fmt.Fprintln(w, a.tf("local_deleted", f))
		}
		if len(conf) > 0 {
			os.Remove(confDir) // the folder too, when nothing else is in it
		}
	}

	// last: what is left and how to delete it
	if len(kept) == 0 && len(l.results) == 0 {
		return
	}
	fmt.Fprintln(w)
	if len(l.results) > 0 {
		fmt.Fprintln(w, a.t("local_results_kept"))
	}
	fmt.Fprintln(w, a.t("local_cmds"))
	for _, f := range append(kept, l.results...) {
		fmt.Fprintln(w, "  "+a.c(cCyan, removeCmd(f)))
	}
}
