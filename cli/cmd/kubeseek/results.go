package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// results and results pull fetch the results of the scheduled scan from
// the cluster's results volume (deploy/README.md step 4 done by
// kubeseek). As install, every cluster call goes through
// kubectl: a temporary Pod (deploy/run/results-reader.yaml, busybox) mounts
// the volume, kubeseek lists the folders and streams the chosen ones out as
// tar through kubectl exec, then deletes the Pod. kubeseek unpacks the tar
// itself: only plain files and folders inside the folder are written, with
// the permissions scan gives results (0700, 0600).

func init() {
	for k, v := range resultsMessages {
		messages[k] = v
	}
	ownArgs["f_pull_out"] = "DIR"
	ownArgs["f_reader_image"] = "IMAGE"
	ownArgs["f_wait"] = "DURATION"
}

var resultsMessages = map[string][2]string{
	"results_short": {"List the scheduled scan's results in the cluster", "클러스터에 쌓인 정기 스캔 결과 목록"},
	"results_long": {"Lists the results folders on the results volume of the scheduled scan that kubeseek install set up. kubectl starts a temporary Pod (" + readerPod + ", " + readerImage + ") that mounts the volume, and kubeseek deletes it afterwards.\n\nkubeseek results pull copies them to " + resultsBase + "/, where report and diff read them.",
		"kubeseek install이 설치한 정기 스캔의 결과 볼륨에 있는 결과 폴더를 보입니다. kubectl로 볼륨을 붙인 임시 Pod(" + readerPod + ", " + readerImage + ")를 띄우고, 끝나면 지웁니다.\n\nkubeseek results pull은 결과를 " + resultsBase + "/로 가져오고, report와 diff가 그것을 읽습니다."},
	"ex_results": {"  kubeseek results\n  kubeseek results pull\n  kubeseek results pull --all\n  kubeseek results pull k8s-prod-20261210-030000",
		"  kubeseek results\n  kubeseek results pull\n  kubeseek results pull --all\n  kubeseek results pull k8s-prod-20261210-030000"},
	"pull_short": {"Copy results from the cluster to " + resultsBase + "/", "클러스터의 결과를 " + resultsBase + "/로 가져오기"},
	"pull_long": {"Copies results folders from the scheduled scan's results volume. Without names: the newest finished one; --all: every finished one. A folder already here is skipped, and one without report.json (a scan still running, or one that failed) is not copied.\n\nThe results hold attack paths and object names: the copies are readable by you only.",
		"정기 스캔 결과 볼륨의 결과 폴더를 가져옵니다. 이름이 없으면 끝난 것 중 가장 최근 하나, --all이면 끝난 것 전부입니다. 이미 있는 폴더는 건너뛰고, report.json이 없는 폴더(아직 스캔 중이거나 실패한 것)는 가져오지 않습니다.\n\n결과에는 공격 경로와 객체 이름이 들어 있어 본인만 읽을 수 있게 저장합니다."},
	"f_pull_all":     {"copy every finished result not here yet", "아직 없는 끝난 결과를 모두 가져오기"},
	"f_pull_out":     {"folder to copy into", "가져올 폴더"},
	"f_reader_image": {"image of the temporary Pod (an image with sh, ls and tar; for air-gapped clusters)", "임시 Pod 이미지 (sh·ls·tar가 있는 이미지, 폐쇄망용)"},
	"f_wait":         {"how long to wait for the temporary Pod", "임시 Pod를 기다릴 시간"},

	"res_target":     {"Cluster: %s", "클러스터: %s"},
	"res_starting":   {"Starting the temporary Pod %s/%s ...", "임시 Pod %s/%s를 띄우는 중 ..."},
	"res_none":       {"No results on the volume yet: run a scan first.", "볼륨에 아직 결과가 없습니다. 먼저 스캔을 실행하세요."},
	"res_head":       {"Results on the volume  %d (%d finished)", "볼륨의 결과  %d개 (끝난 것 %d개)"},
	"res_done":       {"finished", "끝남"},
	"res_partial":    {"no report.json (running or failed)", "report.json 없음 (스캔 중 또는 실패)"},
	"res_here":       {"already here", "이미 있음"},
	"res_next_pull":  {"Copy the newest:\tkubeseek results pull", "가장 최근 것 가져오기:\tkubeseek results pull"},
	"res_pulled":     {"Copied %s  (%d files)", "가져옴 %s  (파일 %d개)"},
	"res_skip_here":  {"Skipped %s: already in %s", "건너뜀 %s: 이미 %s에 있음"},
	"res_skip_part":  {"Skipped %s: no report.json (a scan still running, or one that failed)", "건너뜀 %s: report.json 없음 (아직 스캔 중이거나 실패한 결과)"},
	"res_nothing":    {"Nothing new to copy.", "새로 가져올 결과가 없습니다."},
	"res_next":       {"Next:", "다음 단계:"},
	"res_next_rep":   {"summary", "요약"},
	"res_next_diff":  {"compare with the one before", "직전 결과와 비교"},
	"res_cleanup":    {"Deleting the temporary Pod ...", "임시 Pod를 지우는 중 ..."},
	"e_res_name":     {"no results folder %s on the volume", "볼륨에 없는 결과 폴더: %s"},
	"e_res_bad_name": {"%q is not a results folder name", "%q는 결과 폴더 이름이 아닙니다"},
	"e_res_all":      {"give folder names or --all, not both", "폴더 이름과 --all은 함께 쓸 수 없습니다"},
	"e_res_wait_val": {"--wait %q is not a duration (e.g. 2m, 90s)", "--wait %q는 시간이 아닙니다 (예: 2m, 90s)"},
	"e_res_wait":     {"the temporary Pod did not start: %s", "임시 Pod가 뜨지 않았습니다: %s"},
	"e_res_list":     {"cannot list the results volume: %s", "결과 볼륨을 읽지 못했습니다: %s"},
	"e_res_copy":     {"copying %s failed: %s", "%s 가져오기 실패: %s"},
	"e_res_tar":      {"copying %s: unexpected entry %q", "%s 가져오기: 예상하지 않은 항목 %q"},
	"h_res_install":  {"Is KubeSeek installed in this cluster?\tkubeseek install --dry-run", "이 클러스터에 KubeSeek가 설치돼 있나요?\tkubeseek install --dry-run"},
	"h_res_rwo":      {"The volume is ReadWriteOnce: a scan running on another node holds it. Wait for it:\tkubectl -n " + installNamespace + " get jobs", "볼륨이 ReadWriteOnce라 다른 노드에서 도는 스캔이 잡고 있을 수 있습니다. 끝나기를 기다리세요:\tkubectl -n " + installNamespace + " get jobs"},
	"h_res_pod":      {"What the Pod waits for:\tkubectl -n " + installNamespace + " describe pod " + readerPod, "Pod가 무엇을 기다리는지:\tkubectl -n " + installNamespace + " describe pod " + readerPod},
	"h_res_list":     {"See the folders:\tkubeseek results", "폴더 목록:\tkubeseek results"},
}

const (
	readerPod     = "kubeseek-results-reader"
	readerImage   = "busybox:1.37" // the image in deploy/run/results-reader.yaml
	readerResults = "/results/kubeseek-results"
)

// remoteResult is one folder on the results volume.
type remoteResult struct {
	name string
	done bool // has report.json
}

// reader is the temporary Pod with the results volume.
type reader struct {
	a *app
	k *kube
}

// startReader applies the temporary Pod and waits until it runs.
func (a *app) startReader(k *kube, image string, wait time.Duration) (*reader, error) {
	y, err := manifest(readerFile.name)
	if err != nil {
		return nil, runtimeErr(err)
	}
	if image != readerImage {
		if y, err = replaceOnce(y, "image: "+readerImage+"\n", "image: "+image+"\n"); err != nil {
			return nil, runtimeErr(err)
		}
	}
	fmt.Fprintln(a.stderr, a.tf("res_starting", installNamespace, readerPod))
	r := &reader{a: a, k: k}
	c := k.cmd(strings.NewReader(y), "apply", "-f", "-")
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		return nil, withHints(runtimeErr(errors.New(a.tf("e_res_wait", strings.TrimSpace(stderr.String())))), a.hint("h_res_install"))
	}
	if _, err := k.out("-n", installNamespace, "wait", "--for=condition=Ready", "pod/"+readerPod, "--timeout="+wait.String()); err != nil {
		r.stop()
		return nil, withHints(runtimeErr(errors.New(a.tf("e_res_wait", err))), a.hint("h_res_rwo"), a.hint("h_res_pod"))
	}
	return r, nil
}

// stop deletes the temporary Pod (not waiting for it to go).
func (r *reader) stop() {
	fmt.Fprintln(r.a.stderr, r.a.t("res_cleanup"))
	r.k.out("-n", installNamespace, "delete", "pod", readerPod, "--ignore-not-found", "--wait=false")
}

// listScript prints each results folder and whether it has report.json;
// exit 3 when there is no results folder yet.
const listScript = `cd ` + readerResults + ` 2>/dev/null || exit 3
for d in *; do [ -d "$d" ] || continue; if [ -f "$d/report.json" ]; then echo "$d done"; else echo "$d partial"; fi; done`

// list is the results folders, oldest first by the time in their name.
func (r *reader) list() ([]remoteResult, error) {
	out, err := r.k.out("-n", installNamespace, "exec", readerPod, "--", "sh", "-c", listScript)
	var te *toolError
	if errors.As(err, &te) && te.code == 3 {
		return nil, nil
	}
	if err != nil {
		return nil, runtimeErr(errors.New(r.a.tf("e_res_list", err)))
	}
	var res []remoteResult
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		name, state, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || !safeName(name) {
			continue
		}
		res = append(res, remoteResult{name: name, done: state == "done"})
	}
	sortResults(res)
	return res, nil
}

// sortResults orders folders by the time in their name, then name.
func sortResults(res []remoteResult) {
	key := func(n string) string {
		if m := resultsName.FindStringSubmatch(n); m != nil {
			return m[2] + "\x00" + fmt.Sprintf("%06s", m[3]) + "\x00" + n
		}
		return "\x00" + n
	}
	sort.SliceStable(res, func(i, j int) bool { return key(res[i].name) < key(res[j].name) })
}

// safeName: a single folder name, nothing a path or a shell could read
// otherwise.
func safeName(n string) bool {
	if n == "" || n == "." || n == ".." || len(n) > 253 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// pull copies one folder into dir/name: tar through kubectl exec, unpacked
// into a temporary folder that becomes dir/name once complete.
func (r *reader) pull(name, dir string) (int, error) {
	tmp, err := os.MkdirTemp(dir, ".pull-"+name+"-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)
	c := r.k.cmd(nil, "-n", installNamespace, "exec", readerPod, "--", "tar", "cf", "-", "-C", readerResults, name)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	pipe, err := c.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := c.Start(); err != nil {
		return 0, err
	}
	n, uerr := untar(pipe, tmp, name)
	io.Copy(io.Discard, pipe)
	werr := c.Wait()
	if uerr != nil {
		return 0, uerr
	}
	if werr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = werr.Error()
		}
		return 0, errors.New(msg)
	}
	if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
		return 0, err
	}
	return n, nil
}

// untar writes the entries of a tar of folder name under dst: folders 0700,
// files 0600. Anything else (links, devices) or anything outside name is an
// error; nothing outside dst is touched.
func untar(rd io.Reader, dst, name string) (int, error) {
	tr := tar.NewReader(rd)
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, err
		}
		p := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if p != name && !strings.HasPrefix(p, name+"/") {
			return files, fmt.Errorf("unexpected entry %q", h.Name)
		}
		target := filepath.Join(dst, filepath.FromSlash(p))
		if rel, err := filepath.Rel(dst, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return files, fmt.Errorf("unexpected entry %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return files, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return files, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return files, err
			}
			_, err = io.Copy(f, tr)
			if err = errors.Join(err, f.Close()); err != nil {
				return files, err
			}
			files++
		default:
			return files, fmt.Errorf("unexpected entry %q", h.Name)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, name)); err != nil {
		return files, fmt.Errorf("no folder %s in the copy", name)
	}
	return files, nil
}

// resultsFlags are the cluster flags results and results pull share.
type resultsFlags struct {
	kubeconfig, context, image, wait string
}

func (a *app) addResultsFlags(c *cobra.Command, f *resultsFlags) {
	fs := c.Flags()
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &f.kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &f.context)
	a.own(fs, advanced, "reader-image", "", "f_reader_image", &f.image)
	a.own(fs, advanced, "wait", "", "f_wait", &f.wait)
}

// open checks the flags, finds kubectl and starts the temporary Pod.
func (a *app) openResults(f resultsFlags) (*reader, error) {
	wait, err := time.ParseDuration(f.wait)
	if err != nil || wait <= 0 {
		return nil, usageErr(errors.New(a.tf("e_res_wait_val", f.wait)))
	}
	if !validImage(f.image) {
		return nil, usageErr(errors.New(a.tf("e_image", f.image)))
	}
	k, err := a.newKube(f.kubeconfig, f.context)
	if err != nil {
		return nil, err
	}
	target, err := k.target()
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(a.stderr, a.tf("res_target", target))
	return a.startReader(k, f.image, wait)
}

func (a *app) resultsCmd() *cobra.Command {
	f := resultsFlags{image: readerImage, wait: "2m"}
	c := &cobra.Command{
		Use:     "results",
		Short:   a.t("results_short"),
		Long:    a.t("results_long"),
		Example: a.t("ex_results"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			r, err := a.openResults(f)
			if err != nil {
				return err
			}
			defer r.stop()
			res, err := r.list()
			if err != nil {
				return err
			}
			if len(res) == 0 {
				fmt.Fprintln(a.stdout, a.t("res_none"))
				return nil
			}
			done := 0
			t := &table{}
			for _, x := range res {
				state := a.c(cGreen, a.t("res_done"))
				if x.done {
					done++
				} else {
					state = a.c(cYellow, a.t("res_partial"))
				}
				if exists(filepath.Join(resultsBase, x.name)) {
					state += "  " + a.c(cDim, a.t("res_here"))
				}
				t.add(x.name, state)
			}
			fmt.Fprintln(a.stdout, a.c(cBold, a.tf("res_head", len(res), done)))
			t.print(a.stdout, "  ")
			fmt.Fprintln(a.stdout)
			h := a.hint("res_next_pull")
			fmt.Fprintln(a.stdout, h[0]+"  "+a.c(cCyan, h[1]))
			return nil
		},
	}
	a.addResultsFlags(c, &f)
	c.AddCommand(a.pullCmd())
	return c
}

func (a *app) pullCmd() *cobra.Command {
	f := resultsFlags{image: readerImage, wait: "2m"}
	out, all := resultsBase, false
	c := &cobra.Command{
		Use:     "pull [NAME...]",
		Short:   a.t("pull_short"),
		Long:    a.t("pull_long"),
		Example: a.t("ex_results"),
		RunE: func(c *cobra.Command, names []string) error {
			if all && len(names) > 0 {
				return usageErr(errors.New(a.t("e_res_all")))
			}
			for _, n := range names {
				if !safeName(n) {
					return usageErr(errors.New(a.tf("e_res_bad_name", n)))
				}
			}
			r, err := a.openResults(f)
			if err != nil {
				return err
			}
			defer r.stop()
			res, err := r.list()
			if err != nil {
				return err
			}
			byName := map[string]remoteResult{}
			for _, x := range res {
				byName[x.name] = x
			}
			var want []remoteResult
			switch {
			case len(names) > 0:
				for _, n := range names {
					x, ok := byName[n]
					if !ok {
						return withHints(usageErr(errors.New(a.tf("e_res_name", n))), a.hint("h_res_list"))
					}
					want = append(want, x)
				}
			case all:
				want = res
			default: // the newest finished one
				for i := len(res) - 1; i >= 0; i-- {
					if res[i].done {
						want = []remoteResult{res[i]}
						break
					}
				}
			}
			if len(res) == 0 {
				fmt.Fprintln(a.stdout, a.t("res_none"))
				return nil
			}
			if err := os.MkdirAll(out, 0o700); err != nil {
				return runtimeErr(err)
			}
			var pulled []string
			for _, x := range want {
				switch {
				case !x.done:
					fmt.Fprintln(a.stderr, a.tf("res_skip_part", x.name))
					continue
				case exists(filepath.Join(out, x.name)):
					fmt.Fprintln(a.stdout, a.tf("res_skip_here", x.name, out))
					continue
				}
				n, err := r.pull(x.name, out)
				if err != nil {
					return runtimeErr(errors.New(a.tf("e_res_copy", x.name, err)))
				}
				dir := filepath.Join(out, x.name)
				fmt.Fprintln(a.stdout, a.tf("res_pulled", dir, n))
				pulled = append(pulled, dir)
			}
			if len(pulled) == 0 {
				fmt.Fprintln(a.stdout, a.t("res_nothing"))
				return nil
			}
			last := pulled[len(pulled)-1]
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, a.t("res_next"))
			t := &table{}
			t.add(a.c(cCyan, "kubeseek report "+last), a.t("res_next_rep"))
			if out == resultsBase {
				t.add(a.c(cCyan, "kubeseek diff"), a.t("res_next_diff"))
			}
			t.print(a.stdout, "  ")
			return nil
		},
	}
	a.addResultsFlags(c, &f)
	a.own(c.Flags(), basic, "all", "", "f_pull_all", &all)
	a.own(c.Flags(), basic, "output", "o", "f_pull_out", &out)
	return c
}
