package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// The scan options are kept per cluster in the config directory
// (KUBESEEK_CONFIG_DIR, else the OS's, scan-options.json, 0600), so they
// are there the next time kubeseek runs and Scan now uses them. Three are
// never written: the Pod Security probe and the connection without
// certificate verification (each needs care: on only until kubeseek
// quits) and the result folder (a second scan into it would stop at the
// files of the first).

// keptScanOpts are the options written to the file.
type keptScanOpts struct {
	HTML         bool   `json:"html,omitempty"`
	NoRecommend  bool   `json:"no_recommend,omitempty"`
	NoChecks     bool   `json:"no_checks,omitempty"`
	AWS          bool   `json:"aws,omitempty"`
	Scenarios    string `json:"scenarios,omitempty"`
	Cloud        string `json:"cloud_paths,omitempty"`
	AWSCluster   string `json:"aws_cluster,omitempty"`
	AWSRegion    string `json:"aws_region,omitempty"`
	AWSProfile   string `json:"aws_profile,omitempty"`
	Exceptions   string `json:"exceptions,omitempty"`
	Criteria     string `json:"criteria,omitempty"`
	CustomChecks string `json:"custom_checks,omitempty"`
	ScenariosDir string `json:"scenarios_dir,omitempty"`
	Timeout      string `json:"timeout,omitempty"`
	ReqTimeout   string `json:"request_timeout,omitempty"`
	PageSize     string `json:"page_size,omitempty"`
}

func (v scanVals) kept() keptScanOpts {
	return keptScanOpts{HTML: v.html, NoRecommend: v.noRecommend, NoChecks: v.noChecks, AWS: v.aws,
		Scenarios: v.scenarios, Cloud: v.cloud, AWSCluster: v.awsCluster, AWSRegion: v.awsRegion, AWSProfile: v.awsProfile,
		Exceptions: v.exceptions, Criteria: v.criteria, CustomChecks: v.customChecks, ScenariosDir: v.scenariosDir,
		Timeout: v.timeout, ReqTimeout: v.reqTimeout, PageSize: v.pageSize}
}

func (k keptScanOpts) vals() scanVals {
	return scanVals{html: k.HTML, noRecommend: k.NoRecommend, noChecks: k.NoChecks, aws: k.AWS,
		scenarios: k.Scenarios, cloud: k.Cloud, awsCluster: k.AWSCluster, awsRegion: k.AWSRegion, awsProfile: k.AWSProfile,
		exceptions: k.Exceptions, criteria: k.Criteria, customChecks: k.CustomChecks, scenariosDir: k.ScenariosDir,
		timeout: k.Timeout, reqTimeout: k.ReqTimeout, pageSize: k.PageSize}
}

type scanOptsFile struct {
	Clusters map[string]keptScanOpts `json:"clusters"`
}

func (a *app) scanOptsPath() (string, error) {
	dir := a.getenv("KUBESEEK_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "kubeseek")
	}
	return filepath.Join(dir, "scan-options.json"), nil
}

func (a *app) readScanOpts() scanOptsFile {
	f := scanOptsFile{Clusters: map[string]keptScanOpts{}}
	path, err := a.scanOptsPath()
	if err != nil {
		return f
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	if f.Clusters == nil {
		f.Clusters = map[string]keptScanOpts{}
	}
	return f
}

// optsKey names the cluster the options are kept for: its API server,
// else the kubeconfig file and context. The lock of st is held.
func (st *homeState) optsKey() string {
	cur := st.current()
	if s := st.kc.server(cur); s != "" {
		return s
	}
	return "kubeconfig:" + st.file + "#" + cur
}

// scanOptsOf are the options of the chosen cluster: read from the file
// the first time, then as picked (the ones not written stay for this run
// of kubeseek). The lock of st is held.
func (a *app) scanOptsOf(st *homeState) *scanOpts {
	key := st.optsKey()
	if st.opts == nil || st.opts.key != key {
		k := a.readScanOpts().Clusters[key]
		st.opts = &scanOpts{key: key, saved: k}
		st.opts.scanVals = k.vals()
	}
	return st.opts
}

// keepScanOpts writes the options when they changed (none: the cluster's
// entry goes).
func (a *app) keepScanOpts(o *scanOpts) error {
	o.mu.Lock()
	k, key := o.scanVals.kept(), o.key
	same := k == o.saved
	o.mu.Unlock()
	if same {
		return nil
	}
	path, err := a.scanOptsPath()
	if err != nil {
		return err
	}
	f := a.readScanOpts()
	if k == (keptScanOpts{}) {
		delete(f.Clusters, key)
	} else {
		f.Clusters[key] = k
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	o.mu.Lock()
	o.saved = k
	o.mu.Unlock()
	return nil
}

// count is how many options are set.
func (v scanVals) count() int {
	n := 0
	for _, b := range []bool{v.html, v.noRecommend, v.noChecks, v.aws, v.probe, v.insecure} {
		if b {
			n++
		}
	}
	for _, s := range []string{v.output, v.scenarios, v.cloud, v.awsCluster, v.awsRegion, v.awsProfile, v.exceptions, v.criteria, v.customChecks, v.scenariosDir, v.timeout, v.reqTimeout, v.pageSize} {
		if s != "" {
			n++
		}
	}
	return n
}
