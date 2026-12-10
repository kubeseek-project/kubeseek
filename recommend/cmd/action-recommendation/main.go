// Command action-recommendation ranks, for every T path of a scenario
// report, the path's remediation candidates by the four built-in criteria
// and the criteria of a user criteria file.
// --select records the criterion the user chose to be recommended by.
//
//	action-recommendation --report report.json --snapshot snapshot.json
//	    [--supplement supplement.json] [--impact impact.yaml]
//	    [--procedures procedures.yaml] [--likelihood likelihood.yaml]
//	    [--criteria criteria.json]
//	    [--select CRITERION] --out action-recommendations.json
//
// --check-criteria FILE [--select CRITERION] only checks a criteria file
// (and that the criterion exists), before a scan collects anything: exit 0
// when it is valid, 2 when not; nothing is written.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/custom"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("action-recommendation", flag.ContinueOnError)
	reportPath := fs.String("report", "", "scenario report (kubeseek.scenario-report.v1)")
	snapshotPath := fs.String("snapshot", "", "snapshot the report was evaluated on")
	supplementPath := fs.String("supplement", "", "supplement the report was evaluated with (when it had one)")
	impactPath := fs.String("impact", "", "impact table (default: embedded policy/impact.yaml)")
	proceduresPath := fs.String("procedures", "", "procedure table (default: embedded policy/procedures.yaml)")
	likelihoodPath := fs.String("likelihood", "", "path likelihood table (default: embedded policy/likelihood.yaml)")
	settingPath := fs.String("setting-impact", "", "setting -> impact class table (default: embedded policy/setting-impact.yaml)")
	criteriaPath := fs.String("criteria", "", "user criteria file (kubeseek.recommend.criteria.v1)")
	selectID := fs.String("select", "", "criterion to recommend by: RISK, SERVICE_IMPACT, BLOCKING_EFFECT, EASE or a user criterion id")
	outPath := fs.String("out", "", "output file (action-recommendations.json)")
	checkPath := fs.String("check-criteria", "", "only check this criteria file (and --select) and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *checkPath != "" {
		return checkCriteria(*checkPath, *selectID)
	}
	if *reportPath == "" || *snapshotPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "action-recommendation: --report, --snapshot and --out are required")
		return 2
	}
	rep, err := adapter.Load(*reportPath)
	if err != nil {
		return fail(err)
	}
	ctx, err := observation.LoadContext(*snapshotPath, *supplementPath)
	if err != nil {
		return fail(err)
	}
	im, err := policy.LoadImpact(*impactPath)
	if err != nil {
		return fail(err)
	}
	proc, err := policy.LoadProcedures(*proceduresPath)
	if err != nil {
		return fail(err)
	}
	lk, err := policy.LoadLikelihood(*likelihoodPath)
	if err != nil {
		return fail(err)
	}
	st, err := policy.LoadSettingImpact(*settingPath, im)
	if err != nil {
		return fail(err)
	}
	var cs *custom.Set
	if *criteriaPath != "" {
		if cs, err = custom.Load(*criteriaPath); err != nil {
			return fail(err)
		}
	}
	out, err := recommend.Build(recommend.Inputs{Report: rep, Context: ctx, Impact: im, Procedures: proc, Likelihood: lk, SettingImpact: st, Custom: cs, Select: *selectID})
	if err != nil {
		return fail(err)
	}
	raw, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return fail(err)
	}
	// the output must meet contracts/report/action-recommendations-v1.json
	if err := recommend.CheckReferences(out); err != nil {
		return fail(err)
	}
	if err := recommend.ValidateJSON(raw); err != nil {
		return fail(err)
	}
	if err := writeAtomic(*outPath, append(raw, '\n')); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "action-recommendation: T 경로 %d, 후보 %d (조치 대상 %d), 추천 경로 %d, 사용자 기준 %d -> %s\n",
		out.Summary.TPaths, out.Summary.Candidates, out.Summary.Targets, out.Summary.TPathsWithCandidates, out.Summary.UserCriteria, *outPath)
	return 0
}

// checkCriteria validates a criteria file and, when given, the selected
// criterion against the built-in ids and the file's.
//
// kubeseek scan relies on this contract: exit 0 when valid; exit 2 with a
// message starting "criteria_invalid:" or "unknown_criterion:" when not.
func checkCriteria(path, sel string) int {
	n, err := checkCriteriaFile(path, sel)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "action-recommendation: 기준 파일 정상, 사용자 기준 %d\n", n)
	return 0
}

func checkCriteriaFile(path, sel string) (int, error) {
	cs, err := custom.Load(path)
	if err != nil {
		return 0, err
	}
	if sel != "" {
		ok := false
		for _, p := range criteria.Builtins {
			ok = ok || p.ID == sel
		}
		for _, c := range cs.Criteria {
			ok = ok || c.ID == sel
		}
		if !ok {
			return 0, fmt.Errorf("%w: --select %q is not a criterion of this run", recommend.ErrSelect, sel)
		}
	}
	return len(cs.Criteria), nil
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "action-recommendation:", err)
	var ie *observation.InputError
	var ce *custom.InputError
	if errors.As(err, &ie) || errors.As(err, &ce) || errors.Is(err, recommend.ErrBinding) || errors.Is(err, recommend.ErrSelect) {
		return 2
	}
	return 1
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".action-recommendations-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
