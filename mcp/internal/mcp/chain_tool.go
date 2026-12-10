package mcp

import (
	"encoding/json"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

type chainIn struct {
	ScenarioID   string   `json:"scenario_id"`
	PathID       string   `json:"path_id"`
	ReportPath   string   `json:"report_path"`
	Targets      []string `json:"target_siems"`
	RuleDate     string   `json:"rule_date"`
	Timespan     string   `json:"timespan"`
	IncludeSigma bool     `json:"include_sigma"`
}

func hChains(a *App, args json.RawMessage) (any, error) {
	var in chainIn
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.ScenarioID == "" {
		return nil, &invalidParams{msg: "scenario_id is required"}
	}
	for _, t := range in.Targets {
		if t != "splunk" && t != "elastic" && t != "sentinel" {
			return nil, &invalidParams{msg: "target_siems: unknown target " + t}
		}
	}
	if len(in.Targets) == 0 {
		in.Targets = []string{"splunk", "elastic", "sentinel"}
	}
	if in.RuleDate == "" {
		in.RuleDate = "2026-01-01"
	}
	if in.Timespan != "" {
		if _, ok := generate.SpanSeconds(in.Timespan); !ok {
			return nil, &invalidParams{msg: "timespan must look like 30m, 2h or 1d (max 7d)"}
		}
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	benign, _, err := a.benignCorpus("", 1)
	if err != nil {
		return nil, err
	}
	defs, err := a.defs.List()
	if err != nil {
		return nil, err
	}
	var paths []chainPath
	var cov []rt.StepCoverage
	var attack []*replay.Labelled
	auditRules := map[string]*sigma.Rule{}
	for _, d := range defs {
		if d.ID != in.ScenarioID {
			continue
		}
		for _, p := range d.Paths {
			if in.PathID != "" && p.ID != in.PathID {
				continue
			}
			x, _, err := a.extract(d.ID, p.ID, in.ReportPath, nil)
			if err != nil {
				if in.PathID != "" {
					return nil, err
				}
				continue
			}
			b, err := generate.Draft(x, generate.Request{Grouping: "sequence", Timespan: in.Timespan, RuleDate: in.RuleDate, AllowNonTrue: true})
			if err == nil {
				b, err = applyBaseline(a, b, x)
			}
			if err != nil {
				continue
			}
			at, err := replay.Synthesize(a.cat, d, p.ID, replay.Options{Report: rep})
			if err != nil {
				return nil, err
			}
			for _, br := range b.Rules {
				if r, _ := sigma.Parse([]byte(br.SigmaYAML)); r != nil {
					auditRules[r.ID] = r
				}
			}
			pc := rt.Cover(x, a.rt)
			cov = append(cov, pc...)
			attack = append(attack, at.Events...)
			paths = append(paths, chainPath{x: x, cov: pc, bundle: b, attack: at})
		}
	}
	if len(paths) == 0 {
		return nil, &toolError{Code: "E-NOT-FOUND", Message: "no path matched scenario_id/path_id"}
	}
	res, err := rt.Run(a.rt, cov, rt.Options{BuildOptions: rt.BuildOptions{Date: in.RuleDate}})
	if err != nil {
		return nil, &toolError{Code: "E-RUNTIME", Message: err.Error()}
	}
	rto := &runtimeOut{res: res, parsed: map[string]*sigma.Rule{}}
	for _, r := range res.Rules {
		if !r.Valid {
			continue
		}
		if p, _ := sigma.Parse([]byte(r.SigmaYAML)); p != nil {
			rto.parsed[r.Key] = p
		}
	}
	out, err := buildChains(a, BuildOptions{RuleDate: in.RuleDate, Timespan: in.Timespan, Targets: in.Targets}, paths, rto, auditRules, append(append([]*replay.Labelled{}, attack...), benign...), nil)
	if err != nil {
		return nil, &toolError{Code: "E-CHAIN", Message: err.Error()}
	}
	queries := map[string][]*compile.Query{}
	for _, it := range out.items {
		queries[it.Rule.ID] = append(queries[it.Rule.ID], it.Query)
	}
	type chainOutRule struct {
		ChainRuleEntry
		Queries   []*compile.Query `json:"queries,omitempty"`
		SigmaYAML string           `json:"sigma_yaml,omitempty"`
	}
	rules := []chainOutRule{}
	for _, r := range out.manifest.Rules {
		o := chainOutRule{ChainRuleEntry: r, Queries: queries[r.RuleID]}
		if in.IncludeSigma {
			o.SigmaYAML = out.yaml[r.RuleID]
		}
		rules = append(rules, o)
	}
	return map[string]any{
		"paths": len(paths), "summary": out.manifest.Summary, "rules": rules, "notes": out.manifest.Notes,
		"entity_keys": map[string]string{
			"kubeseek.workload.objectref": "audit request on a pod or workload object: objectRef.namespace/workload(objectRef.name)",
			"kubeseek.workload.token":     "audit request sent with a pod-bound service account token: namespace of user.username/workload(user.extra[\"authentication.kubernetes.io/pod-name\"][0])",
			"kubeseek.workload.runtime":   "Falco alert: k8s.ns.name/workload(k8s.pod.name)",
			"workload()":                  "removes generated suffixes: Deployment pods (-<hash>-<rand>), Job and DaemonSet pods (-<rand>), CronJob jobs and StatefulSet ordinals (-<digits>)",
		},
	}, nil
}

var chainTool = &tool{
	Name: "kubeseek_attack_chains", Title: "Workload chains that join audit and runtime steps", ReadOnly: true,
	Description: "For one path or every path of a scenario: join the steps the Kubernetes audit log sees and the steps Falco sees into ordered workload chains (create or patch a workload -> a shell in it reads the pod's service account token -> contacts the API server -> the pod-bound token reads Secrets ...). " +
		"Each chain is a Sigma temporal_ordered correlation whose group-by alias maps every referenced rule to a KubeSeek workload entity key (<namespace>/<workload> from objectRef, from the pod name the API server records for pod-bound tokens, or from Falco's k8s.ns.name/k8s.pod.name). " +
		"Returns the chains with cross-index Splunk/Elastic ES|QL/Sentinel queries, and replays every chain (one instance per audit client variant) plus a decoy that splits the same steps across two workloads, reporting recall and whether a decoy fired.",
	Input: obj([]string{"scenario_id"}, map[string]any{
		"scenario_id": pScenario, "path_id": pPath, "report_path": pReport,
		"target_siems":  pTargets,
		"rule_date":     str("Sigma date, YYYY-MM-DD"),
		"timespan":      str("Chain timespan (30m, 2h, 1d; default 30m)"),
		"include_sigma": boolean("Include each chain's Sigma YAML"),
	}),
	handler: hChains,
}

func init() {
	tools = append(tools, chainTool)
	toolsByName[chainTool.Name] = chainTool
}
