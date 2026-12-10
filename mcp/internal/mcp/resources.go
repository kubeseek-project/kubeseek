package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
)

func (a *App) resources() []*sdk.Resource {
	out := []*sdk.Resource{
		{URI: "kubeseek://scenarios", Name: "scenarios", Title: "Scenario list", MIMEType: "application/json"},
		{URI: "kubeseek://catalog/kubernetes_audit", Name: "catalog", Title: "Action enrichment catalog", MIMEType: "application/yaml"},
		{URI: "kubeseek://fields/kubernetes_audit", Name: "fields", Title: "Allowed audit fields", MIMEType: "application/json"},
		{URI: "kubeseek://catalog/runtime", Name: "runtime-catalog", Title: "Runtime (Falco) detection catalog", MIMEType: "application/yaml"},
		{URI: "kubeseek://fields/runtime", Name: "runtime-fields", Title: "Allowed runtime fields (Falco names)", MIMEType: "application/json"},
		{URI: "kubeseek://coverage", Name: "coverage", Title: "Detection coverage of all scenarios", MIMEType: "application/json"},
	}
	for _, p := range profiles.List() {
		out = append(out, &sdk.Resource{URI: "kubeseek://profiles/" + p.SIEM + "/" + p.Name, Name: "profile-" + p.SIEM + "-" + p.Name, Title: "SIEM profile " + p.SIEM + "/" + p.Name, MIMEType: "application/json"})
	}
	return out
}

func resourceTemplates() []*sdk.ResourceTemplate {
	return []*sdk.ResourceTemplate{
		{URITemplate: "kubeseek://scenarios/{scenario_id}", Name: "scenario", Title: "Scenario summary", MIMEType: "application/json"},
		{URITemplate: "kubeseek://scenarios/{scenario_id}/paths/{path_id}/ir", Name: "path-ir", Title: "Detection IR of a path (no report)", MIMEType: "application/json"},
	}
}

func (a *App) readResource(uri string) (*sdk.ResourceContents, error) {
	text := func(mime string, v any) (*sdk.ResourceContents, error) {
		var s string
		if b, ok := v.([]byte); ok {
			s = string(b)
		} else {
			b, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				return nil, err
			}
			s = string(b)
		}
		return &sdk.ResourceContents{URI: uri, MIMEType: mime, Text: s}, nil
	}
	switch {
	case uri == "kubeseek://scenarios":
		v, err := hListScenarios(a, json.RawMessage("{}"))
		if err != nil {
			return nil, err
		}
		return text("application/json", v)
	case uri == "kubeseek://coverage":
		v, err := hCoverage(a, json.RawMessage("{}"))
		if err != nil {
			return nil, err
		}
		return text("application/json", v)
	case uri == "kubeseek://catalog/kubernetes_audit":
		return text("application/yaml", a.cat.Raw)
	case uri == "kubeseek://catalog/runtime":
		return text("application/yaml", a.rt.Raw)
	case uri == "kubeseek://fields/runtime":
		type f struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			Filterable bool   `json:"filterable"`
		}
		var out []f
		for _, x := range fields.AllFor(fields.Runtime) {
			out = append(out, f{x.Name, string(x.Type), x.Filterable})
		}
		return text("application/json", out)
	case uri == "kubeseek://fields/kubernetes_audit":
		type f struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			AuditLevel string `json:"audit_level"`
			Filterable bool   `json:"filterable"`
		}
		var out []f
		for _, x := range fields.All() {
			out = append(out, f{x.Name, string(x.Type), x.AuditLevel, x.Filterable})
		}
		return text("application/json", out)
	case strings.HasPrefix(uri, "kubeseek://profiles/"):
		parts := strings.Split(strings.TrimPrefix(uri, "kubeseek://profiles/"), "/")
		if len(parts) != 2 {
			return nil, sdk.ResourceNotFoundError(uri)
		}
		var p *profiles.Profile
		for _, x := range profiles.List() {
			if x.SIEM == parts[0] && x.Name == parts[1] {
				p = x
			}
		}
		if p == nil {
			return nil, sdk.ResourceNotFoundError(uri)
		}
		m := map[string]string{}
		for _, f := range fields.AllFor(p.Tel()) {
			m[f.Name] = p.Field(f)
		}
		return text("application/json", map[string]any{"siem": p.SIEM, "profile": p.Name, "telemetry": p.Tel(), "verified": p.Verified, "source": p.Source, "excluded_verbs": p.ExcludedVerbs, "note": p.Note, "fields": m})
	case strings.HasPrefix(uri, "kubeseek://scenarios/"):
		rest := strings.Split(strings.TrimPrefix(uri, "kubeseek://scenarios/"), "/")
		switch {
		case len(rest) == 1:
			v, err := hGetScenario(a, json.RawMessage(fmt.Sprintf(`{"scenario_id":%q}`, rest[0])))
			if err != nil {
				return nil, err
			}
			return text("application/json", v)
		case len(rest) == 4 && rest[1] == "paths" && rest[3] == "ir":
			d, err := a.definition(rest[0])
			if err != nil {
				return nil, err
			}
			x, err := ir.Extract(a.cat, d, rest[2], ir.Options{})
			if err != nil {
				return nil, err
			}
			return text("application/json", x)
		}
	}
	return nil, sdk.ResourceNotFoundError(uri)
}

func prompts() []*sdk.Prompt {
	return []*sdk.Prompt{
		{
			Name: "generate_siem_rules", Title: "Generate SIEM rules for an attack path",
			Description: "Walk the standard loop: IR -> draft -> tuning patch -> validate -> test -> compile.",
			Arguments: []*sdk.PromptArgument{
				{Name: "scenario_id", Description: "e.g. KubeSeek-022", Required: true},
				{Name: "path_id", Description: "e.g. p001", Required: true},
				{Name: "targets", Description: "comma-separated: splunk,elastic,sentinel"},
				{Name: "rule_date", Description: "YYYY-MM-DD", Required: true},
			},
		},
		{
			Name: "review_detection_coverage", Title: "Review detection coverage of a scenario",
			Description: "Summarise which steps of each path the audit log can observe and what other telemetry the gaps need.",
			Arguments:   []*sdk.PromptArgument{{Name: "scenario_id", Required: true}},
		},
	}
}

func getPrompt(_ context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
	name, args := req.Params.Name, req.Params.Arguments
	need := func(k string) (string, error) {
		v := args[k]
		if v == "" {
			return "", &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "argument " + k + " is required"}
		}
		return v, nil
	}
	var text string
	switch name {
	case "generate_siem_rules":
		sid, err := need("scenario_id")
		if err != nil {
			return nil, err
		}
		pid, err := need("path_id")
		if err != nil {
			return nil, err
		}
		date, err := need("rule_date")
		if err != nil {
			return nil, err
		}
		targets := args["targets"]
		if targets == "" {
			targets = "splunk,elastic,sentinel"
		}
		text = fmt.Sprintf(`Create SIEM detection rules for KubeSeek scenario %s path %s, targets %s, rule_date %s.
1. Call kubeseek_extract_detection_ir (scenario_id=%s, path_id=%s, target_siems=[%s]). Read signals and coverage_gaps.
2. Call kubeseek_draft_sigma_rule with rule_date=%s. Keep the returned bundle unchanged.
3. Read tuning_hints. If a filter or scope is justified for this cluster, call kubeseek_apply_tuning_patch with ops (never edit sigma_yaml by hand). Do not filter identities listed in the IR's cluster_context.subjects.
4. Call kubeseek_validate_sigma_rule on the bundle; fix every E- error with another patch.
5. Call kubeseek_test_sigma_rule on the bundle and report fixture results.
6. Call kubeseek_compile_siem_query on the bundle for the targets.
7. Report to the user: each rule's purpose, the compiled queries, the coverage gaps (steps the audit log cannot see and the telemetry they need) and the required audit level. State that a TRUE path is reachable by configuration and the rules observe runtime behaviour; they do not confirm an attack.`,
			sid, pid, targets, date, sid, pid, quoteList(targets), date)
	case "review_detection_coverage":
		sid, err := need("scenario_id")
		if err != nil {
			return nil, err
		}
		text = fmt.Sprintf(`Review detection coverage for KubeSeek scenario %s.
Call kubeseek_get_scenario (scenario_id=%s), paging with offset if next_offset is present. For each path list the observable steps and the gaps, then summarise which telemetry (audit log, runtime sensor, network flow logs) covers which part of the scenario, and which paths have no observable step at all.`, sid, sid)
	default:
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown prompt " + name}
	}
	return &sdk.GetPromptResult{Description: name, Messages: []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: text}}}}, nil
}

func quoteList(csv string) string {
	var out []string
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, fmt.Sprintf("%q", s))
		}
	}
	return strings.Join(out, ",")
}
