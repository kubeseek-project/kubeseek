package main

import (
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/report"
)

// cmdConnections is the evidence projection stage: it
// reads a finished report — and nothing else from the run — and rebuilds
// the semantic connection of every retained positive witness. It never
// reads an expected ledger; scoring is a separate step.
func cmdConnections(args []string, stdout io.Writer) error {
	fs := newFlagSet("connections")
	reportPath := fs.String("report", "", "report file")
	out := fs.String("out", "", "output file (default stdout)")
	var dirs multiFlag
	fs.Var(&dirs, "scenarios", "user scenario directory (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *reportPath == "" {
		return fmt.Errorf("connections_report_required")
	}
	// the stored-report reader (a reader of its own with report limits)
	// verifies seal, graph, references and aggregates
	stored, err := report.Read(*reportPath)
	if err != nil {
		return err
	}
	rep, raw := stored.Doc, stored.Raw
	cat, err := catalog.Load(scenarioDirs(dirs))
	if err != nil {
		return err
	}
	res := projectReport(rep, cat)
	res["report_file_sha256"] = wire.SHA256Hex(raw)
	b, err := wire.Indented(res)
	if err != nil {
		return err
	}
	if *out == "" || *out == "-" {
		_, err = stdout.Write(b)
		return err
	}
	return os.WriteFile(*out, b, 0o644)
}

func projectReport(rep map[string]any, cat *catalog.Catalog) map[string]any {
	p, _ := projectWithUses(rep, cat)
	return p
}

// connUses are, per path ("scenario/path"), the assumptions the witnesses
// of each projected connection used (their assumption_uses): keyed by the
// connection id, or by "model/~NNNNNN" for the n-th witness of a model the
// projection could not rebuild.
type connUses map[string]map[string][]string

func (u connUses) add(path, key string, names []string) {
	if len(names) == 0 {
		return
	}
	m := u[path]
	if m == nil {
		m = map[string][]string{}
		u[path] = m
	}
	for _, n := range names {
		if !hasStr(m[key], n) {
			m[key] = append(m[key], n)
		}
	}
}

func hasStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// witnessUses are the assumption names of a candidate's assumption_uses.
func witnessUses(cm map[string]any) []string {
	uses, _ := cm["assumption_uses"].([]any)
	var out []string
	for _, u := range uses {
		um, _ := u.(map[string]any)
		if a, ok := um["assumption"].(string); ok && a != "" && !hasStr(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func projectWithUses(rep map[string]any, cat *catalog.Catalog) (map[string]any, connUses) {
	uses := connUses{}
	paths := map[string]any{}
	pairs, unverifiable := map[string]int{}, map[string]int{}
	unique := map[string]map[string]bool{}
	results, _ := rep["results"].([]any)
	for _, r := range results {
		d, _ := r.(map[string]any)
		ref, _ := d["definition_ref"].(string)
		id, _ := d["id"].(string)
		effectKey := ""
		if def := cat.ByRef[ref]; def != nil {
			goal, _ := def.Doc["goal"].(map[string]any)
			effectKey, _ = goal["effect_key"].(string)
		}
		ps, _ := d["paths"].([]any)
		for _, p := range ps {
			pm, _ := p.(map[string]any)
			key := id + "/" + fmt.Sprint(pm["id"])
			models := map[string]any{}
			cands, _ := pm["candidates"].([]any)
			for _, c := range cands {
				cm, _ := c.(map[string]any)
				if _, ok := cm["relationship_id"]; !ok {
					continue // not a positive witness
				}
				prof, _ := cm["model_profile"].(map[string]any)
				model, _ := prof["id"].(string)
				w := connection.Witness{EffectKey: effectKey}
				w.Choices, _ = cm["choices"].(map[string]any)
				trace, _ := cm["trace"].(map[string]any)
				steps, _ := trace["steps"].([]any)
				for _, s := range steps {
					sm, _ := s.(map[string]any)
					w.Steps = append(w.Steps, [2]string{fmt.Sprint(sm["step"]), fmt.Sprint(sm["action"])})
				}
				mm, _ := models[model].(map[string]any)
				if mm == nil {
					mm = map[string]any{"connection_ids": []any{}, "unverifiable": []any{}, "witnesses": 0}
					models[model] = mm
				}
				mm["witnesses"] = mm["witnesses"].(int) + 1
				used := witnessUses(cm)
				for _, pj := range connection.Project(w) {
					if pj.Status == connection.Verifiable {
						uses.add(key, pj.ID, used)
						mm["connection_ids"] = appendUnique(mm["connection_ids"].([]any), pj.ID)
						if mm["objects"] == nil {
							mm["objects"] = map[string]any{}
						}
						mm["objects"].(map[string]any)[pj.ID] = pj.Object
						if len(pj.Limitations) > 0 {
							if mm["limitations"] == nil {
								mm["limitations"] = map[string]any{}
							}
							mm["limitations"].(map[string]any)[pj.ID] = toAnySlice(pj.Limitations)
						}
					} else {
						uses.add(key, fmt.Sprintf("%s/~%06d", model, len(mm["unverifiable"].([]any))), used)
						mm["unverifiable"] = append(mm["unverifiable"].([]any), map[string]any{"reason": pj.Reason, "object": pj.Object,
							"limitations": toAnySlice(pj.Limitations)})
					}
				}
			}
			for model, m := range models {
				mm := m.(map[string]any)
				ids := mm["connection_ids"].([]any)
				sort.Slice(ids, func(i, j int) bool { return ids[i].(string) < ids[j].(string) })
				pairs[model] += len(ids)
				unverifiable[model] += len(mm["unverifiable"].([]any))
				if unique[model] == nil {
					unique[model] = map[string]bool{}
				}
				for _, x := range ids {
					unique[model][x.(string)] = true
				}
			}
			if len(models) > 0 {
				paths[key] = map[string]any{"effect_key": effectKey, "models": models,
					"witness_coverage": pm["witness_coverage"]}
			}
		}
	}
	summary := map[string]any{}
	for model := range pairs {
		summary[model] = map[string]any{"path_connection_pairs": pairs[model], "unique_connections": len(unique[model]),
			"unverifiable_projections": unverifiable[model]}
	}
	return map[string]any{"format": "kubeseek.connection-projection.v1", "meaning_fields": toAnySlice(connection.Fields),
		"paths": paths, "summary": summary, "snapshot_sha256": rep["snapshot_sha256"], "report_sha256": seal(rep)}, uses
}

func appendUnique(s []any, v string) []any {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func toAnySlice(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func seal(rep map[string]any) any {
	in, _ := rep["integrity"].(map[string]any)
	return in["value"]
}
