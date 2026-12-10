// Package ingest turns original API objects into derived inputs the scenario
// engine reads: the supplement field scenarioCapturedComponentOptions (the
// public flags of a control plane mirror Pod) and the snapshot dataset
// network.external_endpoints (engine/docs/required-data.md).
//
// Its inputs are only original API objects (as LIST returns them, before any
// masking). Values carry their source and never a default: defaults are the
// engine's to infer from the source and the component version.
package ingest

// Source vocabulary of engine/docs/required-data.md.
const (
	SourceProcessCmdline = "PROCESS_CMDLINE"
	SourceMirrorPodSpec  = "MIRROR_POD_SPEC"
	SourceConfigFile     = "CONFIG_FILE"
	SourceAPIObject      = "API_OBJECT"
)

func get(m any, path ...string) any {
	cur := m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func str(v any) string { s, _ := v.(string); return s }

func list(v any) []any { l, _ := v.([]any); return l }
