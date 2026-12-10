// Package policy renders a Kubernetes audit policy that records what the
// generated rules need.
package policy

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

// Render returns an audit.k8s.io/v1 Policy. Rules are ordered from the most
// specific to the catch-all, because the API server applies the first match.
// Secrets and token requests are capped at Metadata so payloads never reach
// the audit log.
func Render(reqs []ir.PolicyReq) string {
	sorted := append([]ir.PolicyReq(nil), reqs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		// specific groups before "*", higher levels first
		if (sorted[i].Group == "*") != (sorted[j].Group == "*") {
			return sorted[j].Group == "*"
		}
		if sorted[i].Level != sorted[j].Level {
			return sorted[i].Level > sorted[j].Level
		}
		return sorted[i].Group < sorted[j].Group
	})
	var w yamlx.Writer
	w.Raw(0, "apiVersion", "audit.k8s.io/v1")
	w.Raw(0, "kind", "Policy")
	w.Open(0, "omitStages")
	w.Item(1, "RequestReceived")
	w.Open(0, "rules")
	// Never log Secret, token or ConfigMap bodies.
	w.RawItem(1, "level: Metadata")
	w.Open(2, "resources")
	w.RawItem(3, "group: ''")
	w.Open(4, "resources")
	for _, r := range []string{"secrets", "configmaps", "serviceaccounts/token"} {
		w.Item(5, r)
	}
	for _, r := range sorted {
		if r.Group == "*" {
			continue
		}
		w.RawItem(1, "level: "+r.Level)
		if len(r.Verbs) > 0 {
			w.Open(2, "verbs")
			for _, v := range r.Verbs {
				w.Item(3, v)
			}
		}
		w.Open(2, "resources")
		w.RawItem(3, "group: "+yamlx.Quote(r.Group))
		var res []string
		for _, x := range r.Resources {
			if !strings.HasPrefix(x, "secrets") && x != "configmaps" && x != "serviceaccounts/token" || r.Level == "Metadata" {
				res = append(res, x)
			}
		}
		if len(res) > 0 {
			w.Open(4, "resources")
			for _, x := range res {
				w.Item(5, x)
			}
		}
	}
	// Catch-all so impersonation and anonymous access stay visible.
	w.RawItem(1, "level: Metadata")
	return w.String()
}
