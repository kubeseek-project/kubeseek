package collect

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// withheldContractPaths are engine inputs (engine/docs/input-contract.md) the
// collector does not provide on purpose. Each needs a reason.
var withheldContractPaths = map[string]string{
	"type": "Secret type: withheld for security",
	"metadata.annotations.kubernetes.io/service-account.name": "Secret annotations: withheld with the type (read only together with it)",
	"metadata.annotations.kubernetes.io/service-account.uid":  "Secret annotations: withheld with the type (read only together with it)",
	"scenarioQuotaComputeCharge.**":                           "engine fallback key; the collector sends it as a supplement field",
	"**.$kubeseek_unknown":                                    "marker written by the collector, not an API field",
	"**.$kubeseek_partial":                                    "marker written by the collector, not an API field",
	"spec.handler":                                            "not an API field (RuntimeClass uses top-level handler)",
	// flattened workload shape the engine still accepts from older inputs; this
	// collector writes the API shape (spec.template and so on). PodTemplate's
	// top-level template is a real field and is covered.
	"jobTemplate": "legacy flattened workload shape", "strategy": "legacy flattened workload shape",
	"updateStrategy": "legacy flattened workload shape", "paused": "legacy flattened workload shape",
	"schedule": "legacy flattened workload shape", "suspend": "legacy flattened workload shape",
	"replicas": "legacy flattened workload shape",
}

// maskedContractPaths are provided with their values withheld (maskCEL).
var maskedContractPaths = map[string]bool{
	"spec.variables.**": true, "spec.validations.**": true, "spec.matchConditions.**": true, "spec.mutations": true,
}

var contractCell = regexp.MustCompile("^\\| `properties:([^`]+)`")

// contractRecord matches a supplement field record the engine reads by
// dotted path (field:["spec.taints"]): the collector sends none, so the
// engine falls back to the same path in the properties.
var contractRecord = regexp.MustCompile("^\\| `field:\\[\"([a-zA-Z.]+)\"\\]")

// TestContractPropertiesCovered: every inventory property the engine reads
// (the path verdict contract and the posture check inputs, both marked
// blocks) is kept by some kind's projection, or is withheld on purpose.
func TestContractPropertiesCovered(t *testing.T) {
	// the input contract is the engine's document (engine/docs in the monorepo)
	raw, err := os.ReadFile("../../../engine/docs/input-contract.md")
	if err != nil {
		t.Skipf("contract document not available: %v", err)
	}
	n, checks := 0, 0
	inBlock, inChecks := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		switch strings.TrimSpace(line) {
		case "<!-- contract:begin -->":
			inBlock = true
		case "<!-- checks:begin -->":
			inBlock, inChecks = true, true
		case "<!-- contract:end -->", "<!-- checks:end -->":
			inBlock, inChecks = false, false
		}
		if inChecks && contractCell.MatchString(line) {
			checks++
		}
		if !inBlock {
			continue
		}
		if r := contractRecord.FindStringSubmatch(line); r != nil {
			n++
			if !coveredByAnyKind(strings.Split(r[1], ".")) {
				t.Errorf("engine reads the field record %s but no projection keeps that path", r[1])
			}
			continue
		}
		m := contractCell.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, segs := range expand(splitPath(m[1])) {
			p := strings.Join(segs, ".")
			n++
			if _, ok := withheldContractPaths[p]; ok || maskedContractPaths[p] {
				continue
			}
			if !coveredByAnyKind(segs) {
				t.Errorf("engine reads properties:%s but no projection keeps it", p)
			}
		}
	}
	if n < 100 || checks == 0 {
		t.Fatalf("read only %d contract paths (%d posture check rows): the document format changed", n, checks)
	}
	for p := range withheldContractPaths {
		if !strings.Contains(string(raw), p) && !strings.Contains(p, "$kubeseek") && !strings.Contains(p, "annotations") {
			t.Errorf("withheld path %q is no longer in the contract: drop it", p)
		}
	}
}

func coveredByAnyKind(segs []string) bool {
	for _, tree := range trees {
		if covers(tree, segs) {
			return true
		}
	}
	return false
}

func covers(n *node, segs []string) bool {
	for i, s := range segs {
		if n.whole {
			return true
		}
		if s == "**" {
			return true // the subtree is projected (possibly partially, by design)
		}
		child := n.children[s]
		if child == nil {
			return false
		}
		if i == len(segs)-1 {
			return true
		}
		n = child
	}
	return true
}
