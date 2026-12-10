package evaluate

import (
	"errors"
	"fmt"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func digestOf(v any) (string, error) { return wire.Digest(v) }

// Graph interns result nodes by the SHA-256 of their canonical body.
type Graph struct {
	Nodes map[string]map[string]any
	// Expand controls whether aggregate nodes keep their operand lists.
	Expand bool
}

// NewGraph returns an empty graph.
func NewGraph(expand bool) *Graph {
	return &Graph{Nodes: map[string]map[string]any{}, Expand: expand}
}

// Ref interns r (and its operands) and returns the reference object that
// replaces it inside other documents.
func (g *Graph) Ref(r *Result) map[string]any {
	id := g.Intern(r)
	return map[string]any{
		"details":  map[string]any{"result_node_id": id},
		"evidence": []any{},
		"reason":   r.Reason,
		"status":   r.publicStatus(),
		"value":    r.Value.Wire(),
	}
}

// Intern stores the node and returns its id.
func (g *Graph) Intern(r *Result) string {
	body := g.body(r)
	id := wire.MustDigest(body)
	if _, ok := g.Nodes[id]; !ok {
		g.Nodes[id] = body
	}
	return id
}

func (g *Graph) body(r *Result) map[string]any {
	details := map[string]any{}
	for k, v := range r.Details {
		details[k] = v
	}
	if g.Expand || r.keepOperands() {
		if len(r.Operands) > 0 {
			ops := make([]any, 0, len(r.Operands))
			for _, o := range r.Operands {
				ops = append(ops, g.Ref(o))
			}
			details["operands"] = ops
		}
		if len(r.NotEvaluated) > 0 {
			details["not_evaluated_operands"] = r.NotEvaluated
		}
	}
	return map[string]any{
		"details":  details,
		"evidence": dedupEvidence(evidenceList(r)),
		"reason":   r.Reason,
		"status":   r.publicStatus(),
		"value":    r.Value.Wire(),
	}
}

// keepOperands marks candidate-level aggregates whose operands are always
// published, even in the findings projection.
func (r *Result) keepOperands() bool { return r.Keep }

// MarkCandidate makes the graph keep this aggregate's operand list.
func MarkCandidate(r *Result) *Result {
	r.Keep = true
	return r
}

func dedupEvidence(ev []any) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, e := range ev {
		d, err := wire.Digest(e)
		if err != nil || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, e)
	}
	return out
}

// Wire renders the graph document.
func (g *Graph) Wire() map[string]any {
	nodes := make(map[string]any, len(g.Nodes))
	for k, v := range g.Nodes {
		nodes[k] = v
	}
	return map[string]any{"format": "kubeseek.result-graph.v1", "nodes": nodes}
}

// Validation errors.
var ErrGraph = errors.New("result_graph_invalid")

// ValidateGraph checks node ids, references, cycles and aggregate
// consistency of a decoded result graph.
func ValidateGraph(doc map[string]any) error {
	if doc["format"] != "kubeseek.result-graph.v1" {
		return fmt.Errorf("%w: format", ErrGraph)
	}
	nodes, ok := doc["nodes"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: nodes", ErrGraph)
	}
	for id, n := range nodes {
		body, ok := n.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: node %s is not an object", ErrGraph, id)
		}
		got, err := wire.Digest(body)
		if err != nil || got != id {
			return fmt.Errorf("%w: node id %s does not match its content", ErrGraph, id)
		}
		if _, ok := ParseValue(body["value"]); !ok {
			return fmt.Errorf("%w: node %s has an invalid value", ErrGraph, id)
		}
	}
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("%w: cycle through %s", ErrGraph, id)
		case 2:
			return nil
		}
		state[id] = 1
		body := nodes[id].(map[string]any)
		details, _ := body["details"].(map[string]any)
		ops, _ := details["operands"].([]any)
		var kids []Value
		for _, o := range ops {
			ref, ok := o.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: node %s operand is not an object", ErrGraph, id)
			}
			cid, err := CheckRef(nodes, ref)
			if err != nil {
				return err
			}
			if err := visit(cid); err != nil {
				return err
			}
			v, _ := ParseValue(ref["value"])
			kids = append(kids, v)
		}
		if err := checkAggregate(body, kids); err != nil {
			return fmt.Errorf("%w: node %s: %v", ErrGraph, id, err)
		}
		state[id] = 2
		return nil
	}
	ids := wire.SortedKeys(nodes)
	sort.Strings(ids)
	for _, id := range ids {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

// CheckRef verifies that a reference object agrees with its target node.
func CheckRef(nodes map[string]any, ref map[string]any) (string, error) {
	details, _ := ref["details"].(map[string]any)
	id, _ := details["result_node_id"].(string)
	n, ok := nodes[id].(map[string]any)
	if !ok {
		return "", fmt.Errorf("%w: missing node %q", ErrGraph, id)
	}
	for _, k := range []string{"value", "status", "reason"} {
		if !wire.Equal(ref[k], n[k]) {
			return "", fmt.Errorf("%w: reference to %s disagrees on %s", ErrGraph, id, k)
		}
	}
	return id, nil
}

func checkAggregate(body map[string]any, kids []Value) error {
	reason, _ := body["reason"].(string)
	v, _ := ParseValue(body["value"])
	var isAll bool
	switch reason {
	case "complete_all", "decisive_all", "incomplete_all":
		isAll = true
	case "complete_any", "decisive_any", "incomplete_any":
	default:
		return nil
	}
	if len(kids) == 0 {
		return nil // projected aggregate without operands
	}
	hasT, hasF, hasU := false, false, false
	for _, k := range kids {
		switch k {
		case True:
			hasT = true
		case False:
			hasF = true
		default:
			hasU = true
		}
	}
	var want Value
	switch {
	case isAll && hasF, !isAll && hasT:
		if isAll {
			want = False
		} else {
			want = True
		}
	case hasU:
		want = Unknown
	default:
		if isAll {
			want = True
		} else {
			want = False
		}
	}
	if want != v {
		return fmt.Errorf("aggregate %s value contradicts its operands", reason)
	}
	return nil
}
