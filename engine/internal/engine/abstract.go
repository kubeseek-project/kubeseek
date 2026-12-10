package engine

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Abstract attacker-created objects.
//
// A lineage that created a workload carries it in two places: the
// hypothetical state (the create request in State.Applied) and the values
// that name it (the execution or schedule row a later step receives, and
// what is derived from them). Different choices of the attacker give
// different workload kinds and fresh names (object names, generated Pod
// names, request fingerprints, candidate ids) for the same Pod.
//
// What the rest of the evaluation can observe of such a creation:
//   - no operation reads workload creates from a state (the readers of
//     State.Applied are RBAC objects, namespaces, admission objects and
//     webhook control; TestAppliedReaders keeps that list);
//   - the sources that enumerate hypothetical executions
//     (facts.execution_candidates, facts.schedule_candidates,
//     facts.template_consumption_candidates) are bound, in every action a
//     path uses, filtered by the step's own request fingerprint or by a
//     reference the step receives as input (checked per path:
//     objectAbstractionValid);
//   - fresh names never occur in the observed cluster, and operations only
//     compare them for equality. A created object whose name an observed
//     object names (a ServiceAccount a binding subject or a resourceNames
//     rule names) is marked name_referenced and its name stays concrete.
//
// So the merge key reduces workload creates in the state to what the Pods
// they run are made of (namespace, Pod template, schedule flag: the created
// Pods are readable as exec and proposal targets; every other applied
// request stays, exactly) and, inside the values it digests,
// replaces fresh names consistently by placeholders and the workload kind
// by one marker. Lineages equal under that renaming evaluate identically.
// ServiceAccount, node, namespace, labels and the Pod spec stay concrete.

var workloadResources = map[string]bool{"pods": true, "deployments": true, "daemonsets": true, "statefulsets": true,
	"replicasets": true, "jobs": true, "cronjobs": true, "replicationcontrollers": true}

var hypotheticalSources = map[string]bool{"facts.execution_candidates": true, "facts.schedule_candidates": true,
	"facts.template_consumption_candidates": true}

// objectAbstractionValid checks, for the actions of a path's steps, that
// every binding of a source enumerating hypothetical executions is filtered
// by the step's own request fingerprint or by a reference given as input.
func (e *pathEval) objectAbstractionValid(steps []map[string]any) bool {
	if e.opt.NoObjectAbstraction {
		return false
	}
	actions, _ := e.def.Doc["actions"].(map[string]any)
	for _, step := range steps {
		doc, _ := actions[str(step["use"])].(map[string]any)
		bindings, _ := doc["bindings"].(map[string]any)
		for _, b := range bindings {
			bm, _ := b.(map[string]any)
			if !hypotheticalSources[str(bm["from"])] {
				continue
			}
			ok := false
			where, _ := bm["where"].([]any)
			for _, w := range where {
				wm, _ := w.(map[string]any)
				field, eq := str(wm["field"]), str(wm["eq"])
				switch {
				case (field == "request_fingerprint" || field == "parent_request_fingerprint") && strings.HasPrefix(eq, "$requests.") && strings.HasSuffix(eq, ".fingerprint"):
					ok = true
				case (field == "schedule_ref" || field == "static_definition_ref") && strings.HasPrefix(eq, "$inputs."):
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

// renamer maps fresh names to placeholders in order of first use.
type renamer struct {
	fresh map[string]bool
	names map[string]string
	next  int // placeholders handed out (a controller's Pod name shares one)
}

// podBase returns <name> of a controller Pod name <name>-<8 hex digits>
// (the regular expression ^(.*)-[0-9a-f]{8}$, written out: it runs on every
// string of every merge key).
func podBase(s string) (string, bool) {
	n := len(s)
	if n < 9 || s[n-9] != '-' {
		return "", false
	}
	for i := n - 8; i < n; i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return "", false
		}
	}
	return s[:n-9], true
}

func (r *renamer) isFresh(s string) bool {
	if r.fresh[s] {
		return true
	}
	if b, ok := podBase(s); ok && r.fresh[b] {
		return true // a Pod a controller creates is named <name>-<hash>
	}
	return false
}

func (r *renamer) name(s string) string {
	if p, ok := r.names[s]; ok {
		return p
	}
	if b, ok := podBase(s); ok && r.fresh[b] {
		// a controller's Pod <name>-<hash> shares its workload's placeholder,
		// as a bare Pod's name is its workload's name: the workload kind is
		// abstracted, and so is how the Pod got its name
		p := r.name(b)
		r.names[s] = p
		return p
	}
	if r.names == nil {
		r.names = map[string]string{}
	}
	p := "$fresh" + strconv.Itoa(r.next)
	r.next++
	r.names[s] = p
	return p
}

func isWorkloadCreate(req map[string]any) bool {
	g := str(req["api_group"])
	return str(req["verb"]) == "create" && workloadResources[str(req["resource"])] &&
		(g == "" || g == "apps" || g == "batch") && !wireUnresolved(req)
}

// collectFresh records the names and fingerprints of the workload creates
// applied to a state.
func (r *renamer) collectFresh(st StateRef) {
	if r.fresh == nil {
		r.fresh = map[string]bool{}
	}
	for _, req := range st.Applied {
		if !isWorkloadCreate(req) {
			continue
		}
		for _, s := range []string{str(req["name"]), str(req["fingerprint"]),
			str(get(req, "body", "metadata", "name")), strings.TrimSuffix(str(get(req, "body", "metadata", "generateName")), "-")} {
			if s != "" {
				r.fresh[s] = true
			}
		}
	}
}

// collectRows records the identifiers of attacker-created execution and
// schedule rows: candidate ids, request fingerprints and the names of the
// Pod, workload and schedule they name.
func (r *renamer) collectRows(v any) {
	switch x := v.(type) {
	case map[string]any:
		if x["attacker_defined"] == true && x["hypothetical"] == true {
			if r.fresh == nil {
				r.fresh = map[string]bool{}
			}
			for _, k := range []string{"candidate_id", "request_fingerprint", "parent_request_fingerprint", "execution_candidate_id"} {
				if s := str(x[k]); s != "" {
					r.fresh[s] = true
				}
			}
			for _, k := range []string{"pod_ref", "resource_ref", "workload_ref", "schedule_ref"} {
				if k == "resource_ref" && x["name_referenced"] == true {
					// a created object under a name the observed RBAC objects
					// name (as in KubeSeek-011): the name is not fresh, operations
					// match it against those objects
					continue
				}
				if ref, ok := x[k].(map[string]any); ok && str(ref["uid"]) == "" {
					if s := str(ref["name"]); s != "" {
						r.fresh[s] = true
					}
				}
			}
		}
		for _, e := range x {
			r.collectRows(e)
		}
	case []any:
		for _, e := range x {
			r.collectRows(e)
		}
	}
}

func get(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// collectStates gathers the fresh names of every state a lineage reached.
func (r *renamer) collectStates(c *candidateRun) {
	for _, out := range c.stepOut {
		walkStates(out, r.collectFresh)
	}
}

func walkStates(v any, fn func(StateRef)) {
	switch x := v.(type) {
	case StateRef:
		fn(x)
	case map[string]any:
		for _, e := range x {
			walkStates(e, fn)
		}
	case []any:
		for _, e := range x {
			walkStates(e, fn)
		}
	}
}

// stateWire renders a state for the merge key: its observed base and the
// applied requests other than workload creates, in order (fresh names are
// renamed afterwards, with the rest of the key).
func stateWire(st StateRef) any {
	if !st.Hypothetical {
		return map[string]any{"$state": st.ID}
	}
	base := st
	for base.Parent != nil {
		base = *base.Parent
	}
	kept := []any{}
	for _, req := range st.Applied {
		if !isWorkloadCreate(req) {
			kept = append(kept, toWire(req))
			continue
		}
		// the Pods a created workload runs are readable
		// from the state (facts.executions, generator targets), so the key
		// keeps what they are made of — namespace, Pod template, whether a
		// schedule runs it — with the fresh names renamed and the workload
		// kind abstracted as before
		kept = append(kept, map[string]any{"$created": map[string]any{
			"namespace": toWire(req["namespace"]), "template": toWire(createdTemplate(req)),
			"scheduled": str(req["resource"]) == "cronjobs"}})
	}
	return map[string]any{"$state_base": base.ID, "$state_requests": kept}
}

// createdTemplate is the Pod template of a workload create request in one
// shape for every kind: the labels and annotations of its metadata and its
// spec (a bare Pod's metadata otherwise holds its name, which a template
// has not; names are fresh and renamed anyway).
func createdTemplate(req map[string]any) any {
	body, _ := req["body"].(map[string]any)
	var tmpl map[string]any
	switch str(req["resource"]) {
	case "pods":
		tmpl = body
	case "cronjobs":
		tmpl, _ = get(body, "spec", "jobTemplate", "spec", "template").(map[string]any)
	default:
		tmpl, _ = get(body, "spec", "template").(map[string]any)
	}
	md := map[string]any{}
	for _, k := range []string{"labels", "annotations"} {
		if v := get(tmpl, "metadata", k); v != nil {
			md[k] = v
		}
	}
	return map[string]any{"metadata": md, "spec": get(tmpl, "spec")}
}

// abstractWire converts a referenced value to wire form with states
// rendered by stateWire.
func abstractWire(v any) any {
	switch x := v.(type) {
	case StateRef:
		return stateWire(x)
	case operators.Missing:
		return toWire(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = abstractWire(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = abstractWire(e)
		}
		return out
	}
	return toWire(v)
}

// abstractDigests digests the referenced values of one key: fresh names
// are renamed consistently over all of them, in reference order.
func abstractDigests(c *candidateRun, names []string, values []any) ([]string, bool) {
	r := &renamer{}
	r.collectStates(c)
	ws := make([]any, len(values))
	for i, v := range values {
		ws[i] = abstractWire(v)
		r.collectRows(ws[i])
	}
	out := make([]string, len(values))
	for i := range ws {
		w := r.canon(ws[i], "")
		if wireUnresolved(w) {
			return nil, false
		}
		out[i] = wire.MustDigest(w)
	}
	_ = names
	return out, true
}

// canon renames fresh names and abstracts the workload kind of
// attacker-created executions in a wire value.
func (r *renamer) canon(v any, key string) any {
	switch x := v.(type) {
	case string:
		if r.isFresh(x) {
			return r.name(x)
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		created := x["attacker_defined"] == true && x["hypothetical"] == true
		for _, k := range sortedKeys(x) {
			e := x[k]
			if created && (k == "workload_resource") {
				out[k] = "$workload"
				continue
			}
			if created && k == "workload_ref" {
				if wm, ok := e.(map[string]any); ok {
					c := make(map[string]any, len(wm))
					for wk, wv := range wm {
						c[wk] = wv
					}
					c["kind"], c["apiVersion"] = "$workload", "$workload"
					e = c
				}
			}
			out[k] = r.canon(e, k)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = r.canon(e, key)
		}
		return out
	}
	return v
}
