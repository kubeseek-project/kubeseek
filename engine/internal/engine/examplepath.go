package engine

import "strings"

// Light relation examples (relations inventory design 14).
//
// A relation's example_lineage names a whole witness retained in the report,
// which the evidence budget may leave out. Every relation also keeps an
// example path: the steps of one of its witnesses with the objects each step
// chose, named as the relation ends are (label, kind, uid), and the step's
// action and request. Request bodies, fingerprints, lineage digests, label
// and property rows and returned data are left out. The witness is the
// relation's retained example when it has one, else the first witness that
// showed the relation. The paths stay in memory within exampleRoomBytes for
// the whole run (settled definitions keep theirs in selection order); the
// report lists them within its own bound.

// maxExampleObjects bounds the objects kept of one choice.
const maxExampleObjects = 4

// exampleRoomBytes bounds the example paths a run keeps.
const exampleRoomBytes = 16 << 20

// ExamplePath is one witness of a relation, step by step.
type ExamplePath struct {
	Model string
	Steps []ExampleStep
	// Omitted counts the choices that name no object and no request.
	Omitted int
	// Size is about the bytes of its JSON.
	Size int64
}

// ExampleStep is a step of an example path: the entry, the definition's
// bindings no step reads ("path"), or a declared step.
type ExampleStep struct {
	Step, Action, Request string
	Objects               []ExampleObject
}

// ExampleObject is an object a step chose; Role is the choice's name (or the
// reference it came from).
type ExampleObject struct {
	Role, Label, Kind, UID string
}

// exampleRefKeys are the keys of a choice that hold an object reference.
var exampleRefKeys = []string{"resource_ref", "target_ref", "pod_ref", "serviceaccount_ref", "operator_ref",
	"data_ref", "node_ref", "parent_workload_ref", "target"}

// exampleSkipKeys are the keys of a choice not searched for references.
var exampleSkipKeys = map[string]bool{"body": true, "bodies": true, "labels": true, "properties": true}

// examplePathOf returns a function making the example path of a witness
// (wire choices) once, when it is first needed.
func (e *pathEval) examplePathOf(wch map[string]any) func() *ExamplePath {
	var p *ExamplePath
	return func() *ExamplePath {
		if p == nil {
			p = e.examplePath(wch)
		}
		return p
	}
}

// examplePath makes the example path of a witness (wire choices).
func (e *pathEval) examplePath(wch map[string]any) *ExamplePath {
	steps, _ := e.path.Doc["steps"].([]any)
	order := []string{"entry", "path"}
	action := map[string]string{}
	reads := map[string]string{} // binding name -> the first step reading it
	for _, s := range steps {
		sm, _ := s.(map[string]any)
		id := str(sm["id"])
		if id == "" {
			continue
		}
		order = append(order, id)
		action[id] = str(sm["use"])
		with, _ := sm["with"].(map[string]any)
		for _, k := range sortedKeys(with) {
			v := str(with[k])
			if !strings.HasPrefix(v, "$bindings.") {
				continue
			}
			name := strings.TrimPrefix(v, "$bindings.")
			if i := strings.IndexByte(name, '.'); i >= 0 {
				name = name[:i]
			}
			if _, ok := reads[name]; !ok {
				reads[name] = id
			}
		}
	}
	groups := map[string][]string{}
	var bound [][2]string // path bindings, after the steps' own choices
	for _, k := range sortedKeys(wch) {
		g := "path"
		switch {
		case k == "entry":
			g = "entry"
		case strings.HasPrefix(k, "path."):
			if s, ok := reads[strings.TrimPrefix(k, "path.")]; ok {
				g = s
			}
			bound = append(bound, [2]string{g, k})
			continue
		default:
			if i := strings.IndexByte(k, '.'); i > 0 {
				g = k[:i]
			}
		}
		if _, ok := action[g]; !ok && g != "entry" && g != "path" {
			order = append(order, g) // a choice of no declared step: after the steps
			action[g] = ""
		}
		groups[g] = append(groups[g], k)
	}
	for _, b := range bound {
		groups[b[0]] = append(groups[b[0]], b[1])
	}
	out := &ExamplePath{Model: e.model.ID}
	seenStep := map[string]bool{}
	for _, id := range order {
		if seenStep[id] {
			continue
		}
		seenStep[id] = true
		st := ExampleStep{Step: id, Action: action[id]}
		seen := map[string]bool{} // an object several choices of the step name
		for _, k := range groups[id] {
			role := k
			if i := strings.LastIndexByte(k, '.'); i >= 0 {
				role = k[i+1:]
			}
			objs, named := exampleObjects(role, wch[k], seen)
			req := exampleRequest(wch[k])
			if !named && req == "" {
				out.Omitted++
				continue
			}
			st.Objects = append(st.Objects, objs...)
			if st.Request == "" {
				st.Request = req
			}
		}
		if len(st.Objects) == 0 && st.Request == "" && st.Action == "" {
			continue
		}
		out.Steps = append(out.Steps, st)
	}
	out.Size = out.size()
	return out
}

// size is about the bytes of the path's JSON.
func (p *ExamplePath) size() int64 {
	n := int64(60 + len(p.Model))
	for _, s := range p.Steps {
		n += int64(50 + len(s.Step) + len(s.Action) + len(s.Request))
		for _, o := range s.Objects {
			n += int64(50 + len(o.Role) + len(o.Label) + len(o.Kind) + len(o.UID))
		}
	}
	return n
}

// exampleObjects names the objects of a choice value not in seen (the
// step's objects so far): an execution's Pod and ServiceAccount, the value
// itself when it is a reference, the references it holds (named by their
// key) and those one map below (named by that map's key). named reports
// whether the choice names any object, new or seen.
func exampleObjects(role string, v any, seen map[string]bool) (out []ExampleObject, named bool) {
	m, _ := v.(map[string]any)
	if m == nil {
		return nil, false
	}
	add := func(role string, r map[string]any) {
		o, ok := exampleObject(role, r)
		if !ok {
			return
		}
		named = true
		if len(out) >= maxExampleObjects || seen[o.Label+"\x00"+o.UID] {
			return
		}
		seen[o.Label+"\x00"+o.UID] = true
		out = append(out, o)
	}
	if ex, _ := m["execution"].(map[string]any); ex != nil {
		pod, _ := ex["pod_ref"].(map[string]any)
		sa, _ := ex["serviceaccount_ref"].(map[string]any)
		add("pod", pod)
		add("serviceaccount", sa)
		return out, named
	}
	if isExampleRef(m) {
		add(role, m)
	}
	refs := func(m map[string]any, name func(k string) string) {
		for _, k := range exampleRefKeys {
			if r, _ := m[k].(map[string]any); r != nil && (k != "target" || isExampleRef(r)) {
				add(name(k), r)
			}
		}
	}
	refs(m, func(k string) string {
		if k == "resource_ref" || k == "target" {
			return role
		}
		return strings.TrimSuffix(k, "_ref")
	})
	for _, k := range sortedKeys(m) {
		sub, _ := m[k].(map[string]any)
		if sub == nil || exampleSkipKeys[k] || isRefKey(k) {
			continue
		}
		refs(sub, func(string) string { return k })
	}
	return out, named
}

func isRefKey(k string) bool {
	for _, r := range exampleRefKeys {
		if k == r {
			return true
		}
	}
	return false
}

// isExampleRef reports whether a map is an object reference itself.
func isExampleRef(m map[string]any) bool {
	if str(m["kind"]) == "" || str(m["name"]) == "" {
		return false
	}
	_, uid := m["uid"]
	_, api := m["apiVersion"]
	return uid || api
}

// exampleObject names one referenced object; engine-internal objects (a
// method candidate named by a digest, kubeseek.io requests) are not shown.
func exampleObject(role string, r map[string]any) (ExampleObject, bool) {
	if r == nil {
		return ExampleObject{}, false
	}
	if rr, _ := r["resource_ref"].(map[string]any); rr != nil {
		r = rr
	}
	kind := str(r["kind"])
	if kind == "" || kind == "MethodCandidate" || strings.HasPrefix(str(r["apiVersion"]), "kubeseek.io/") {
		return ExampleObject{}, false
	}
	label := refLabel(r)
	if label == "" {
		return ExampleObject{}, false
	}
	return ExampleObject{Role: role, Label: label, Kind: kind, UID: str(r["uid"])}, true
}

// exampleRequest is a choice's request: its verb and resource (a request
// it holds, or its own), else its operation.
func exampleRequest(v any) string {
	m, _ := v.(map[string]any)
	if m == nil {
		return ""
	}
	verb, res, sub := str(m["verb"]), str(m["resource"]), str(m["subresource"])
	if req, _ := m["request"].(map[string]any); req != nil && verb == "" {
		verb, res, sub = str(req["verb"]), str(req["resource"]), str(req["subresource"])
	}
	if verb != "" && res != "" && verb != "*" && res != "*" {
		if sub != "" {
			res += "/" + sub
		}
		return verb + " " + res
	}
	if op := str(m["operation"]); op != "" && len(op) <= 64 {
		return op
	}
	return ""
}

// notePaths gives the relations of set (without one) the example path of
// this witness.
func (mr *ModelRun) notePaths(set int32, path func() *ExamplePath) {
	if mr.rel == nil || set < 0 || path == nil {
		return
	}
	for _, r := range mr.rel.sets[set] {
		if rel := mr.rel.list[r]; rel.path == nil {
			rel.path = path()
		}
	}
}

// exampleRoom bounds the example paths a run keeps.
type exampleRoom struct {
	used int64
}

// admit keeps the example paths of a settled definition, in selection and
// relation order, while the run's stay within exampleRoomBytes; the others
// are let go (PathOmitted).
func (x *exampleRoom) admit(dr *DefinitionRun) {
	if x == nil || dr == nil {
		return
	}
	for _, pr := range dr.Paths {
		if pr.Relations == nil {
			continue
		}
		for _, r := range pr.Relations.Items {
			if r.Path == nil {
				continue
			}
			if x.used+r.Path.Size > exampleRoomBytes {
				r.Path, r.PathOmitted = nil, true
				continue
			}
			x.used += r.Path.Size
		}
	}
}
