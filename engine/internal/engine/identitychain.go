package engine

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
)

// Identity chains: state edges (identity-chain-design.md).
//
// A true witness of a path that gives the attacker a state
// (info.final_effect_state) is also recorded as edges from the state its
// start acts from to the states its target gives. The edges are taken from
// the witness before the relations fold their ends (the start's Pod and
// node, the target object and its node), so a Pod start keeps its own node.
// How the start acts is the path's source use (catalog.PathDecl.SourceUse):
// from inside the start (its Pod) or with its credential (the
// ServiceAccount, or the kubelet identity, it calls the API as).
//
// Ends are recorded as tokens and named from the snapshot when the graph is
// built (identitychainbuild.go):
//
//	admin                    cluster-admin equivalent
//	pod:<uid>                code running in an observed Pod
//	wl:<uid>                 code running in every Pod of an observed workload
//	noderoot:<uid>           root on an observed Node
//	kubelet:<name>           the kubelet credential of a Node (by name)
//	sa:<namespace>/<name>    a ServiceAccount's token
//	secret:<uid>             an observed Secret (a ServiceAccount token one gives it)
//	hostfile:<node>:<file>   a host file by purpose or path (node by name or UID)
//
// Every true witness of every path also notes the start state it acted
// from (uses), so the graph can tell which paths a start reaches only
// through a chain.

// maxChainEdges bounds the distinct state edges one model run records; the
// witnesses with an edge past it are counted (chainRun.bound).
const maxChainEdges = 8192

// maxChainUses bounds the distinct start states one model run notes.
const maxChainUses = 8192

// chainRun is the state edges of a model run.
type chainRun struct {
	byKey map[string]int
	list  []*chainEdge
	uses  map[string]bool
	bound uint64
	// unresolved: witnesses whose targets name no state the definition
	// gives (a namespace, a Pod not observed and not described)
	unresolved uint64
}

// chainEdge is one state edge of a path: from and to are tokens; the
// relation that shows it is named as the relation list names it.
type chainEdge struct {
	from, to             string
	relSource, relTarget string
}

func (mr *ModelRun) chains() *chainRun {
	if mr.chain == nil {
		mr.chain = &chainRun{byKey: map[string]int{}, uses: map[string]bool{}}
	}
	return mr.chain
}

func (cr *chainRun) add(from, to, relSource, relTarget string) bool {
	if from == to {
		return true
	}
	k := from + "\x00" + to
	if _, ok := cr.byKey[k]; ok {
		return true
	}
	if len(cr.list) >= maxChainEdges {
		return false
	}
	cr.byKey[k] = len(cr.list)
	cr.list = append(cr.list, &chainEdge{from: from, to: to, relSource: relSource, relTarget: relTarget})
	return true
}

func (cr *chainRun) use(from string) {
	if len(cr.uses) < maxChainUses {
		cr.uses[from] = true
	}
}

// noteChain records the state edges of one true witness (wire choices;
// seed: an untraced lineage, which has its entry and target only) from the
// state from (chainSource, seedSource). src and folded name the relation as
// the list does; ends are its targets before folding.
func (e *pathEval) noteChain(mr *ModelRun, wch map[string]any, from string, seed bool, src string, ends []*RelEnd, folded []*RelEnd) {
	if from == "" {
		return
	}
	cr := mr.chains()
	cr.use(from)
	if e.def == nil || e.def.EffectState == "" {
		return
	}
	past, gained := false, false
	for i, end := range ends {
		label := ""
		if i < len(folded) && folded[i] != nil {
			label = folded[i].Label
		}
		for _, to := range e.chainGains(wch, end, seed) {
			gained = true
			if !cr.add(from, to, src, label) {
				past = true
			}
		}
	}
	if !seed {
		for _, to := range e.chainStepGains(wch) {
			gained = true
			if !cr.add(from, to, src, endLabel(firstEnd(folded))) {
				past = true
			}
		}
	}
	if past {
		cr.bound++
	}
	if !gained {
		// the definition gives a state the witness's targets do not name
		cr.unresolved++
	}
}

func firstEnd(ends []*RelEnd) *RelEnd {
	for _, e := range ends {
		if e != nil {
			return e
		}
	}
	return nil
}

// chainSource is the state the witness's start acts from ("" when it has
// none the graph holds: an external network position, a user that is not a
// node, a controlled webhook).
func (e *pathEval) chainSource(wch, went map[string]any, seed bool) string {
	switch e.path.SourceUse {
	case catalog.SourcePosition:
		return startPod(went)
	case catalog.SourceIdentity:
		if step := e.path.CredentialStep; step != "" {
			if seed {
				// an untraced lineage keeps no choice of the step: the
				// Pod the credential is read in holds it
				return startPod(went)
			}
			cred, _ := wch[step+".target"].(map[string]any)
			if t := identityToken(cred["subject_ref"]); t != "" {
				return t
			}
			return identityToken(cred["resource_ref"])
		}
		op, _ := went["operator"].(map[string]any)
		return identityToken(op["resource_ref"])
	}
	return ""
}

// seedSource is chainSource of an untraced lineage's internal entry,
// cached by the entry row.
func (e *pathEval) seedSource(entry any) string {
	p := rowPointer(entry)
	if s, ok := e.chainFrom[p]; ok && p != 0 {
		return s.from
	}
	went, _ := toWire(entry).(map[string]any)
	from := e.chainSource(nil, went, true)
	if p != 0 {
		if e.chainFrom == nil {
			e.chainFrom = map[uintptr]chainFromEntry{}
		}
		e.chainFrom[p] = chainFromEntry{row: entry, from: from}
	}
	return from
}

// chainFromEntry holds the row, so its address is not reused while the
// cache lives.
type chainFromEntry struct {
	row  any
	from string
}

// startPod is the observed Pod of a start: the execution's, else the Pod
// network position's.
func startPod(went map[string]any) string {
	if ex, _ := went["execution"].(map[string]any); ex != nil {
		for _, k := range []string{"pod_ref", "resource_ref"} {
			if r, _ := ex[k].(map[string]any); str(r["kind"]) == "Pod" && str(r["uid"]) != "" {
				return "pod:" + str(r["uid"])
			}
		}
	}
	if s, _ := went["source"].(map[string]any); s != nil && str(s["kind"]) == "POD_NETWORK" {
		if r, _ := s["pod_ref"].(map[string]any); str(r["uid"]) != "" {
			return "pod:" + str(r["uid"])
		}
	}
	return ""
}

// identityToken is the identity state of a subject reference: a
// ServiceAccount, or a node's kubelet (system:node:<name>).
func identityToken(v any) string {
	r, _ := v.(map[string]any)
	switch str(r["kind"]) {
	case "ServiceAccount":
		if str(r["name"]) != "" {
			return "sa:" + str(r["namespace"]) + "/" + str(r["name"])
		}
	case "User":
		if n, ok := strings.CutPrefix(str(r["name"]), "system:node:"); ok && n != "" {
			return "kubelet:" + n
		}
	}
	return ""
}

// chainGains are the states one target of the witness gives under the
// definition's final_effect_state.
func (e *pathEval) chainGains(wch map[string]any, end *RelEnd, seed bool) []string {
	switch e.def.EffectState {
	case catalog.EffectStateAdmin:
		return []string{"admin"}
	case catalog.EffectStateNodeRoot:
		// the node the last step acts on: a target Node, the node of its
		// target (a static Pod's node_ref), the node a static Pod's
		// generated name carries
		var out []string
		if end != nil && end.Kind == "Node" && end.UID != "" {
			out = append(out, "noderoot:"+end.UID)
		}
		if !seed {
			t, _ := wch[e.lastStepID()+".target"].(map[string]any)
			if n, _ := t["node_ref"].(map[string]any); str(n["uid"]) != "" {
				out = append(out, "noderoot:"+str(n["uid"]))
			}
			for _, ex := range e.lastStepExecutions(wch) {
				if n, _ := ex["node_ref"].(map[string]any); ex["attacker_defined"] == true && str(n["uid"]) != "" {
					out = append(out, "noderoot:"+str(n["uid"]))
				}
			}
		}
		if len(out) == 0 && end != nil && end.Kind == "Pod" && end.UID == "" {
			if ref, ok := strings.CutPrefix(end.Label, "Pod "); ok {
				_, name, _ := strings.Cut(ref, "/")
				if rest, ok := strings.CutPrefix(name, "kubeseek-static-"); ok {
					if _, node, ok := strings.Cut(rest, "-"); ok && e.isNode(node) {
						out = append(out, "noderoot:"+node)
					}
				}
			}
		}
		return dedupe(out)
	case catalog.EffectStateWorkloadPosition:
		var out []string
		if end != nil && end.UID != "" {
			switch {
			case end.Kind == "Pod":
				out = append(out, "pod:"+end.UID)
			case workloadKinds[end.Kind]:
				out = append(out, "wl:"+end.UID)
			}
		}
		if !seed {
			for _, ex := range e.lastStepExecutions(wch) {
				if t := executionGain(ex); t != "" {
					out = append(out, t)
				}
			}
		}
		return dedupe(out)
	case catalog.EffectStateCredential:
		if end == nil {
			return nil
		}
		switch end.Kind {
		case "ServiceAccount":
			if ref, ok := strings.CutPrefix(end.Label, "ServiceAccount "); ok && strings.Contains(ref, "/") {
				return []string{"sa:" + ref}
			}
		case "Secret":
			if end.UID != "" {
				return []string{"secret:" + end.UID}
			}
		case "HostFile":
			if rest, ok := strings.CutPrefix(end.Label, "HostFile "); ok {
				return []string{"hostfile:" + rest}
			}
		}
	}
	return nil
}

// chainStepGains are the states the definition's
// final_effect_state_actions give: the ServiceAccount whose token their
// step requests.
func (e *pathEval) chainStepGains(wch map[string]any) []string {
	if len(e.def.EffectStateActions) == 0 {
		return nil
	}
	acts := map[string]bool{}
	for _, a := range e.def.EffectStateActions {
		acts[a] = true
	}
	var out []string
	steps, _ := e.path.Doc["steps"].([]any)
	for _, s := range steps {
		step, _ := s.(map[string]any)
		if !acts[str(step["use"])] {
			continue
		}
		t, _ := wch[str(step["id"])+".target"].(map[string]any)
		if tok := identityToken(t["resource_ref"]); strings.HasPrefix(tok, "sa:") {
			out = append(out, tok)
		}
	}
	return dedupe(out)
}

// lastStepExecutions are the executions the path's last step chose or
// produced (its target, a result set's members, an emitted execution).
func (e *pathEval) lastStepExecutions(wch map[string]any) []map[string]any {
	prefix := e.lastStepID() + "."
	keys := make([]string, 0, 4)
	for k := range wch {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []map[string]any
	add := func(m map[string]any) {
		if m != nil && (m["pod_ref"] != nil || m["pod_spec"] != nil) {
			out = append(out, m)
		}
	}
	for _, k := range keys {
		if strings.HasSuffix(k, ".proposal") {
			continue
		}
		m, _ := wch[k].(map[string]any)
		if m == nil {
			continue
		}
		if members, ok := m["members"].([]any); ok {
			for _, x := range members {
				mm, _ := x.(map[string]any)
				add(mm)
			}
			continue
		}
		add(m)
	}
	return out
}

// executionGain is the state an execution gives: an observed Pod's
// position, or the token of the ServiceAccount a Pod the attacker defines
// runs as when its spec mounts one.
func executionGain(ex map[string]any) string {
	pr, _ := ex["pod_ref"].(map[string]any)
	if ex["attacker_defined"] != true {
		if str(pr["uid"]) != "" {
			return "pod:" + str(pr["uid"])
		}
		return ""
	}
	spec, _ := ex["pod_spec"].(map[string]any)
	if !specMountsToken(spec) {
		return ""
	}
	return identityToken(ex["serviceaccount_ref"])
}

// specMountsToken reports whether a Pod spec the attacker writes gets a
// ServiceAccount token: an explicit projected token volume, or automount
// not turned off.
func specMountsToken(spec map[string]any) bool {
	if spec == nil {
		return false
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		proj, _ := vm["projected"].(map[string]any)
		srcs, _ := proj["sources"].([]any)
		for _, s := range srcs {
			if sm, _ := s.(map[string]any); sm["serviceAccountToken"] != nil {
				return true
			}
		}
	}
	b, ok := spec["automountServiceAccountToken"].(bool)
	return !ok || b
}

func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---- path plan -------------------------------------------------------------

// ChainEdge is one state edge of a path over its models (tokens).
type ChainEdge struct {
	From, To             string
	RelSource, RelTarget string
	Models               []string
}

// ChainPlan is the state edges of a path and the start states its true
// witnesses acted from, by model.
type ChainPlan struct {
	Edges []ChainEdge
	Uses  map[string][]string // token -> models
	// Bound: witnesses with an edge past maxChainEdges
	Bound uint64
	// Unresolved: witnesses whose targets name no state
	Unresolved uint64
}

// planChain merges the state edges of a path's models.
func planChain(pr *PathRun) *ChainPlan {
	var out *ChainPlan
	byKey := map[string]int{}
	for _, mr := range pr.Models {
		cr := mr.chain
		if cr == nil || mr.Result == nil {
			continue
		}
		if out == nil {
			out = &ChainPlan{Uses: map[string][]string{}}
		}
		id := mr.Profile.ID
		if mr.ReusedFrom == "" {
			out.Bound = sat(out.Bound, cr.bound)
			out.Unresolved = sat(out.Unresolved, cr.unresolved)
		}
		for _, ce := range cr.list {
			k := ce.from + "\x00" + ce.to
			i, ok := byKey[k]
			if !ok {
				i = len(out.Edges)
				byKey[k] = i
				out.Edges = append(out.Edges, ChainEdge{From: ce.from, To: ce.to, RelSource: ce.relSource, RelTarget: ce.relTarget})
			}
			if m := out.Edges[i].Models; len(m) == 0 || m[len(m)-1] != id {
				out.Edges[i].Models = append(out.Edges[i].Models, id)
			}
		}
		for u := range cr.uses {
			if m := out.Uses[u]; len(m) == 0 || m[len(m)-1] != id {
				out.Uses[u] = append(out.Uses[u], id)
			}
		}
	}
	if out != nil {
		sort.Slice(out.Edges, func(i, j int) bool {
			if out.Edges[i].From != out.Edges[j].From {
				return out.Edges[i].From < out.Edges[j].From
			}
			return out.Edges[i].To < out.Edges[j].To
		})
	}
	return out
}
