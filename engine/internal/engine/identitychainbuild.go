package engine

import (
	"slices"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Identity chain graph (identity-chain-design.md 8, 9).
//
// The states are named from the snapshot; the fixed rules add a Pod's
// ServiceAccount token (TOKEN_MOUNT, only a token mounted in it), the Pods
// of a node its root reaches (NODE_CONTAINS) and the node's kubelet
// credential (NODE_KUBELET). Each start (an observed Pod, or a
// ServiceAccount the graph holds) is searched per model, breadth first by
// relation edges (a fixed rule costs nothing; a self grant costs one),
// down to maxChainDepth of them; the cluster admin ends a chain. A virtual
// identity (a self grant of a role short of the admin) ends a chain too:
// what it reaches is not evaluated.

// maxChainDepth bounds the relation edges of a chain.
const maxChainDepth = 6

// maxChainReach bounds the reach rows (start, model).
const maxChainReach = 4096

// Chain state kinds.
const (
	StatePod            = "Pod"
	StateServiceAccount = "ServiceAccount"
	StateNode           = "Node"
	StateNodeRoot       = "NodeRoot"
	StateAdmin          = "Admin"
	StateVirtual        = "VirtualIdentity"
)

// Chain edge kinds (via).
const (
	ViaRelation    = "RELATION"
	ViaTokenMount  = "TOKEN_MOUNT"
	ViaNodeContain = "NODE_CONTAINS"
	ViaNodeKubelet = "NODE_KUBELET"
	// ViaSelfGrant: a ServiceAccount binds a role to itself (to a virtual
	// identity, or to the admin)
	ViaSelfGrant = "SELF_GRANT"
)

// fixedVia: a fixed rule (costs no relation edge in a chain).
func fixedVia(kind string) bool {
	return kind == ViaTokenMount || kind == ViaNodeContain || kind == ViaNodeKubelet
}

// ChainGrant is the binding a self grant creates: the role, and the
// namespace ("" cluster-wide).
type ChainGrant struct {
	Namespace          string
	RoleKind, RoleName string
	NamespaceAdmin     bool
}

// ChainState is one attacker state.
type ChainState struct {
	ID, Kind, Label, UID string
	Node                 string      // the node of a Pod
	Grant                *ChainGrant // a virtual identity's grant
}

// ChainVia is where an edge comes from: a fixed rule, a self grant, or the
// paths of one definition with the same source use (sorted), with the
// relation of the first of them that showed it.
type ChainVia struct {
	Kind                 string
	DefinitionRef        string
	Paths                []string
	SourceUse            string
	RelSource, RelTarget string
	Grant                *ChainGrant
}

// ChainGraphEdge is one edge of the graph (states by index).
type ChainGraphEdge struct {
	From, To int
	Via      ChainVia
	Models   []string // nil: every model (a fixed rule)
}

// ChainReach is what one start reaches under the models it lists (the
// models under which it reaches the same).
type ChainReach struct {
	Start      int
	Models     []string
	Admin      bool
	AdminDepth int   // relation edges of the shortest chain to the admin
	AdminChain []int // its edges in order
	// Reached counts the states reached through at least one relation edge
	Reached int
	// ChainOnlyPaths are the true paths ("<definition_ref>/<path_id>") a
	// reached state starts that the start does not start itself
	ChainOnlyPaths []string
}

// ChainGraph is the identity chain section of a run.
type ChainGraph struct {
	Complete bool
	Reasons  []string
	States   []ChainState
	Edges    []ChainGraphEdge
	Reach    []ChainReach
}

type chainBuilder struct {
	snap   *observation.Snapshot
	ix     *facts.Index
	env    *facts.Env
	states []ChainState
	byID   map[string]int
	edges  []ChainGraphEdge
	eKey   map[string]int
	// relEdges counts the relation edges; bound: one past maxChainEdges
	relEdges int
	bound    bool
	// podsOf: the observed Pods of a workload UID (any owner depth)
	podsOf map[string][]*observation.Resource
	podsOn map[string][]*observation.Resource // by node name
}

// BuildChains builds the identity chain graph of a run.
func BuildChains(run *Run) *ChainGraph {
	g := &ChainGraph{Complete: true}
	if run == nil || run.Context == nil || run.Context.Snapshot == nil {
		return g
	}
	b := newChainBuilder(run)
	reasons := map[string]bool{}
	type use struct {
		path   string
		models []string
	}
	uses := map[int][]use{} // state -> paths it starts
	for _, dr := range run.Definitions {
		ref := dr.Selected.Definition.Ref
		for _, pr := range dr.Paths {
			if pr.Chain == nil {
				continue
			}
			if pr.Relations != nil && !pr.Relations.Complete() {
				reasons["relations_incomplete"] = true
			}
			if pr.Chain.Bound > 0 {
				reasons["chain_bound"] = true
			}
			if pr.Chain.Unresolved > 0 {
				reasons["state_target_unresolved"] = true
			}
			key := ref + "/" + pr.Decl.ID
			for _, ce := range pr.Chain.Edges {
				for _, to := range b.resolve(ce.To) {
					for _, from := range b.resolve(ce.From) {
						b.edge(from, to, ChainVia{Kind: ViaRelation, DefinitionRef: ref, Paths: []string{pr.Decl.ID}, SourceUse: pr.Decl.SourceUse,
							RelSource: ce.RelSource, RelTarget: ce.RelTarget}, ce.Models)
					}
				}
			}
			toks := make([]string, 0, len(pr.Chain.Uses))
			for t := range pr.Chain.Uses {
				toks = append(toks, t)
			}
			sort.Strings(toks)
			for _, t := range toks {
				for _, s := range b.resolve(t) {
					uses[s] = append(uses[s], use{key, pr.Chain.Uses[t]})
				}
			}
		}
	}
	if run.VirtualUnresolved {
		reasons["self_grant_unresolved"] = true
	}
	// self grants: to the admin, or to a virtual identity whose own reach
	// is not followed
	for _, vi := range run.Virtual {
		g := vi.Grant
		from := b.saState(g.SANamespace, g.SAName)
		cg := &ChainGrant{Namespace: g.Namespace, RoleKind: g.RoleKind, RoleName: g.RoleName, NamespaceAdmin: g.NamespaceAdmin}
		if g.Admin {
			b.edge(from, b.resolve("admin")[0], ChainVia{Kind: ViaSelfGrant, Grant: cg}, vi.Models)
			continue
		}
		reasons["self_grant_not_followed"] = true
		b.edge(from, b.virtualState(g, cg), ChainVia{Kind: ViaSelfGrant, Grant: cg}, vi.Models)
	}
	b.fixedRules()
	if b.bound {
		reasons["chain_bound"] = true
	}
	perm := b.sortGraph()
	sorted := map[int][]use{}
	for s, us := range uses {
		sorted[perm[s]] = us
	}
	uses = sorted
	g.States, g.Edges = b.states, b.edges
	// the starts: Pods and ServiceAccounts the graph holds
	var starts []int
	for i, s := range b.states {
		if s.Kind == StatePod || s.Kind == StateServiceAccount {
			starts = append(starts, i)
		}
	}
	models := map[string]bool{}
	for _, e := range b.edges {
		for _, m := range e.Models {
			models[m] = true
		}
	}
	out := b.adjacency()
	ms := sortedKeys(models)
	for _, s := range starts {
		var rows []ChainReach // one per model, merged when equal
		for _, m := range ms {
			dist, par := b.search(out, s, m)
			r := ChainReach{Start: s, Models: []string{m}, AdminDepth: -1}
			for st, d := range dist {
				if d > 0 && st != s {
					r.Reached++
				}
			}
			if r.Reached == 0 {
				continue
			}
			if a, ok := b.byID["admin"]; ok {
				if d, ok := dist[a]; ok {
					r.Admin, r.AdminDepth = true, d
					for x := a; x != s; {
						e := par[x]
						r.AdminChain = append([]int{e}, r.AdminChain...)
						x = b.edges[e].From
					}
				}
			}
			// paths a reached state starts that the start's own states
			// (no relation edge) do not
			direct := map[string]bool{}
			chained := map[string]bool{}
			for st, d := range dist {
				for _, u := range uses[st] {
					if !hasModel(u.models, m) {
						continue
					}
					if d == 0 {
						direct[u.path] = true
					} else {
						chained[u.path] = true
					}
				}
			}
			for p := range chained {
				if !direct[p] {
					r.ChainOnlyPaths = append(r.ChainOnlyPaths, p)
				}
			}
			sort.Strings(r.ChainOnlyPaths)
			merged := false
			for i := range rows {
				if sameReach(rows[i], r) {
					rows[i].Models = append(rows[i].Models, m)
					merged = true
					break
				}
			}
			if !merged {
				rows = append(rows, r)
			}
		}
		for _, r := range rows {
			if len(g.Reach) >= maxChainReach {
				reasons["chain_bound"] = true
				break
			}
			g.Reach = append(g.Reach, r)
		}
	}
	for r := range reasons {
		g.Reasons = append(g.Reasons, r)
	}
	sort.Strings(g.Reasons)
	g.Complete = len(g.Reasons) == 0
	return g
}

func newChainBuilder(run *Run) *chainBuilder {
	ix := facts.IndexOf(run.Context)
	b := &chainBuilder{snap: run.Context.Snapshot, ix: ix, env: &facts.Env{Ctx: run.Context, Index: ix},
		byID: map[string]int{}, eKey: map[string]int{}}
	b.indexPods()
	return b
}

func sameReach(a, b ChainReach) bool {
	return a.Admin == b.Admin && a.AdminDepth == b.AdminDepth && a.Reached == b.Reached &&
		slices.Equal(a.AdminChain, b.AdminChain) && slices.Equal(a.ChainOnlyPaths, b.ChainOnlyPaths)
}

// sortGraph sorts the states by id and the edges by their ends and via,
// and returns the new index of every old state index.
func (b *chainBuilder) sortGraph() []int {
	order := make([]int, len(b.states))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return b.states[order[i]].ID < b.states[order[j]].ID })
	perm := make([]int, len(b.states))
	states := make([]ChainState, len(b.states))
	for n, o := range order {
		perm[o] = n
		states[n] = b.states[o]
	}
	b.states = states
	b.byID = make(map[string]int, len(states))
	for i, s := range states {
		b.byID[s.ID] = i
	}
	for i := range b.edges {
		b.edges[i].From, b.edges[i].To = perm[b.edges[i].From], perm[b.edges[i].To]
	}
	sort.Slice(b.edges, func(i, j int) bool {
		x, y := b.edges[i], b.edges[j]
		if x.From != y.From {
			return x.From < y.From
		}
		if x.To != y.To {
			return x.To < y.To
		}
		if x.Via.Kind != y.Via.Kind {
			return x.Via.Kind < y.Via.Kind
		}
		if x.Via.DefinitionRef != y.Via.DefinitionRef {
			return x.Via.DefinitionRef < y.Via.DefinitionRef
		}
		return x.Via.SourceUse < y.Via.SourceUse
	})
	b.eKey = nil // edges are final
	return perm
}

func hasModel(ms []string, m string) bool {
	if ms == nil {
		return true
	}
	for _, x := range ms {
		if x == m {
			return true
		}
	}
	return false
}

func (b *chainBuilder) indexPods() {
	b.podsOf = map[string][]*observation.Resource{}
	b.podsOn = map[string][]*observation.Resource{}
	for _, p := range b.ix.Kind("Pod") {
		if n := str(facts.PodSpec(p)["nodeName"]); n != "" {
			b.podsOn[n] = append(b.podsOn[n], p)
		}
		seen := map[string]bool{}
		cur := p
		for i := 0; cur != nil && i < 8; i++ {
			refs, _ := cur.Row["owner_references"].([]any)
			var next *observation.Resource
			for _, x := range refs {
				om, _ := x.(map[string]any)
				uid := str(om["uid"])
				if uid == "" || seen[uid] {
					continue
				}
				seen[uid] = true
				b.podsOf[uid] = append(b.podsOf[uid], p)
				if om["controller"] == true {
					next = b.snap.ByUID[uid]
				}
			}
			cur = next
		}
	}
}

// state returns the index of a state, adding it.
func (b *chainBuilder) state(s ChainState) int {
	if i, ok := b.byID[s.ID]; ok {
		return i
	}
	b.byID[s.ID] = len(b.states)
	b.states = append(b.states, s)
	return len(b.states) - 1
}

func (b *chainBuilder) podState(p *observation.Resource) int {
	return b.state(ChainState{ID: "pod:" + p.Ref.Namespace + "/" + p.Ref.Name, Kind: StatePod,
		Label: "Pod " + p.Ref.Namespace + "/" + p.Ref.Name, UID: p.Ref.UID, Node: str(facts.PodSpec(p)["nodeName"])})
}

func (b *chainBuilder) saState(ns, name string) int {
	s := ChainState{ID: "sa:" + ns + "/" + name, Kind: StateServiceAccount, Label: "ServiceAccount " + ns + "/" + name}
	if r := b.ix.Find("ServiceAccount", ns, name); r != nil {
		s.UID = r.Ref.UID
	}
	return b.state(s)
}

func (b *chainBuilder) nodeOf(nameOrUID string) *observation.Resource {
	if r := b.snap.ByUID[nameOrUID]; r != nil && r.Ref.Kind == "Node" {
		return r
	}
	return b.ix.Find("Node", "", nameOrUID)
}

func (b *chainBuilder) kubeletState(name string) int {
	s := ChainState{ID: "node:" + name, Kind: StateNode, Label: "Node " + name}
	if n := b.nodeOf(name); n != nil {
		s.UID = n.Ref.UID
	}
	return b.state(s)
}

// virtualState is a ServiceAccount with a role it bound to itself.
func (b *chainBuilder) virtualState(g operators.SelfGrant, cg *ChainGrant) int {
	sa := g.SANamespace + "/" + g.SAName
	scope := g.Namespace
	if scope == "" {
		scope = "*"
	}
	label := "ServiceAccount " + sa + " + " + g.RoleKind + " " + g.RoleName
	switch {
	case g.NamespaceAdmin:
		label = "ServiceAccount " + sa + " as admin of namespace " + g.Namespace
	case g.Namespace == "":
		label += " cluster-wide"
	default:
		label += " in namespace " + g.Namespace
	}
	return b.state(ChainState{ID: "virtual:" + sa + ":" + scope + ":" + g.RoleKind + "/" + g.RoleName, Kind: StateVirtual, Label: label, Grant: cg})
}

func (b *chainBuilder) rootState(n *observation.Resource) int {
	return b.state(ChainState{ID: "noderoot:" + n.Ref.Name, Kind: StateNodeRoot, Label: "NodeRoot " + n.Ref.Name, UID: n.Ref.UID})
}

// adminFiles are the host file purposes that make the reader a cluster
// admin; kubeletFiles those that hand it the node's kubelet credential.
var (
	adminFiles = map[string]bool{"administrative_kubeconfig": true, "kubernetes_pki_private_key": true,
		"kubernetes_pki_tree": true, "etcd_data_directory": true, "controller_manager_kubeconfig": true}
	kubeletFiles = map[string]bool{"kubelet_kubeconfig": true}
	// the kubeadm default paths of those purposes, for a host file named
	// by its path
	filePurposes = map[string]string{"/etc/kubernetes/admin.conf": "administrative_kubeconfig",
		"/etc/kubernetes/super-admin.conf": "administrative_kubeconfig", "/etc/kubernetes/pki/ca.key": "kubernetes_pki_private_key",
		"/etc/kubernetes/pki": "kubernetes_pki_tree", "/var/lib/etcd": "etcd_data_directory",
		"/etc/kubernetes/controller-manager.conf": "controller_manager_kubeconfig",
		"/etc/kubernetes/kubelet.conf":            "kubelet_kubeconfig", "/var/lib/kubelet/pki": "kubelet_kubeconfig",
		"/var/lib/kubelet/pki/kubelet-client-current.pem": "kubelet_kubeconfig"}
)

// resolve names a token's states (none when the snapshot cannot).
func (b *chainBuilder) resolve(tok string) []int {
	kind, rest, _ := strings.Cut(tok, ":")
	switch kind {
	case "admin":
		return []int{b.state(ChainState{ID: "admin", Kind: StateAdmin, Label: "cluster admin"})}
	case "pod":
		if r := b.snap.ByUID[rest]; r != nil && r.Ref.Kind == "Pod" {
			return []int{b.podState(r)}
		}
	case "wl":
		var out []int
		for _, p := range b.podsOf[rest] {
			out = append(out, b.podState(p))
		}
		return out
	case "noderoot":
		if n := b.nodeOf(rest); n != nil {
			return []int{b.rootState(n)}
		}
	case "kubelet":
		if n := b.nodeOf(rest); n != nil {
			return []int{b.kubeletState(n.Ref.Name)}
		}
	case "sa":
		if ns, name, ok := strings.Cut(rest, "/"); ok && name != "" {
			return []int{b.saState(ns, name)}
		}
	case "secret":
		r := b.snap.ByUID[rest]
		if r == nil || r.Ref.Kind != "Secret" {
			return nil
		}
		if sa := facts.SecretTokenServiceAccount(b.env, r.Ref.Namespace, r.Ref.Name); sa != "" {
			return []int{b.saState(r.Ref.Namespace, sa)}
		}
	case "hostfile":
		// <node>:<purpose>:<path> (a host file row) or <node>:<path>
		node, file, ok := strings.Cut(rest, ":")
		if !ok {
			return nil
		}
		if podUID, plugin, vol, ok := facts.TokenFileOf(file); ok {
			// a kubelet Pod token file: the ServiceAccount it authenticates as
			return b.tokenFileState(podUID, plugin, vol)
		}
		purpose := file
		if p, _, ok := strings.Cut(file, ":"); ok {
			purpose = p
		}
		if pp, ok := filePurposes[purpose]; ok {
			purpose = pp
		}
		switch {
		case adminFiles[purpose]:
			return b.resolve("admin")
		case kubeletFiles[purpose]:
			if n := b.nodeOf(node); n != nil {
				return []int{b.kubeletState(n.Ref.Name)}
			}
		}
	}
	return nil
}

// tokenFileState is the ServiceAccount state of a Pod's token volume: the
// Pod's own ServiceAccount (projected) or the ServiceAccount of the token
// Secret the volume mounts.
func (b *chainBuilder) tokenFileState(podUID, plugin, volume string) []int {
	pod := b.snap.ByUID[podUID]
	if pod == nil || pod.Ref.Kind != "Pod" {
		return nil
	}
	if plugin == "projected" {
		return []int{b.saState(pod.Ref.Namespace, facts.ServiceAccountOf(pod))}
	}
	vols, _ := facts.PodSpec(pod)["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		if str(vm["name"]) != volume {
			continue
		}
		sec, _ := vm["secret"].(map[string]any)
		if sa := facts.SecretTokenServiceAccount(b.env, pod.Ref.Namespace, str(sec["secretName"])); sa != "" {
			return []int{b.saState(pod.Ref.Namespace, sa)}
		}
	}
	return nil
}

// edge adds an edge (models nil: every model) or adds its paths and
// models to the edge of the same ends, kind, definition and source use.
func (b *chainBuilder) edge(from, to int, via ChainVia, models []string) {
	if from == to {
		return
	}
	k := strings.Join([]string{itoa(from), itoa(to), via.Kind, via.DefinitionRef, via.SourceUse}, "\x00")
	if i, ok := b.eKey[k]; ok {
		e := &b.edges[i]
		for _, m := range models {
			if !hasModel(e.Models, m) {
				e.Models = append(e.Models, m)
			}
		}
		sort.Strings(e.Models)
		for _, p := range via.Paths {
			if !slices.Contains(e.Via.Paths, p) {
				e.Via.Paths = append(e.Via.Paths, p)
			}
		}
		sort.Strings(e.Via.Paths)
		return
	}
	if via.Kind == ViaRelation && b.relEdges >= maxChainEdges {
		b.bound = true
		return
	}
	via.Paths = append([]string(nil), via.Paths...)
	b.eKey[k] = len(b.edges)
	if via.Kind == ViaRelation {
		b.relEdges++
	}
	ms := append([]string(nil), models...)
	sort.Strings(ms)
	b.edges = append(b.edges, ChainGraphEdge{From: from, To: to, Via: via, Models: ms})
}

// fixedRules adds the rules between states: a Pod in the graph gives the
// tokens mounted in it; a node's root gives every Pod on the node and the
// node's kubelet credential.
func (b *chainBuilder) fixedRules() {
	// a node root reaches its Pods (which then need their own rules)
	for i := 0; i < len(b.states); i++ {
		s := b.states[i]
		if s.Kind != StateNodeRoot {
			continue
		}
		name := strings.TrimPrefix(s.ID, "noderoot:")
		b.edge(i, b.kubeletState(name), ChainVia{Kind: ViaNodeKubelet}, nil)
		for _, p := range b.podsOn[name] {
			b.edge(i, b.podState(p), ChainVia{Kind: ViaNodeContain}, nil)
		}
	}
	for i := 0; i < len(b.states); i++ {
		s := b.states[i]
		if s.Kind != StatePod {
			continue
		}
		p := b.snap.ByUID[s.UID]
		if p == nil {
			continue
		}
		for _, sa := range facts.MountedTokenServiceAccounts(b.env, p) {
			b.edge(i, b.saState(p.Ref.Namespace, sa), ChainVia{Kind: ViaTokenMount}, nil)
		}
	}
}

// adjacency lists each state's outgoing edges.
func (b *chainBuilder) adjacency() [][]int {
	out := make([][]int, len(b.states))
	for i, e := range b.edges {
		out[e.From] = append(out[e.From], i)
	}
	return out
}

// search finds the states a start reaches under a model and the relation
// edges each takes (fixed rules cost nothing), with the edge each was first
// reached by: level by level, a level closed over the fixed rules before
// the next. The admin is not left.
func (b *chainBuilder) search(out [][]int, start int, model string) (map[int]int, map[int]int) {
	dist := map[int]int{start: 0}
	par := map[int]int{}
	admin, hasAdmin := b.byID["admin"]
	level := []int{start}
	for d := 0; len(level) > 0; d++ {
		var next []int
		stack := append([]int(nil), level...)
		for len(stack) > 0 {
			x := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if dist[x] != d || (hasAdmin && x == admin) {
				continue
			}
			for _, ei := range out[x] {
				e := b.edges[ei]
				if !hasModel(e.Models, model) {
					continue
				}
				if _, seen := dist[e.To]; seen {
					continue
				}
				if fixedVia(e.Via.Kind) {
					dist[e.To], par[e.To] = d, ei
					stack = append(stack, e.To)
				} else if d < maxChainDepth {
					next = append(next, ei)
				}
			}
		}
		level = level[:0]
		for _, ei := range next {
			to := b.edges[ei].To
			if _, seen := dist[to]; !seen {
				dist[to], par[to] = d+1, ei
				level = append(level, to)
			}
		}
	}
	return dist, par
}
