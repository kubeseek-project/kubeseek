package operators

import (
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Controller delegation (KubeSeek-070/071). A
// custom resource is data the API server stores; the controller that
// processes it acts with its own identity, and the API server authorizes
// that identity only. Whether the controller follows a reference into
// another namespace is its code's choice: the engine assumes nothing about
// it. A controller behavior catalog entry (observation.ControllerCatalog)
// decides it; without one the engine infers from the CRD schema and RBAC
// and decides only what holds for every possible controller (F), else
// UNKNOWN.

func init() {
	Register("crd.cross_namespace_reference", crdCrossNamespaceReference)
	Register("controller.delegated_read", controllerDelegatedRead)
	Register("controller.delivers_reference", controllerDeliversReference)
}

const opCreateCR = "create_custom_resource"

// crdCrossNamespaceReference (condition 2): the created custom resource has
// an author-written reference that may point to a Secret in another
// namespace (facts/crdrefs.go found it in the CRD schema or the catalog).
func crdCrossNamespaceReference(env Env, args map[string]any) *evaluate.Result {
	prop, _ := args["proposal"].(map[string]any)
	if prop == nil || str(prop["operation"]) != opCreateCR {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "proposal_not_custom_resource_creation", nil)
	}
	ref, _ := prop["reference"].(map[string]any)
	d := map[string]any{"custom_resource": prop["crd_ref"], "field": ref["path"], "evidence": ref["evidence"]}
	if why := str(ref["undecided"]); why != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
	}
	if ref["evidence"] == "CATALOG" {
		return evaluate.Decided(true, "reference_field_cataloged", d)
	}
	for _, e := range catalogEntries(ctxOf(env), prop) {
		for _, r := range e.References {
			if r.Field == str(ref["path"]) {
				d["catalog_entry"] = e.ID
				return evaluate.Decided(true, "reference_field_cataloged", d)
			}
		}
	}
	if ref["validated"] == true {
		// a CRD validation rule may forbid a reference into another
		// namespace; the engine does not evaluate it on an attacker body
		return evaluate.Unresolved(evaluate.StatusInputMissing, "crd_validation_rule_not_evaluated", d)
	}
	return evaluate.Decided(true, "cross_namespace_reference_field", d)
}

func catalogEntries(oc *observation.Context, prop map[string]any) []observation.CatalogEntry {
	if oc == nil || oc.ControllerCatalog == nil {
		return nil
	}
	group, kind := str(prop["api_group"]), str(prop["kind"])
	var out []observation.CatalogEntry
	for _, e := range oc.ControllerCatalog.Entries {
		if e.Group == group && e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// catalogDecision is the catalog's say on one reference of one custom
// resource: the entries whose controller runs, best tier first.
type catalogDecision struct {
	matched   bool
	conflict  bool
	entry     observation.CatalogEntry
	ref       *observation.CatalogReference // nil: the controller does not follow this field
	pods      []*observation.Resource
	details   map[string]any
	unknownIm bool // a candidate container's image or status was not observed
}

func decideCatalog(oc *observation.Context, prop map[string]any) catalogDecision {
	field := str(get(prop, "reference", "path"))
	matches, known := facts.ControllerCatalogMatches(oc, str(prop["api_group"]), str(prop["kind"]), str(prop["api_version"]))
	dec := catalogDecision{unknownIm: !known}
	if len(matches) == 0 {
		return dec
	}
	// digest matches outrank tag matches
	best := matches[:0:0]
	for _, m := range matches {
		if m.ByDigest {
			best = append(best, m)
		}
	}
	if len(best) == 0 {
		best = matches
	}
	refOf := func(e observation.CatalogEntry) *observation.CatalogReference {
		for i := range e.References {
			if e.References[i].Field == field {
				return &e.References[i]
			}
		}
		return nil
	}
	first := best[0]
	dec.matched, dec.entry, dec.ref = true, first.Entry, refOf(first.Entry)
	for _, m := range best {
		dec.pods = append(dec.pods, m.Pods...)
		r := refOf(m.Entry)
		if (r == nil) != (dec.ref == nil) || r != nil && (r.BoundaryChecked != dec.ref.BoundaryChecked || strings.Join(r.ControllerVerbs, ",") != strings.Join(dec.ref.ControllerVerbs, ",")) ||
			deliverySig(m.Entry) != deliverySig(first.Entry) {
			dec.conflict = true
		}
	}
	var ids []any
	for _, m := range best {
		ids = append(ids, m.Entry.ID)
	}
	behavior := first.Entry.Behavior
	if behavior == "" {
		behavior = "UNSPECIFIED"
	}
	dec.details = map[string]any{"catalog_entries": ids, "catalog_source": first.Entry.Source, "controller_images": first.ImageDetails,
		"matched_by_digest": first.ByDigest, "catalog_behavior": behavior,
		"catalog_remediation": catalogRemediation(catalogEntries(oc, prop), first.Entry, str(prop["resource"]))}
	return dec
}

// catalogRemediation is the action the matched entry calls for (it does not
// change any value). A DEFECT is fixed by moving the controller to a
// cataloged fixed version (an entry for the same image and kind that checks
// every reference's namespace boundary); BY_DESIGN behavior, or a defect
// without a cataloged fix, makes write access to the kind equal to the
// controller's reads, so that access is what to revoke or narrow.
func catalogRemediation(sameKind []observation.CatalogEntry, e observation.CatalogEntry, resource string) map[string]any {
	restrict := map[string]any{"action": "RESTRICT_CUSTOM_RESOURCE_WRITE", "api_group": e.Group, "resource": resource,
		"verbs": []any{"create", "update", "patch"}}
	if e.Behavior != observation.BehaviorDefect {
		return restrict
	}
	allChecked := func(x observation.CatalogEntry) bool {
		for _, r := range x.References {
			if !r.BoundaryChecked {
				return false
			}
		}
		return len(x.References) > 0
	}
	if allChecked(e) {
		return map[string]any{"action": "NONE_FIXED_VERSION_RUNNING"}
	}
	repo := observation.NormalizeImageRepository(e.ImageRepository)
	var fixed []any
	for _, o := range sameKind {
		if o.ID == e.ID || observation.NormalizeImageRepository(o.ImageRepository) != repo || !allChecked(o) {
			continue
		}
		for _, v := range o.Versions {
			fixed = append(fixed, v.String())
		}
	}
	if len(fixed) == 0 {
		restrict["fixed_versions"] = []any{}
		return restrict
	}
	return map[string]any{"action": "UPGRADE_CONTROLLER", "image_repository": e.ImageRepository, "fixed_versions": fixed}
}

func deliverySig(e observation.CatalogEntry) string {
	var parts []string
	for _, d := range e.Delivery {
		pre := append([]string(nil), d.ExternalPreconditions...)
		sort.Strings(pre)
		parts = append(parts, d.Branch+":"+d.AddressField+":"+d.Location+":"+d.NameField+":"+strings.Join(pre, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

// secretRequest is a read of the target Secret.
func secretRequest(verb string, target map[string]any) Request {
	ref := refOf(target)
	return Request{Verb: verb, Resource: "secrets", Namespace: str(ref["namespace"]), Name: str(ref["name"])}
}

// controllerDelegatedRead (condition 3): the controller reads the target
// Secret with its own identity while the author cannot read it directly.
func controllerDelegatedRead(env Env, args map[string]any) *evaluate.Result {
	prop, _ := args["proposal"].(map[string]any)
	target, _ := args["target"].(map[string]any)
	tref := refOf(target)
	if prop == nil || str(prop["operation"]) != opCreateCR || tref == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "delegated_read_argument_invalid", nil)
	}
	oc := ctxOf(env)
	st, _ := args["state"].(facts.State)
	crNS := str(prop["namespace"])
	d := map[string]any{"custom_resource": prop["crd_ref"], "field": get(prop, "reference", "path"), "target": tref}
	if crNS != "" && str(tref["namespace"]) == crNS {
		// a reference within the resource's namespace does not cross it
		return evaluate.Decided(false, "target_in_resource_namespace", d)
	}
	author, ok := SubjectOf(args["author"])
	if !ok {
		return evaluate.Decided(false, "no_api_identity_held", d)
	}
	gap := func() *evaluate.Result {
		r := authorize(env, st, author, secretRequest("get", target), "author_target_read")
		switch r.Value {
		case evaluate.True:
			out := evaluate.Decided(false, "author_reads_target_directly", d, r)
			out.Assumptions = append([]string(nil), r.Assumptions...)
			return out
		case evaluate.False:
			out := evaluate.Decided(true, "author_cannot_read_target", d, r)
			out.Assumptions = append([]string(nil), r.Assumptions...)
			return out
		}
		return r
	}
	dec := decideCatalog(oc, prop)
	if dec.matched {
		for k, v := range dec.details {
			d[k] = v
		}
		return evaluate.All([]evaluate.Lazy{{Eval: gap}, {Eval: func() *evaluate.Result {
			switch {
			case dec.conflict:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_catalog_conflict", d)
			case dec.ref == nil:
				return evaluate.Decided(false, "controller_does_not_follow_reference", d)
			case dec.ref.BoundaryChecked:
				return evaluate.Decided(false, "controller_checks_namespace_boundary", d)
			}
			return catalogControllerReads(env, st, dec, target, d)
		}}})
	}
	return evaluate.All([]evaluate.Lazy{{Eval: gap}, {Eval: func() *evaluate.Result {
		r := inferredControllerReads(env, oc, st, prop, target, d)
		if dec.unknownIm && r.Value != evaluate.False {
			d["catalog_match"] = "controller_image_not_observed"
		}
		return r
	}}})
}

// catalogControllerReads: the catalog's controller (the ServiceAccounts of
// the Pods running its image) may send the cataloged verbs on the target.
func catalogControllerReads(env Env, st facts.State, dec catalogDecision, target map[string]any, d map[string]any) *evaluate.Result {
	seen := map[string]bool{}
	var ops []evaluate.Lazy
	var sas []any
	for _, pod := range dec.pods {
		ns, name := pod.Ref.Namespace, facts.ServiceAccountOf(pod)
		if seen[ns+"/"+name] {
			continue
		}
		seen[ns+"/"+name] = true
		sas = append(sas, ns+"/"+name)
		subj := saSubject(ns, name)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			var verbs []evaluate.Lazy
			for _, v := range dec.ref.ControllerVerbs {
				verb := v
				verbs = append(verbs, evaluate.Lazy{Eval: func() *evaluate.Result {
					return authorize(env, st, subj, secretRequest(verb, target), "controller_target_read")
				}})
			}
			return evaluate.All(verbs)
		}})
	}
	d["controller_serviceaccounts"] = sas
	r := evaluate.Any(ops)
	switch r.Value {
	case evaluate.True:
		out := evaluate.Decided(true, "controller_reads_target_cataloged", d, r)
		out.Assumptions = append([]string(nil), r.Assumptions...)
		return out
	case evaluate.False:
		out := evaluate.Decided(false, "controller_identity_denied_target", d, r)
		out.Assumptions = append([]string(nil), r.Assumptions...)
		return out
	}
	return r
}

// candidateKey caches the controller candidates of one custom resource
// kind in one namespace and state. modelActive is part of the key because
// EKS default-chain assumptions apply only in active assumption models.
type candidateKey struct {
	oc                      *observation.Context
	state, group, res, crNS string
	modelActive             bool
}

type candidates struct {
	sas         []Subject // ServiceAccounts allowed list and watch
	external    []Subject // non-ServiceAccount principals allowed list and watch
	open        string    // why the candidate set is not closed ("" closed)
	builtin     []any     // excluded kube-controller-manager identities
	assumptions []string  // assumptions used while excluding non-candidates
}

var (
	candMu    sync.Mutex
	candCache = map[candidateKey]*candidates{}
)

// controllerCandidates: every principal allowed to list and watch the kind
// in the resource's namespace — an informer-based controller must, to see
// the resource. The kube-controller-manager's built-in controllers are not
// candidates: their behavior is Kubernetes' own and follows no reference of
// an arbitrary custom resource. Users and groups stay candidates (a
// controller may run outside the cluster with such a credential),
// system:masters always.
func controllerCandidates(env Env, oc *observation.Context, st facts.State, group, res, crNS string) *candidates {
	k := candidateKey{oc, st.ID, group, res, crNS, modelActive(env)}
	candMu.Lock()
	if c, ok := candCache[k]; ok {
		candMu.Unlock()
		return c
	}
	candMu.Unlock()
	c := &candidates{}
	ix := facts.IndexOf(oc)
	watches := func(s Subject) evaluate.Value {
		v := evaluate.True
		for _, verb := range []string{"list", "watch"} {
			r := authorize(env, st, s, Request{Verb: verb, APIGroup: group, Resource: res, Namespace: crNS}, "controller_candidate")
			c.assumptions = appendUniqueStrings(c.assumptions, r.Assumptions...)
			switch r.Value {
			case evaluate.False:
				return evaluate.False
			case evaluate.Unknown:
				v = evaluate.Unknown
			}
		}
		return v
	}
	if ok, why := ix.CollectionComplete("ServiceAccount"); !ok {
		c.open = "serviceaccounts_not_collected:" + why
	}
	builtin := builtinControllerSAs(oc, st)
	sas := append([]*observation.Resource(nil), ix.Kind("ServiceAccount")...)
	sort.Slice(sas, func(i, j int) bool {
		return sas[i].Ref.Namespace+"/"+sas[i].Ref.Name < sas[j].Ref.Namespace+"/"+sas[j].Ref.Name
	})
	for _, sa := range sas {
		key := sa.Ref.Namespace + "/" + sa.Ref.Name
		if builtin[key] {
			c.builtin = append(c.builtin, "ServiceAccount:"+key)
			continue
		}
		switch watches(saSubject(sa.Ref.Namespace, sa.Ref.Name)) {
		case evaluate.True:
			c.sas = append(c.sas, saSubject(sa.Ref.Namespace, sa.Ref.Name))
		case evaluate.Unknown:
			if c.open == "" {
				c.open = "controller_candidate_authorization_unresolved"
			}
		}
	}
	for _, p := range externalPrincipals(oc, st) {
		s := Subject{Groups: []string{p[2:]}}
		if strings.HasPrefix(p, "U:") {
			s = Subject{User: p[2:]}
		}
		switch watches(s) {
		case evaluate.True:
			c.external = append(c.external, s)
		case evaluate.Unknown:
			if c.open == "" {
				c.open = "controller_candidate_authorization_unresolved"
			}
		}
	}
	c.builtin = append(c.builtin, "User:system:kube-controller-manager")
	candMu.Lock()
	if len(candCache) > 4096 {
		candCache = map[candidateKey]*candidates{}
	}
	candCache[k] = c
	candMu.Unlock()
	return c
}

// builtinControllerSAs: kube-system ServiceAccounts bound only through the
// system:controller:<name> ClusterRoleBindings (the kube-controller-
// manager's per-controller credentials, facts/entry.go).
func builtinControllerSAs(oc *observation.Context, st facts.State) map[string]bool {
	v := ViewOf(oc, st)
	out := map[string]bool{}
	ix := facts.IndexOf(oc)
	for _, sa := range ix.InNamespace("ServiceAccount", "kube-system") {
		keys := v.principalKeys("SA:kube-system/" + sa.Ref.Name)
		if len(keys) == 0 {
			continue
		}
		only := true
		for _, k := range keys {
			if k != objKey("ClusterRoleBinding", "", "system:controller:"+sa.Ref.Name) {
				only = false
			}
		}
		if only {
			out["kube-system/"+sa.Ref.Name] = true
		}
	}
	return out
}

// externalPrincipals: the users and groups the bindings name (ServiceAccount
// groups excluded: a ServiceAccount is a candidate by itself), the
// kube-controller-manager user excluded, system:masters always.
func externalPrincipals(oc *observation.Context, st facts.State) []string {
	set := map[string]bool{"G:system:masters": true}
	ViewOf(oc, st).each(func(_ string, o *rbacObject) {
		if !isBindingKind(o.Kind) {
			return
		}
		for _, p := range principalsOf(o) {
			switch {
			case strings.HasPrefix(p, "SA:"), p == "U:system:kube-controller-manager",
				strings.HasPrefix(p, "G:system:serviceaccounts"):
				continue
			}
			set[p] = true
		}
	})
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func subjectName(s Subject) string {
	switch {
	case s.SAName != "":
		return "ServiceAccount:" + s.SANS + "/" + s.SAName
	case s.User != "":
		return "User:" + s.User
	}
	return "Group:" + strings.Join(s.Groups, ",")
}

// inferredControllerReads: without a catalog entry the controller is any
// candidate. F only when no candidate can read the target (the set closed);
// otherwise UNKNOWN, naming why.
func inferredControllerReads(env Env, oc *observation.Context, st facts.State, prop, target map[string]any, d map[string]any) *evaluate.Result {
	c := controllerCandidates(env, oc, st, str(prop["api_group"]), str(prop["resource"]), str(prop["namespace"]))
	var saReaders, extReaders []any
	assumptions := append([]string(nil), c.assumptions...)
	unresolved := false
	reads := func(s Subject) bool {
		r := authorize(env, st, s, secretRequest("get", target), "controller_candidate_target_read")
		assumptions = appendUniqueStrings(assumptions, r.Assumptions...)
		if r.Value == evaluate.Unknown {
			unresolved = true
		}
		return r.Value == evaluate.True
	}
	for _, s := range c.sas {
		if reads(s) {
			saReaders = append(saReaders, subjectName(s))
		}
	}
	for _, s := range c.external {
		if reads(s) {
			extReaders = append(extReaders, subjectName(s))
		}
	}
	d["controller_candidates_reading_target"] = capList(saReaders, 20)
	d["external_candidates_reading_target"] = capList(extReaders, 20)
	d["excluded_builtin_controllers"] = capList(c.builtin, 20)
	d["controller_candidate_basis"] = "LIST_AND_WATCH_ON_KIND"
	switch {
	case len(saReaders) > 0:
		if len(extReaders) > 0 {
			d["also"] = "controller_candidate_external_admin"
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_behavior_not_cataloged", d)
	case len(extReaders) > 0:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_candidate_external_admin", d)
	case c.open != "":
		return evaluate.Unresolved(evaluate.StatusInputMissing, c.open, d)
	case unresolved:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_candidate_authorization_unresolved", d)
	}
	out := evaluate.Decided(false, "no_controller_candidate_reads_target", d)
	out.Assumptions = assumptions
	return out
}

func capList(l []any, n int) []any {
	if l == nil {
		return []any{}
	}
	if len(l) > n {
		return append(append([]any(nil), l[:n]...), "...")
	}
	return l
}

// controllerDeliversReference (condition 4): what the controller read
// reaches the attacker — SEND_TO_ADDRESS (070: the address field holds the
// attacker's receiver) or WRITE_BACK (071: a place the author reads).
func controllerDeliversReference(env Env, args map[string]any) *evaluate.Result {
	prop, _ := args["proposal"].(map[string]any)
	branch := str(args["branch"])
	if prop == nil || str(prop["operation"]) != opCreateCR || (branch != observation.DeliverySendToAddress && branch != observation.DeliveryWriteBack) {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "delivery_argument_invalid", nil)
	}
	oc := ctxOf(env)
	st, _ := args["state"].(facts.State)
	d := map[string]any{"custom_resource": prop["crd_ref"], "branch": branch}
	dec := decideCatalog(oc, prop)
	if dec.matched && !dec.conflict && dec.ref != nil {
		for k, v := range dec.details {
			d[k] = v
		}
		var dels []observation.CatalogDelivery
		for _, del := range dec.entry.Delivery {
			if del.Branch == branch {
				dels = append(dels, del)
			}
		}
		if len(dels) == 0 {
			return evaluate.Decided(false, "controller_does_not_deliver:"+branch, d)
		}
		if branch == observation.DeliverySendToAddress {
			// one delivery without external preconditions is enough
			var pre []string
			for _, del := range dels {
				if len(del.ExternalPreconditions) == 0 {
					pre = nil
					break
				}
				pre = append(pre, del.ExternalPreconditions...)
			}
			return externallyGated(controllerSends(env, st, dec, args["receiver"], d), pre, d)
		}
		var ops []evaluate.Lazy
		for _, del := range dels {
			loc, pre := del.Location, del.ExternalPreconditions
			ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
				return externallyGated(authorReadsLocation(env, st, args["author"], prop, loc), pre, d)
			}})
		}
		r := evaluate.Any(ops)
		if r.Value == evaluate.True {
			return evaluate.Decided(true, "controller_writes_back_cataloged", d, r)
		}
		return r
	}
	if branch == observation.DeliverySendToAddress {
		if len(asList(prop["output_fields"])) == 0 {
			return evaluate.Decided(false, "no_output_address_field", d)
		}
		d["output_fields"] = prop["output_fields"]
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_behavior_not_cataloged", d)
	}
	var ops []evaluate.Lazy
	for _, loc := range []string{"CR_STATUS", "SECRET", "CONFIGMAP"} {
		l := loc
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return authorReadsLocation(env, st, args["author"], prop, l) }})
	}
	r := evaluate.Any(ops)
	switch r.Value {
	case evaluate.False:
		return evaluate.Decided(false, "no_readable_write_back_location", d, r)
	case evaluate.True:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "write_back_not_cataloged", d, r)
	}
	return r
}

// externallyGated: a delivery the catalog makes depend on preconditions
// outside the cluster (an external API call that must succeed first) is not
// decided True from the snapshot; False stays False.
func externallyGated(r *evaluate.Result, pre []string, d map[string]any) *evaluate.Result {
	if r.Value != evaluate.True || len(pre) == 0 {
		return r
	}
	dd := map[string]any{}
	for k, v := range d {
		dd[k] = v
	}
	l := make([]any, 0, len(pre))
	for _, p := range pre {
		l = append(l, p)
	}
	dd["external_preconditions"] = l
	return evaluate.Unresolved(evaluate.StatusInputMissing, "delivery_requires_external_service", dd, r)
}

// authorReadsLocation: the author may get the write-back location in the
// resource's namespace.
func authorReadsLocation(env Env, st facts.State, author any, prop map[string]any, loc string) *evaluate.Result {
	subj, ok := SubjectOf(author)
	if !ok {
		return evaluate.Decided(false, "no_api_identity_held", nil)
	}
	req := Request{Verb: "get", Namespace: str(prop["namespace"])}
	switch loc {
	case "CR_STATUS":
		req.APIGroup, req.Resource, req.Name = str(prop["api_group"]), str(prop["resource"]), str(prop["name"])
	case "SECRET":
		req.Resource = "secrets"
	case "CONFIGMAP":
		req.Resource = "configmaps"
	}
	return authorize(env, st, subj, req, "author_write_back_read")
}

// controllerSends: a Pod running the catalog's controller may send to the
// attacker's receiver (network.allowed: its egress policies, then the route
// outside the cluster).
func controllerSends(env Env, st facts.State, dec catalogDecision, receiver any, d map[string]any) *evaluate.Result {
	recv, _ := receiver.(map[string]any)
	if recv == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "receiver_unresolved", d)
	}
	var ops []evaluate.Lazy
	for _, pod := range dec.pods {
		pos := map[string]any{"kind": "POD_NETWORK", "pod_ref": pod.Ref.Wire(), "namespace": pod.Ref.Namespace,
			"node_name": str(get(facts.PodSpec(pod), "nodeName")), "resource_ref": pod.Ref.Wire()}
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			return Call(env, "network.allowed", map[string]any{"source": pos, "target": recv, "port": recv["port"], "protocol": recv["protocol"], "state": st})
		}})
	}
	r := evaluate.Any(ops)
	if r.Value == evaluate.True {
		out := evaluate.Decided(true, "controller_sends_to_attacker_address", d, r)
		out.Assumptions = r.Assumptions
		return out
	}
	return r
}
