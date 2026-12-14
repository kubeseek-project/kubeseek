package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() {
	generators["create_serviceaccount_for_irsa_trust"] = createServiceAccountForIRSATrust
}

// IRSATrustSubject is one ServiceAccount subject an Allow statement of a
// collected IAM role's trust policy names in its sub condition
// (system:serviceaccount:<Namespace>:<Name>). Name may hold IAM wildcards
// when Pattern is set (StringLike).
type IRSATrustSubject struct {
	RoleARN   string
	Namespace string
	Name      string
	Pattern   bool
	// NamespacePattern: Namespace holds IAM wildcards (StringLike)
	NamespacePattern bool
	IgnoreCase       bool
	Raw              string // the condition value as written
}

// IRSATrustSubjects lists the ServiceAccount subjects the trust policies of
// the collected IAM roles name for the cluster's OIDC provider. The
// operators package, which owns the IAM policy parsing, sets it.
var IRSATrustSubjects func(oc *observation.Context) []IRSATrustSubject

// irsaPatternFill is what an attacker puts for a wildcard in a ServiceAccount
// name pattern: one fixed choice, so the proposal is deterministic.
const (
	irsaPatternStar = "kubeseek"
	irsaPatternOne  = "k"
)

// createServiceAccountForIRSATrust (KubeSeek-072 p006, p007): create, in the
// target namespace, a ServiceAccount whose name an IAM role's trust policy
// allows although no such ServiceAccount exists. STS compares only the
// token's sub and aud with the trust policy; it does not ask whether the
// ServiceAccount existed. An exact name is taken as written; a name pattern
// gets one fixed fill. A name some observed ServiceAccount already satisfies
// for that role is left to p001-p005. The made name must pass the trust
// policy evaluation itself (Deny statements, other conditions, the OIDC
// provider). Without collected roles there is nothing to propose, as for the
// ServiceAccounts only a trust policy binds.
func createServiceAccountForIRSATrust(env *Env, target map[string]any) Result {
	ns, known := findInState(env, target)
	if ns == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
	}
	if IRSATrustSubjects == nil || IRSATrustAllows == nil {
		return Complete()
	}
	nsName := ns.Ref.Name
	saComplete, saWhy := env.Index.CollectionComplete("ServiceAccount")
	existing := namespaceInState(env, "ServiceAccount", nsName)
	sort.Slice(existing, func(i, j int) bool { return existing[i].Ref.Name < existing[j].Ref.Name })

	seen := map[string]bool{}
	var rows []map[string]any
	for _, s := range IRSATrustSubjects(env.Ctx) {
		if !irsaNamespaceMatches(s, nsName) {
			continue
		}
		name := irsaSubjectName(s)
		if name == "" || !validObjectName(name) {
			continue
		}
		if satisfiedByObserved(env, existing, s) {
			continue
		}
		if _, ok := IRSATrustAllowsAnyAudience(env.Ctx, nsName, name, s.RoleARN); !ok {
			continue
		}
		key := name + "|" + s.RoleARN
		if seen[key] {
			continue
		}
		seen[key] = true
		source := "exact"
		if s.Pattern {
			source = "pattern"
		}
		rows = append(rows, map[string]any{"action": "create_serviceaccount_for_irsa_trust", "target_ref": target, "verb": "create",
			"api_group": "", "api_version": "v1", "resource": "serviceaccounts", "name": name,
			"cloud_provider": "aws", "mechanism": "eks_irsa", "cloud_identity": s.RoleARN,
			"subject_source": source, "subject_pattern": s.Raw,
			"body": map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]any{"name": name, "namespace": nsName}}})
	}
	// several roles may allow one name: one create, the token assumes each
	rows = firstPerName(rows)
	if !saComplete {
		// the name may be taken: the create may conflict
		return Incomplete("INPUT_MISSING", saWhy, rows...)
	}
	if why := IRSARolesUnread(env.Ctx); why != "" {
		// a role not read may allow another name
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// irsaNamespaceMatches: the subject's namespace (or namespace pattern)
// covers the namespace.
func irsaNamespaceMatches(s IRSATrustSubject, ns string) bool {
	switch {
	case s.NamespacePattern:
		p, n := s.Namespace, ns
		if s.IgnoreCase {
			p, n = strings.ToLower(p), strings.ToLower(n)
		}
		return iamGlob(p, n)
	case s.IgnoreCase:
		return strings.EqualFold(s.Namespace, ns)
	}
	return s.Namespace == ns
}

// irsaSubjectName: the ServiceAccount name an attacker creates for the
// subject (lower case: object names are, and an IgnoreCase condition
// accepts it). When the filled name is not a valid object name (a long
// pattern runs past 63 characters a label or 253 the name), '*' matches
// nothing instead.
func irsaSubjectName(s IRSATrustSubject) string {
	name := irsaFill(s, irsaPatternStar)
	if s.Pattern && !validObjectName(name) {
		if short := irsaFill(s, ""); validObjectName(short) {
			return short
		}
	}
	return name
}

func irsaFill(s IRSATrustSubject, star string) string {
	name := s.Name
	if s.Pattern {
		name = strings.NewReplacer("*", star, "?", irsaPatternOne).Replace(name)
	}
	if s.IgnoreCase {
		name = strings.ToLower(name)
	}
	return name
}

// satisfiedByObserved: an observed (or already created) ServiceAccount of
// the namespace matches the subject and the role's trust policy allows it,
// so the existing paths already reach the role through it.
func satisfiedByObserved(env *Env, sas []*observation.Resource, s IRSATrustSubject) bool {
	for _, sa := range sas {
		n := sa.Ref.Name
		match := false
		switch {
		case s.Pattern:
			p := s.Name
			if s.IgnoreCase {
				p, n = strings.ToLower(p), strings.ToLower(n)
			}
			match = iamGlob(p, n)
		case s.IgnoreCase:
			match = strings.EqualFold(s.Name, n)
		default:
			match = s.Name == n
		}
		if _, ok := IRSATrustAllowsAnyAudience(env.Ctx, sa.Ref.Namespace, sa.Ref.Name, s.RoleARN); match && ok {
			return true
		}
		if match && !s.Pattern {
			// the exact name is taken (by a ServiceAccount the policy
			// denies): it cannot be created
			return true
		}
	}
	return false
}

func firstPerName(rows []map[string]any) []map[string]any {
	seen := map[string]bool{}
	var out []map[string]any
	for _, r := range rows {
		n := strOf(r["name"])
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, r)
	}
	return out
}

// iamGlob matches IAM wildcards ('*' any run, '?' one character).
func iamGlob(pattern, value string) bool {
	p, v := []rune(pattern), []rune(value)
	pi, vi, star, mark := 0, 0, -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, vi
			pi++
		case star != -1:
			pi = star + 1
			mark++
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// validObjectName: a DNS-1123 subdomain, as a ServiceAccount name must be.
func validObjectName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, c := range label {
			alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if !alnum && !(c == '-' && i > 0 && i < len(label)-1) {
				return false
			}
		}
	}
	return true
}
