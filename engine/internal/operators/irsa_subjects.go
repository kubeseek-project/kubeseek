package operators

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	facts.IRSATrustSubjects = IRSATrustSubjects
}

const irsaSubjectPrefix = "system:serviceaccount:"

// IRSATrustSubjects lists, for every collected IAM role, the ServiceAccount
// subjects its trust policy's Allow statements name in the sub condition of
// the cluster's OIDC provider: StringEquals and StringEqualsIgnoreCase values
// as exact names, StringLike values as name patterns (their ...IfExists forms
// too). Only subjects with a literal namespace are listed (every namespace
// has a default ServiceAccount, so a namespace wildcard is reached through an
// observed one). A statement whose principal or action does not decidedly
// match is skipped. Whether a made name passes the whole policy (Deny
// statements, other conditions, the OIDC provider) is left to
// EvaluateIRSATrustPolicy.
func IRSATrustSubjects(oc *observation.Context) []facts.IRSATrustSubject {
	if oc == nil || oc.AWSSupplement == nil || oc.AWSSupplement.Cluster == nil {
		return nil
	}
	aws := oc.AWSSupplement
	issuerPath, ok := normalizeOIDCIssuerPath(aws.Cluster.OIDCIssuer)
	if !ok {
		return nil
	}
	subKey := strings.ToLower(issuerPath + ":sub")
	roles := append([]observation.AWSIAMRole(nil), aws.IAMRoles...)
	sort.Slice(roles, func(i, j int) bool { return roles[i].ARN < roles[j].ARN })
	seen := map[string]bool{}
	var out []facts.IRSATrustSubject
	for _, role := range roles {
		partition, account, ok := parseIAMRolePartitionAccount(role.ARN)
		if !ok || role.AssumeRolePolicyDocument == nil {
			continue
		}
		providerARN := "arn:" + partition + ":iam::" + account + ":oidc-provider/" + issuerPath
		var stmts []any
		switch s := role.AssumeRolePolicyDocument["Statement"].(type) {
		case []any:
			stmts = s
		case map[string]any:
			stmts = []any{s}
		}
		for _, item := range stmts {
			sm, ok := item.(map[string]any)
			if !ok || str(sm["Effect"]) != "Allow" {
				continue
			}
			if v, _ := matchIRSAPrincipal(sm, providerARN); v != evaluate.True {
				continue
			}
			if v, _ := matchIRSAAction(sm); v != evaluate.True {
				continue
			}
			cond, _ := sm["Condition"].(map[string]any)
			for _, op := range sortedMapKeys(cond) {
				base := strings.TrimSuffix(op, "IfExists")
				if base != "StringEquals" && base != "StringEqualsIgnoreCase" && base != "StringLike" {
					continue
				}
				block, _ := cond[op].(map[string]any)
				for _, key := range sortedMapKeys(block) {
					if strings.ToLower(key) != subKey {
						continue
					}
					vals, ok := stringOrSlice(block[key])
					if !ok {
						continue
					}
					for _, raw := range vals {
						s, ok := parseIRSASubject(raw, base)
						if !ok {
							continue
						}
						s.RoleARN = role.ARN
						k := role.ARN + "|" + base + "|" + raw
						if seen[k] {
							continue
						}
						seen[k] = true
						out = append(out, s)
					}
				}
			}
		}
	}
	return out
}

// parseIRSASubject splits system:serviceaccount:<ns>:<name> written for the
// operator. A policy variable, a wildcard outside the name (StringLike), or a
// wildcard character under StringEquals (literal there, never a valid name)
// gives no subject.
func parseIRSASubject(raw, op string) (facts.IRSATrustSubject, bool) {
	if strings.Contains(raw, "${") {
		return facts.IRSATrustSubject{}, false
	}
	ignoreCase := op == "StringEqualsIgnoreCase"
	prefixOK := strings.HasPrefix(raw, irsaSubjectPrefix)
	if ignoreCase {
		prefixOK = len(raw) >= len(irsaSubjectPrefix) && strings.EqualFold(raw[:len(irsaSubjectPrefix)], irsaSubjectPrefix)
	}
	if !prefixOK {
		return facts.IRSATrustSubject{}, false
	}
	parts := strings.Split(raw[len(irsaSubjectPrefix):], ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return facts.IRSATrustSubject{}, false
	}
	ns, name := parts[0], parts[1]
	wild := func(s string) bool { return strings.ContainsAny(s, "*?") }
	s := facts.IRSATrustSubject{Namespace: ns, Name: name, IgnoreCase: ignoreCase, Raw: raw}
	switch op {
	case "StringLike":
		if wild(ns) {
			return facts.IRSATrustSubject{}, false
		}
		s.Pattern = wild(name)
	default:
		if wild(ns) || wild(name) {
			return facts.IRSATrustSubject{}, false
		}
	}
	return s, true
}
