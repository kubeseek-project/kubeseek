package operators

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// TrustVerdict is the evaluation outcome of an IAM role's AssumeRolePolicyDocument
// for a specific Kubernetes ServiceAccount and EKS OIDC issuer.
type TrustVerdict string

const (
	TrustNotEvaluated TrustVerdict = "NOT_EVALUATED"
	TrustAllowed      TrustVerdict = "ALLOWED"
	TrustDenied       TrustVerdict = "DENIED"
	TrustUnknown      TrustVerdict = "UNKNOWN"
)

func init() {
	facts.IRSATrustAllows = func(oc *observation.Context, ns, name, roleARN, audience string) bool {
		v, _ := EvaluateIRSATrustPolicy(oc, ns, name, roleARN, audience)
		return v == TrustAllowed
	}
	facts.IRSAAudiences = IRSAAudiences
}

// IRSAAudiences lists the audiences a web identity token the attacker makes
// (TokenRequest, a projected volume in its own Pod) may carry for roleARN:
// the client IDs of the role account's IAM OIDC provider for the cluster
// issuer when it was looked up (sts.amazonaws.com first, the rest sorted),
// else sts.amazonaws.com only. STS accepts any audience the provider lists
// and the trust policy allows.
func IRSAAudiences(oc *observation.Context, roleARN string) []string {
	const def = "sts.amazonaws.com"
	if oc == nil || oc.AWSSupplement == nil || oc.AWSSupplement.Cluster == nil ||
		oc.AWSSupplement.SectionStatus(observation.AWSSectionOIDCProviders).Status != observation.AWSStatusComplete {
		return []string{def}
	}
	issuerPath, ok := normalizeOIDCIssuerPath(oc.AWSSupplement.Cluster.OIDCIssuer)
	if !ok {
		return []string{def}
	}
	partition, account, ok := parseIAMRolePartitionAccount(roleARN)
	if !ok {
		return []string{def}
	}
	arn := "arn:" + partition + ":iam::" + account + ":oidc-provider/" + issuerPath
	for _, p := range oc.AWSSupplement.OIDCProviders {
		if !strings.EqualFold(p.ARN, arn) || !p.Exists {
			continue
		}
		var out, rest []string
		for _, id := range p.ClientIDList {
			switch {
			case id == def:
				out = append(out, id)
			case id != "":
				rest = append(rest, id)
			}
		}
		sort.Strings(rest)
		if out = append(out, rest...); len(out) > 0 {
			return out
		}
	}
	return []string{def}
}

// EvaluateIRSATrustPolicy checks whether the attached aws-supplement.json proves
// that roleARN's AssumeRolePolicyDocument allows (or denies) sts:AssumeRoleWithWebIdentity
// for system:serviceaccount:<saNamespace>:<saName> with the given audience on the
// cluster's OIDC issuer.
//
// When aws-supplement.json is absent or lacks the cluster's OIDC issuer or the
// target IAM role, it returns TrustNotEvaluated (preserving token-only verdicts).
func EvaluateIRSATrustPolicy(oc *observation.Context, saNamespace, saName, roleARN, audience string) (TrustVerdict, map[string]any) {
	if oc == nil || oc.AWSSupplement == nil {
		return TrustNotEvaluated, map[string]any{"reason": "aws_supplement_not_attached"}
	}
	aws := oc.AWSSupplement
	if aws.Cluster == nil || strings.TrimSpace(aws.Cluster.OIDCIssuer) == "" {
		return TrustNotEvaluated, map[string]any{"reason": "oidc_issuer_not_observed"}
	}
	role, ok := aws.FindIAMRoleByARN(roleARN)
	if !ok {
		return TrustNotEvaluated, map[string]any{"reason": "iam_role_trust_policy_not_collected"}
	}
	issuerPath, ok := normalizeOIDCIssuerPath(aws.Cluster.OIDCIssuer)
	if !ok {
		return TrustUnknown, map[string]any{"reason": "oidc_issuer_malformed", "oidc_issuer": aws.Cluster.OIDCIssuer}
	}
	partition, account, ok := parseIAMRolePartitionAccount(role.ARN)
	if !ok {
		return TrustUnknown, map[string]any{"reason": "role_arn_malformed", "role_arn": role.ARN}
	}
	oidcProviderARN := "arn:" + partition + ":iam::" + account + ":oidc-provider/" + issuerPath
	sub := "system:serviceaccount:" + saNamespace + ":" + saName
	ctxVals := map[string]string{
		strings.ToLower(issuerPath + ":aud"): audience,
		strings.ToLower(issuerPath + ":sub"): sub,
	}

	details := map[string]any{
		"role_arn":          role.ARN,
		"oidc_issuer":       aws.Cluster.OIDCIssuer,
		"oidc_provider_arn": oidcProviderARN,
		"subject":           sub,
		"audience":          audience,
	}
	// STS accepts the web identity token only through an IAM OIDC provider
	// of the role's account for the issuer whose client IDs list the token
	// audience. A provider not looked up leaves the trust decided by the
	// policy alone (recorded as not evaluated).
	switch st, reason := oidcProviderStatus(aws, oidcProviderARN, audience); st {
	case "absent", "audience_not_registered":
		details["oidc_provider"] = st
		details["reason"] = reason
		return TrustDenied, details
	default:
		details["oidc_provider"] = st
	}

	if role.AssumeRolePolicyDocument == nil {
		details["reason"] = "trust_policy_document_missing"
		return TrustUnknown, details
	}
	var rawStmts []any
	switch s := role.AssumeRolePolicyDocument["Statement"].(type) {
	case []any:
		rawStmts = s
	case map[string]any:
		rawStmts = []any{s}
	default:
		details["reason"] = "trust_policy_statements_invalid"
		return TrustUnknown, details
	}

	var (
		allowMatched bool
		allowUnknown string
		denyUnknown  string
	)
	for _, item := range rawStmts {
		sm, ok := item.(map[string]any)
		if !ok {
			details["reason"] = "trust_policy_statement_invalid"
			return TrustUnknown, details
		}
		eff := str(sm["Effect"])
		if eff != "Allow" && eff != "Deny" {
			details["reason"] = "trust_policy_effect_invalid"
			return TrustUnknown, details
		}
		val, why := evalIRSAStatement(sm, oidcProviderARN, ctxVals)
		switch eff {
		case "Deny":
			switch val {
			case evaluate.True:
				details["reason"] = "explicit_deny"
				return TrustDenied, details
			case evaluate.Unknown:
				if denyUnknown == "" {
					denyUnknown = why
				}
			}
		case "Allow":
			switch val {
			case evaluate.True:
				allowMatched = true
			case evaluate.Unknown:
				if allowUnknown == "" {
					allowUnknown = why
				}
			}
		}
	}

	// with no Allow that matches or may match, the implicit deny decides
	// whatever an undecided Deny would do
	if !allowMatched && allowUnknown == "" {
		details["reason"] = "no_matching_allow_statement"
		return TrustDenied, details
	}
	if denyUnknown != "" {
		details["reason"] = "deny_unresolved:" + denyUnknown
		return TrustUnknown, details
	}
	if allowMatched {
		details["reason"] = "trust_policy_allowed"
		return TrustAllowed, details
	}
	if allowUnknown != "" {
		details["reason"] = "allow_unresolved:" + allowUnknown
		return TrustUnknown, details
	}
	details["reason"] = "no_matching_allow_statement"
	return TrustDenied, details
}

func evalIRSAStatement(sm map[string]any, expectedProviderARN string, ctxVals map[string]string) (evaluate.Value, string) {
	pv, pwhy := matchIRSAPrincipal(sm, expectedProviderARN)
	if pv == evaluate.False {
		return evaluate.False, pwhy
	}
	av, awhy := matchIRSAAction(sm)
	if av == evaluate.False {
		return evaluate.False, awhy
	}
	cv, cwhy := evalIRSACondition(sm["Condition"], ctxVals)
	if cv == evaluate.False {
		return evaluate.False, cwhy
	}
	if pv == evaluate.Unknown {
		return evaluate.Unknown, pwhy
	}
	if av == evaluate.Unknown {
		return evaluate.Unknown, awhy
	}
	if cv == evaluate.Unknown {
		return evaluate.Unknown, cwhy
	}
	return evaluate.True, "matched"
}

func matchIRSAPrincipal(sm map[string]any, expectedProviderARN string) (evaluate.Value, string) {
	if _, hasNot := sm["NotPrincipal"]; hasNot {
		return evaluate.Unknown, "not_principal_unsupported"
	}
	p, ok := sm["Principal"]
	if !ok || p == nil {
		return evaluate.False, "principal_missing"
	}
	switch v := p.(type) {
	case string:
		if v == "*" {
			return evaluate.True, ""
		}
		return evaluate.False, "principal_mismatch"
	case map[string]any:
		if wildcardAWSPrincipal(v) {
			return evaluate.True, ""
		}
		fed, hasFed := v["Federated"]
		if !hasFed {
			return evaluate.False, "principal_not_federated"
		}
		fedList, ok := stringOrSlice(fed)
		if !ok {
			return evaluate.Unknown, "federated_principal_shape_unsupported"
		}
		for _, candidate := range fedList {
			if candidate == "*" || candidate == expectedProviderARN {
				return evaluate.True, ""
			}
		}
		return evaluate.False, "federated_principal_mismatch"
	default:
		return evaluate.Unknown, "principal_shape_unsupported"
	}
}

func matchIRSAAction(sm map[string]any) (evaluate.Value, string) {
	if _, hasNot := sm["NotAction"]; hasNot {
		return evaluate.Unknown, "not_action_unsupported"
	}
	a, ok := sm["Action"]
	if !ok || a == nil {
		return evaluate.False, "action_missing"
	}
	const want = "sts:assumerolewithwebidentity"
	actions, ok := stringOrSlice(a)
	if !ok {
		return evaluate.Unknown, "action_shape_unsupported"
	}
	for _, pat := range actions {
		if iamWildcardMatch(strings.ToLower(pat), want) {
			return evaluate.True, ""
		}
	}
	return evaluate.False, "action_mismatch"
}

func evalIRSACondition(raw any, ctxVals map[string]string) (evaluate.Value, string) {
	if raw == nil {
		return evaluate.True, ""
	}
	condMap, ok := raw.(map[string]any)
	if !ok {
		return evaluate.Unknown, "condition_shape_invalid"
	}
	if len(condMap) == 0 {
		return evaluate.True, ""
	}
	unknownWhy := ""
	for _, op := range sortedMapKeys(condMap) {
		rawBlock := condMap[op]
		block, ok := rawBlock.(map[string]any)
		if !ok {
			return evaluate.Unknown, "condition_operator_block_invalid:" + op
		}
		v, why := evalConditionOperator(op, block, ctxVals)
		if v == evaluate.False {
			return evaluate.False, why
		}
		if v == evaluate.Unknown && unknownWhy == "" {
			unknownWhy = why
		}
	}
	if unknownWhy != "" {
		return evaluate.Unknown, unknownWhy
	}
	return evaluate.True, ""
}

func evalConditionOperator(op string, block map[string]any, ctxVals map[string]string) (evaluate.Value, string) {
	baseOp := strings.TrimSuffix(op, "IfExists")
	var (
		matcher func(pattern, value string) bool
		negated bool
		isARN   bool
	)
	switch baseOp {
	case "StringEquals":
		matcher = func(p, v string) bool { return p == v }
	case "StringEqualsIgnoreCase":
		matcher = func(p, v string) bool { return strings.EqualFold(p, v) }
	case "StringNotEquals":
		matcher = func(p, v string) bool { return p == v }
		negated = true
	case "StringNotEqualsIgnoreCase":
		matcher = func(p, v string) bool { return strings.EqualFold(p, v) }
		negated = true
	case "StringLike":
		matcher = iamWildcardMatch
	case "StringNotLike":
		matcher = iamWildcardMatch
		negated = true
	case "ArnEquals", "ArnLike":
		matcher = iamARNMatch
		isARN = true
	case "ArnNotEquals", "ArnNotLike":
		matcher = iamARNMatch
		negated = true
		isARN = true
	default:
		return evaluate.Unknown, "unsupported_condition_operator:" + op
	}

	unknownWhy := ""
	for _, key := range sortedMapKeys(block) {
		rawExpected := block[key]
		ctxVal, known := ctxVals[strings.ToLower(key)]
		if !known {
			if unknownWhy == "" {
				unknownWhy = "unobserved_condition_key:" + key
			}
			continue
		}
		if ctxVal == absentConditionKey {
			// IAM: a key missing from the request satisfies a negated
			// operator and any ...IfExists operator, and fails the others
			if negated || strings.HasSuffix(op, "IfExists") {
				continue
			}
			return evaluate.False, "condition_key_absent:" + op + ":" + key
		}
		patterns, ok := stringOrSlice(rawExpected)
		if !ok || len(patterns) == 0 {
			if unknownWhy == "" {
				unknownWhy = "condition_values_invalid:" + key
			}
			continue
		}
		hasVar := false
		for _, pat := range patterns {
			if strings.Contains(pat, "${") {
				hasVar = true
				break
			}
		}
		if hasVar {
			if unknownWhy == "" {
				unknownWhy = "policy_variable_unsupported:" + key
			}
			continue
		}
		if isARN {
			invalidARN := false
			for _, pat := range patterns {
				if len(strings.SplitN(pat, ":", 6)) != 6 {
					invalidARN = true
					break
				}
			}
			if invalidARN || len(strings.SplitN(ctxVal, ":", 6)) != 6 {
				if unknownWhy == "" {
					unknownWhy = "arn_pattern_invalid:" + key
				}
				continue
			}
		}
		anyMatch := false
		for _, pat := range patterns {
			if matcher(pat, ctxVal) {
				anyMatch = true
				break
			}
		}
		if negated {
			// AWS IAM negated operators require the value to match NONE of the listed patterns.
			if anyMatch {
				return evaluate.False, "condition_denied:" + op + ":" + key
			}
		} else {
			if !anyMatch {
				return evaluate.False, "condition_mismatch:" + op + ":" + key
			}
		}
	}
	if unknownWhy != "" {
		return evaluate.Unknown, unknownWhy
	}
	return evaluate.True, ""
}

// iamARNMatch implements AWS IAM ArnEquals / ArnLike semantics: the six
// colon-delimited ARN components (arn:partition:service:region:account:resource)
// are matched separately with IAM wildcards ('*' and '?'). Because the resource
// component itself may contain colons, SplitN(..., 6) keeps it intact.
func iamARNMatch(pattern, value string) bool {
	pParts := strings.SplitN(pattern, ":", 6)
	vParts := strings.SplitN(value, ":", 6)
	if len(pParts) != 6 || len(vParts) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if !iamWildcardMatch(pParts[i], vParts[i]) {
			return false
		}
	}
	return true
}

// iamWildcardMatch matches AWS IAM wildcard patterns ('*' = 0+ chars, '?' = 1 char).
func iamWildcardMatch(pattern, value string) bool {
	p, v := []rune(pattern), []rune(value)
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(v) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]) {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func stringOrSlice(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			s, ok := it.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case []string:
		return x, true
	default:
		return nil, false
	}
}

func normalizeOIDCIssuerPath(issuer string) (string, bool) {
	s := strings.TrimSpace(issuer)
	if !strings.HasPrefix(s, "https://") {
		return "", false
	}
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", false
	}
	return s, true
}

func parseIAMRolePartitionAccount(arn string) (partition, account string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !strings.HasPrefix(parts[1], "aws") || parts[4] == "" {
		return "", "", false
	}
	return parts[1], parts[4], true
}

// absentConditionKey marks, in a condition context, a key the request is
// known not to carry (for example the Pod Identity session tags of an
// association with disableSessionTags).
const absentConditionKey = "\x00absent"

// oidcProviderStatus reports what the supplement shows of the IAM OIDC
// provider arn: "present", "absent" (IAM answered NoSuchEntity),
// "audience_not_registered" (present, but its client IDs do not list the
// audience) or "not_evaluated" (not looked up, or not for this ARN, such as
// a role in another account than the cluster).
func oidcProviderStatus(aws *observation.AWSSupplement, arn, audience string) (string, string) {
	if aws.SectionStatus(observation.AWSSectionOIDCProviders).Status != observation.AWSStatusComplete {
		return "not_evaluated", ""
	}
	for _, p := range aws.OIDCProviders {
		if !strings.EqualFold(p.ARN, arn) {
			continue
		}
		if !p.Exists {
			return "absent", "oidc_provider_absent"
		}
		for _, id := range p.ClientIDList {
			if id == audience {
				return "present", ""
			}
		}
		return "audience_not_registered", "oidc_provider_audience_not_registered"
	}
	return "not_evaluated", ""
}
