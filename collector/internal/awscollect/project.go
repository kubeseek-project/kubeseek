package awscollect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// NormalizeEndpoint canonicalizes an HTTP(S) API server endpoint for equality
// comparison between kubeconfig server and EKS cluster.endpoint.
func NormalizeEndpoint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("endpoint is empty")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid endpoint URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("unsupported endpoint scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	path := strings.TrimRight(u.Path, "/")
	return scheme + "://" + hostPort + path, nil
}

// ParseIAMRoleARN parses an AWS IAM role ARN (including optional path prefix)
// and returns the 12-digit account ID and the IAM role name (last path segment).
func ParseIAMRoleARN(arn string) (accountID, roleName string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[3] != "" {
		return "", "", false
	}
	if !strings.HasPrefix(parts[1], "aws") {
		return "", "", false
	}
	if len(parts[4]) != 12 {
		return "", "", false
	}
	for _, r := range parts[4] {
		if r < '0' || r > '9' {
			return "", "", false
		}
	}
	if !strings.HasPrefix(parts[5], "role/") {
		return "", "", false
	}
	rest := strings.TrimPrefix(parts[5], "role/")
	if rest == "" || strings.HasSuffix(rest, "/") {
		return "", "", false
	}
	idx := strings.LastIndex(rest, "/")
	name := rest[idx+1:]
	if name == "" {
		return "", "", false
	}
	return parts[4], name, true
}

// ParseIAMInstanceProfileARN parses an AWS IAM instance profile ARN
// (including optional path prefix) and returns the 12-digit account ID and
// instance profile name (last path segment).
func ParseIAMInstanceProfileARN(arn string) (accountID, profileName string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[3] != "" {
		return "", "", false
	}
	if !strings.HasPrefix(parts[1], "aws") || len(parts[4]) != 12 {
		return "", "", false
	}
	for _, r := range parts[4] {
		if r < '0' || r > '9' {
			return "", "", false
		}
	}
	if !strings.HasPrefix(parts[5], "instance-profile/") {
		return "", "", false
	}
	rest := strings.TrimPrefix(parts[5], "instance-profile/")
	if rest == "" || strings.HasSuffix(rest, "/") {
		return "", "", false
	}
	idx := strings.LastIndex(rest, "/")
	name := rest[idx+1:]
	if name == "" {
		return "", "", false
	}
	return parts[4], name, true
}

func accountFromEKSARN(arn string) string {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && parts[2] == "eks" {
		return parts[4]
	}
	return ""
}

func regionFromEKSARN(arn string) string {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && parts[2] == "eks" {
		return parts[3]
	}
	return ""
}

// projectCluster extracts strictly the approved EKS cluster keys.
func projectCluster(raw map[string]any) (map[string]any, error) {
	cl := raw
	if inner, ok := raw["cluster"].(map[string]any); ok {
		cl = inner
	}
	if len(cl) == 0 {
		return nil, errors.New("empty describe-cluster payload")
	}
	out := map[string]any{}
	copyStr := func(dstKey string, src any) {
		if s, ok := src.(string); ok && s != "" {
			out[dstKey] = s
		}
	}
	// only what the engine reads: version, platform version and endpoint
	// access settings are left out
	copyStr("name", cl["name"])
	copyStr("arn", cl["arn"])
	copyStr("endpoint", cl["endpoint"])

	if ac, ok := cl["accessConfig"].(map[string]any); ok {
		copyStr("authentication_mode", ac["authenticationMode"])
	}
	if id, ok := cl["identity"].(map[string]any); ok {
		if oidc, ok := id["oidc"].(map[string]any); ok {
			copyStr("oidc_issuer", oidc["issuer"])
		}
	}
	if len(out) == 0 {
		return nil, errors.New("describe-cluster payload contained no recognized cluster fields")
	}
	return out, nil
}

// projectAccessEntry extracts strictly the approved access entry and associated
// access policy keys.
func projectAccessEntry(entryRaw map[string]any, policies []map[string]any) (map[string]any, error) {
	ae := entryRaw
	if inner, ok := entryRaw["accessEntry"].(map[string]any); ok {
		ae = inner
	}
	principal, _ := ae["principalArn"].(string)
	if principal == "" {
		return nil, errors.New("access entry missing principalArn")
	}
	out := map[string]any{
		"principal_arn": principal,
	}
	if u, ok := ae["username"].(string); ok && u != "" {
		out["username"] = u
	}
	if groups := copySortedStrings(ae["kubernetesGroups"]); len(groups) > 0 {
		out["kubernetes_groups"] = groups
	}
	if typ, ok := ae["type"].(string); ok && typ != "" {
		out["type"] = typ
	}
	var assoc []map[string]any
	for _, p := range policies {
		arn, _ := p["policyArn"].(string)
		if arn == "" {
			continue
		}
		scMap := map[string]any{"type": ""}
		if sc, ok := p["accessScope"].(map[string]any); ok {
			if st, ok := sc["type"].(string); ok {
				scMap["type"] = st
			}
			if ns := copySortedStrings(sc["namespaces"]); len(ns) > 0 {
				scMap["namespaces"] = ns
			}
		}
		assoc = append(assoc, map[string]any{
			"policy_arn":   arn,
			"access_scope": scMap,
		})
	}
	sort.Slice(assoc, func(i, j int) bool {
		ai, _ := assoc[i]["policy_arn"].(string)
		aj, _ := assoc[j]["policy_arn"].(string)
		if ai != aj {
			return ai < aj
		}
		sci := assoc[i]["access_scope"].(map[string]any)
		scj := assoc[j]["access_scope"].(map[string]any)
		si, _ := sci["type"].(string)
		sj, _ := scj["type"].(string)
		if si != sj {
			return si < sj
		}
		return joinAnyStrings(sci["namespaces"]) < joinAnyStrings(scj["namespaces"])
	})
	if len(assoc) > 0 {
		list := make([]any, len(assoc))
		for i := range assoc {
			list[i] = assoc[i]
		}
		out["associated_policies"] = list
	}
	return out, nil
}

// projectIAMRole extracts strictly role_name, arn, and the sanitized trust
// policy document (AssumeRolePolicyDocument).
func projectIAMRole(raw map[string]any) (map[string]any, error) {
	role := raw
	if inner, ok := raw["Role"].(map[string]any); ok {
		role = inner
	}
	name, _ := role["RoleName"].(string)
	arn, _ := role["Arn"].(string)
	if name == "" || arn == "" {
		return nil, errors.New("iam role missing RoleName or Arn")
	}
	pol, err := projectTrustPolicy(role["AssumeRolePolicyDocument"])
	if err != nil {
		return nil, fmt.Errorf("iam role %s trust policy: %w", name, err)
	}
	return map[string]any{
		"role_name":                   name,
		"arn":                         arn,
		"assume_role_policy_document": pol,
	}, nil
}

// projectTrustPolicy parses an IAM AssumeRolePolicyDocument (either a JSON
// object, a URL-encoded JSON string, or a raw JSON string) and keeps strictly
// Version and Statement[].{Effect, Principal, NotPrincipal, Action, NotAction, Condition}.
func projectTrustPolicy(raw any) (map[string]any, error) {
	var doc map[string]any
	switch v := raw.(type) {
	case map[string]any:
		doc = v
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, errors.New("empty trust policy document")
		}
		if !strings.HasPrefix(s, "{") {
			decoded, err := url.PathUnescape(s)
			if err != nil {
				return nil, fmt.Errorf("url-decode trust policy: %w", err)
			}
			s = strings.TrimSpace(decoded)
		}
		if err := json.Unmarshal([]byte(s), &doc); err != nil {
			return nil, fmt.Errorf("parse trust policy json: %w", err)
		}
	default:
		return nil, errors.New("missing or non-object trust policy document")
	}

	var stmts []any
	switch st := doc["Statement"].(type) {
	case []any:
		stmts = st
	case map[string]any:
		stmts = []any{st}
	default:
		return nil, errors.New("trust policy missing Statement")
	}

	outStmts := make([]any, 0, len(stmts))
	for i, it := range stmts {
		sm, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("trust policy Statement[%d] is not an object", i)
		}
		eff, _ := sm["Effect"].(string)
		if eff != "Allow" && eff != "Deny" {
			return nil, fmt.Errorf("trust policy Statement[%d] invalid Effect %q", i, eff)
		}
		clean := map[string]any{"Effect": eff}
		for _, k := range []string{"Principal", "NotPrincipal", "Action", "NotAction"} {
			if val, exists := sm[k]; exists && val != nil {
				clean[k] = val
			}
		}
		if cond, ok := sm["Condition"].(map[string]any); ok && len(cond) > 0 {
			clean["Condition"] = cond
		}
		outStmts = append(outStmts, clean)
	}
	out := map[string]any{"Statement": outStmts}
	if ver, ok := doc["Version"].(string); ok && ver != "" {
		out["Version"] = ver
	}
	return out, nil
}

// projectPodIdentityAssociation extracts strictly association_id, namespace,
// service_account, role_arn, and the options target_role_arn and
// disable_session_tags (each only when the payload carries it, so an absent
// disableSessionTags stays distinguishable from false) from an EKS
// describe-pod-identity-association payload.
func projectPodIdentityAssociation(raw map[string]any) (map[string]any, error) {
	assoc := raw
	if inner, ok := raw["association"].(map[string]any); ok {
		assoc = inner
	}
	id, _ := assoc["associationId"].(string)
	ns, _ := assoc["namespace"].(string)
	sa, _ := assoc["serviceAccount"].(string)
	roleARN, _ := assoc["roleArn"].(string)
	if id == "" || ns == "" || sa == "" || roleARN == "" {
		return nil, errors.New("pod identity association missing required fields (associationId, namespace, serviceAccount, roleArn)")
	}
	out := map[string]any{
		"association_id":  id,
		"namespace":       ns,
		"service_account": sa,
		"role_arn":        roleARN,
	}
	if t, ok := assoc["targetRoleArn"].(string); ok && strings.TrimSpace(t) != "" {
		out["target_role_arn"] = strings.TrimSpace(t)
	}
	if b, ok := assoc["disableSessionTags"].(bool); ok {
		out["disable_session_tags"] = b
	}
	return out, nil
}

// projectOIDCProvider extracts strictly the url and client_id_list of an
// `iam get-open-id-connect-provider` payload for the provider arn (the
// payload has no ARN of its own). Thumbprints, tags and the creation date
// are left out. The URL must be the one of wantHostPath (the cluster's
// issuer without https://).
func projectOIDCProvider(raw map[string]any, arn, wantHostPath string) (map[string]any, error) {
	u, _ := raw["Url"].(string)
	if strings.TrimSpace(u) == "" {
		return nil, errors.New("oidc provider missing Url")
	}
	if !sameOIDCURL(u, wantHostPath) {
		return nil, errOIDCURLMismatch
	}
	ids := copySortedStrings(raw["ClientIDList"])
	if ids == nil {
		ids = []any{}
	}
	return map[string]any{
		"arn":            arn,
		"exists":         true,
		"url":            strings.TrimSpace(u),
		"client_id_list": ids,
	}, nil
}

var errOIDCURLMismatch = errors.New("oidc_provider_url_mismatch")

// sameOIDCURL compares an IAM provider URL (returned without a scheme) with
// an issuer host and path: scheme and trailing slashes aside, host case-insensitively.
func sameOIDCURL(got, wantHostPath string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		if len(s) >= len("https://") && strings.EqualFold(s[:len("https://")], "https://") {
			s = s[len("https://"):]
		}
		s = strings.TrimRight(s, "/")
		host, rest, _ := strings.Cut(s, "/")
		return strings.ToLower(host) + "/" + rest
	}
	return wantHostPath != "" && norm(got) == norm(wantHostPath)
}

// IsEKSEndpoint reports whether an API server URL names an EKS cluster
// endpoint host (*.eks.amazonaws.com or *.eks.amazonaws.com.cn). A tunnel
// or proxy (127.0.0.1, a bastion name) is not one: describe-cluster's
// endpoint cannot be matched against it.
func IsEKSEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, suffix := range []string{".eks.amazonaws.com", ".eks.amazonaws.com.cn"} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

// projectEC2Instance extracts strictly instance_id, iam_instance_profile_arn,
// and metadata_options.{http_endpoint, http_tokens, http_put_response_hop_limit}.
func projectEC2Instance(raw map[string]any) (map[string]any, error) {
	id, _ := raw["InstanceId"].(string)
	if id == "" {
		return nil, errors.New("ec2 instance missing InstanceId")
	}
	mo := map[string]any{}
	if rawMO, ok := raw["MetadataOptions"].(map[string]any); ok {
		if v, ok := rawMO["HttpEndpoint"].(string); ok && v != "" {
			mo["http_endpoint"] = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := rawMO["HttpTokens"].(string); ok && v != "" {
			mo["http_tokens"] = strings.ToLower(strings.TrimSpace(v))
		}
		if h, ok := nonNegativeInt64(rawMO["HttpPutResponseHopLimit"]); ok {
			mo["http_put_response_hop_limit"] = h
		}
	}
	out := map[string]any{
		"instance_id":      id,
		"metadata_options": mo,
	}
	if prof, ok := raw["IamInstanceProfile"].(map[string]any); ok {
		if arn, ok := prof["Arn"].(string); ok && arn != "" {
			out["iam_instance_profile_arn"] = arn
		}
	}
	return out, nil
}

// projectIAMInstanceProfile extracts strictly instance_profile_name, arn, and role_arns[].
func projectIAMInstanceProfile(raw map[string]any) (map[string]any, error) {
	prof := raw
	if inner, ok := raw["InstanceProfile"].(map[string]any); ok {
		prof = inner
	}
	name, _ := prof["InstanceProfileName"].(string)
	arn, _ := prof["Arn"].(string)
	if name == "" || arn == "" {
		return nil, errors.New("iam instance profile missing InstanceProfileName or Arn")
	}
	seen := map[string]bool{}
	var arns []string
	if roles, ok := prof["Roles"].([]any); ok {
		for _, it := range roles {
			if rm, ok := it.(map[string]any); ok {
				if rarn, ok := rm["Arn"].(string); ok && rarn != "" && !seen[rarn] {
					seen[rarn] = true
					arns = append(arns, rarn)
				}
			}
		}
	}
	sort.Strings(arns)
	roleARNs := make([]any, len(arns))
	for i, a := range arns {
		roleARNs[i] = a
	}
	return map[string]any{
		"instance_profile_name": name,
		"arn":                   arn,
		"role_arns":             roleARNs,
	}, nil
}

func copySortedStrings(v any) []any {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var ss []string
	for _, it := range list {
		if s, ok := it.(string); ok && s != "" && !seen[s] {
			seen[s] = true
			ss = append(ss, s)
		}
	}
	sort.Strings(ss)
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func joinAnyStrings(v any) string {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return ""
	}
	ss := make([]string, 0, len(list))
	for _, it := range list {
		if s, ok := it.(string); ok {
			ss = append(ss, s)
		}
	}
	return strings.Join(ss, ",")
}

func nonNegativeInt64(v any) (int64, bool) {
	if n, ok := wire.AsInt64(v); ok && n >= 0 {
		return n, true
	}
	if f, ok := v.(float64); ok && f >= 0 && f == float64(int64(f)) {
		return int64(f), true
	}
	return 0, false
}
