package operators

import "strings"

// celRequest renders the admission request
// attributes an admission CEL expression reads as `request`: operation,
// kind, resource, subResource, name, namespace and userInfo. Allow-list
// ValidatingAdmissionPolicies decide on the caller (request.userInfo), the
// created Pod's ServiceAccount and whether a controller sends the request,
// so every evaluation of policy expressions builds the request from the
// same place. userInfo is left out when the requester is not resolved: an
// expression that reads it is then undecided, never assumed.
func celRequest(req map[string]any) map[string]any {
	body, _ := req["body"].(map[string]any)
	group, version := str(req["api_group"]), str(req["api_version"])
	if av := str(body["apiVersion"]); av != "" {
		if g, v, ok := strings.Cut(av, "/"); ok {
			if group == "" {
				group = g
			}
			if version == "" {
				version = v
			}
		} else if version == "" {
			version = av
		}
	}
	r := map[string]any{
		"operation": requestOperation(req),
		"namespace": str(req["namespace"]),
		"name":      str(req["name"]),
		"resource":  map[string]any{"group": group, "version": version, "resource": str(req["resource"])},
		"dryRun":    false,
	}
	if r["name"] == "" {
		if md, ok := body["metadata"].(map[string]any); ok {
			r["name"] = str(md["name"])
		}
	}
	if k := str(body["kind"]); k != "" {
		r["kind"] = map[string]any{"group": group, "version": version, "kind": k}
	}
	if sub := str(req["subresource"]); sub != "" {
		r["subResource"] = sub
	}
	if s, ok := SubjectOf(req["subject"]); ok && s.User != "" {
		groups := make([]any, 0, len(s.Groups))
		for _, g := range s.Groups {
			groups = append(groups, g)
		}
		r["userInfo"] = map[string]any{"username": s.User, "groups": groups}
	}
	return r
}
