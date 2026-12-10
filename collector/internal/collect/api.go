package collect

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Getter reads one API path (GET only). kubeapi.Client implements it.
type Getter interface {
	Get(ctx context.Context, path, accept string) ([]byte, error)
}

const metadataAccept = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

// decodeLimits bound one API response; a page of 500 objects stays far
// below them.
var decodeLimits = wire.Limits{MaxBytes: 128 << 20, MaxDepth: 256, MaxVisits: 20_000_000}

func getJSON(ctx context.Context, g Getter, path, accept string) (map[string]any, error) {
	body, err := g.Get(ctx, path, accept)
	if err != nil {
		return nil, err
	}
	v, err := wire.Decode(body, decodeLimits)
	if err != nil {
		return nil, fmt.Errorf("invalid_json: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("invalid_json: not an object")
	}
	return m, nil
}

// failureReason names a request failure without echoing server text.
func failureReason(err error) string {
	var se *kubeapi.StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case 401:
			return "unauthorized"
		case 403:
			return "forbidden"
		case 404:
			return "not_found"
		case 410:
			return "list_expired"
		case 429:
			return "too_many_requests"
		}
		return "http_" + strconv.Itoa(se.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timeout"
	}
	msg := err.Error()
	for _, p := range []string{"invalid_json", "response_too_large", "invalid_request_path"} {
		if strings.HasPrefix(msg, p) {
			return p
		}
	}
	return "request_failed"
}

// apiResource is a listable resource found by discovery.
type apiResource struct {
	GroupVersion string
	Resource     string
	Namespaced   bool
}

func (r apiResource) path() string {
	if !strings.Contains(r.GroupVersion, "/") {
		return "/api/" + r.GroupVersion + "/" + r.Resource
	}
	return "/apis/" + r.GroupVersion + "/" + r.Resource
}

// discovery resolves group/kind to a listable resource, preferred version
// first. Documents are fetched once.
type discovery struct {
	ctx     context.Context
	g       Getter
	groups  map[string][]string // group -> versions, preferred first
	rootErr string
	docs    map[string]map[string]any
	docErrs map[string]string
}

func newDiscovery(ctx context.Context, g Getter) *discovery {
	d := &discovery{ctx: ctx, g: g, groups: map[string][]string{}, docs: map[string]map[string]any{}, docErrs: map[string]string{}}
	core, err := getJSON(ctx, g, "/api", "")
	if err != nil {
		d.rootErr = "discovery_" + failureReason(err)
		return d
	}
	for _, v := range asList(core["versions"]) {
		if s, ok := v.(string); ok {
			d.groups[""] = append(d.groups[""], s)
		}
	}
	apis, err := getJSON(ctx, g, "/apis", "")
	if err != nil {
		d.rootErr = "discovery_" + failureReason(err)
		return d
	}
	for _, raw := range asList(apis["groups"]) {
		gm, _ := raw.(map[string]any)
		name := str(gm["name"])
		if name == "" {
			continue
		}
		preferred := str(get(gm, "preferredVersion", "version"))
		vs := []string{}
		if preferred != "" {
			vs = append(vs, preferred)
		}
		for _, v := range asList(gm["versions"]) {
			if s := str(get(v, "version")); s != "" && s != preferred {
				vs = append(vs, s)
			}
		}
		d.groups[name] = vs
	}
	return d
}

// find returns the listable resource of group/kind, or a reason it has
// none.
func (d *discovery) find(group, kind string) (apiResource, string) {
	if d.rootErr != "" {
		return apiResource{}, d.rootErr
	}
	versions, served := d.groups[group]
	if !served {
		return apiResource{}, "api_not_served"
	}
	reason := "kind_not_served"
	for _, v := range versions {
		gv := v
		if group != "" {
			gv = group + "/" + v
		}
		doc, why := d.doc(gv)
		if doc == nil {
			reason = why
			continue
		}
		for _, raw := range asList(doc["resources"]) {
			rm, _ := raw.(map[string]any)
			name := str(rm["name"])
			if str(rm["kind"]) != kind || name == "" || strings.Contains(name, "/") {
				continue
			}
			if !hasVerb(rm, "list") {
				reason = "not_listable"
				continue
			}
			ns, _ := rm["namespaced"].(bool)
			return apiResource{GroupVersion: gv, Resource: name, Namespaced: ns}, ""
		}
	}
	return apiResource{}, reason
}

func (d *discovery) doc(gv string) (map[string]any, string) {
	if doc, ok := d.docs[gv]; ok {
		return doc, ""
	}
	if why, ok := d.docErrs[gv]; ok {
		return nil, why
	}
	p := "/apis/" + gv
	if !strings.Contains(gv, "/") {
		p = "/api/" + gv
	}
	doc, err := getJSON(d.ctx, d.g, p, "")
	if err != nil {
		d.docErrs[gv] = "discovery_" + failureReason(err)
		return nil, d.docErrs[gv]
	}
	d.docs[gv] = doc
	return doc, ""
}

func hasVerb(rm map[string]any, verb string) bool {
	for _, v := range asList(rm["verbs"]) {
		if v == verb {
			return true
		}
	}
	return false
}

// listResult is one completely or incompletely read collection.
type listResult struct {
	Items           []map[string]any // raw objects; empty unless complete
	ResourceVersion string
	Pages           int
	Complete        bool
	Reason          string
}

// listOptions describe one LIST.
type listOptions struct {
	Path       string
	Kind       string // object kind; the list kind is Kind+"List"
	Namespaced bool
	PageSize   int
	// Metadata requests a PartialObjectMetadataList and rejects any item
	// that carries more than metadata (Secrets, traffic-policy objects).
	Metadata bool
}

const maxPages = 10000

// list reads every page of a collection at one resourceVersion. Any
// inconsistency (changed resourceVersion, repeated continue token, a
// missing or duplicate identity, a wrong kind) fails the whole list: a
// partial list is reported, never used as complete.
func list(ctx context.Context, g Getter, o listOptions) listResult {
	r := listResult{}
	accept := ""
	wantList, wantAPI := o.Kind+"List", ""
	if o.Metadata {
		accept, wantList, wantAPI = metadataAccept, "PartialObjectMetadataList", "meta.k8s.io/v1"
	}
	seenTokens := map[string]bool{}
	seenUIDs := map[string]bool{}
	var items []map[string]any
	token := ""
	fail := func(reason string) listResult {
		return listResult{Pages: r.Pages, Reason: reason}
	}
	for page := 0; page < maxPages; page++ {
		q := url.Values{"limit": {strconv.Itoa(o.PageSize)}}
		if token != "" {
			q.Set("continue", token)
		}
		doc, err := getJSON(ctx, g, o.Path+"?"+q.Encode(), accept)
		if err != nil {
			return fail(failureReason(err))
		}
		r.Pages++
		if k := str(doc["kind"]); k != wantList {
			return fail("list_kind_mismatch")
		}
		if wantAPI != "" && str(doc["apiVersion"]) != wantAPI {
			return fail("list_kind_mismatch")
		}
		rv := str(get(doc, "metadata", "resourceVersion"))
		if rv == "" || (r.ResourceVersion != "" && rv != r.ResourceVersion) {
			return fail("list_resource_version_changed_or_missing")
		}
		r.ResourceVersion = rv
		raw, ok := doc["items"].([]any)
		if !ok && doc["items"] != nil {
			return fail("invalid_list")
		}
		for _, it := range raw {
			obj, _ := it.(map[string]any)
			md, _ := obj["metadata"].(map[string]any)
			uid, name, ns := str(md["uid"]), str(md["name"]), str(md["namespace"])
			if obj == nil || uid == "" || name == "" || (o.Namespaced && ns == "") || seenUIDs[uid] {
				return fail("item_identity_invalid_or_duplicate")
			}
			if o.Metadata {
				// the server must send metadata only (no Secret values, no
				// policy rules): any other field fails the list and the
				// page is dropped
				for k := range obj {
					if k != "kind" && k != "apiVersion" && k != "metadata" {
						return fail("metadata_negotiation_failed")
					}
				}
				if k := str(obj["kind"]); k != "" && k != "PartialObjectMetadata" {
					return fail("metadata_negotiation_failed")
				}
			} else if k := str(obj["kind"]); k != "" && k != o.Kind {
				return fail("item_kind_mismatch")
			}
			seenUIDs[uid] = true
			items = append(items, obj)
		}
		next := str(get(doc, "metadata", "continue"))
		if next == "" {
			r.Items, r.Complete = items, true
			return r
		}
		if seenTokens[next] {
			return fail("repeated_continue_token")
		}
		seenTokens[next] = true
		token = next
	}
	return fail("pagination_limit_exceeded")
}

// small helpers over decoded JSON

func get(v any, path ...string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func str(v any) string { s, _ := v.(string); return s }

func asList(v any) []any { l, _ := v.([]any); return l }
