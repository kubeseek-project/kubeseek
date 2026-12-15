package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Namespace-scoped collection (docs/namespace-scoped-collection-design.md).
//
// Kubernetes does not filter a list by the reader's rights: a cluster-wide
// LIST is refused (403) when one namespace is not readable. A namespaced
// kind refused that way is listed again namespace by namespace. The
// namespaces read completely give rows and the collection is
// PARTIAL_SELECTOR, so the engine never takes their absence elsewhere as a
// fact; a cluster-scoped kind refused stays UNKNOWN.

// Where the namespaces listed one by one come from.
const (
	nsListed         = "listed"          // the Namespace list: there are no others
	nsGiven          = "given"           // --namespaces: there may be others
	nsContextDefault = "context_default" // the kubeconfig context's: there may be others
)

// nsCoverage is how a namespaced kind refused cluster-wide was read.
type nsCoverage struct {
	enumeration string
	complete    []string
	forbidden   []string
	failed      map[string]string // namespace -> reason
	versions    map[string]string // namespace -> resourceVersion of its list
	pages       int
}

// partial reports whether the collection has rows without being complete:
// some namespaces were read completely.
func (c *collected) partial() bool { return c.ns != nil && len(c.ns.complete) > 0 }

// hasRows reports whether the collection's items become rows.
func (c *collected) hasRows() bool { return c.lr.Complete || c.partial() }

// namespacesToRead are the namespaces a refused namespaced kind is listed
// in, and where they come from; none when nothing names any.
func namespacesToRead(cols []*collected, o Options) (string, []string) {
	if c := find(cols, "", "Namespace"); c != nil && c.lr.Complete {
		var names []string
		for _, ns := range c.lr.Items {
			if n := str(get(ns, "metadata", "name")); n != "" {
				names = append(names, n)
			}
		}
		return nsListed, sortedUnique(names)
	}
	if len(o.Namespaces) > 0 {
		return nsGiven, sortedUnique(o.Namespaces)
	}
	if o.ContextNamespace != "" {
		return nsContextDefault, []string{o.ContextNamespace}
	}
	return "", nil
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// namespacedPath is the list path of a namespaced resource in one
// namespace.
func namespacedPath(res apiResource, ns string) string {
	base := strings.TrimSuffix(res.path(), "/"+res.Resource)
	return base + "/namespaces/" + url.PathEscape(ns) + "/" + res.Resource
}

// readByNamespace lists a namespaced kind refused cluster-wide in every
// namespace given, one at a time. Items of the namespaces read completely
// are kept; each namespace's list is consistent on its own (the lists are
// not one point in time).
func readByNamespace(ctx context.Context, g Getter, c *collected, enumeration string, names []string, pageSize int, progress func(ns string)) {
	cov := &nsCoverage{enumeration: enumeration, failed: map[string]string{}, versions: map[string]string{}}
	seen := map[string]bool{}
	var items []map[string]any
	for _, ns := range names {
		if ctx.Err() != nil {
			cov.failed[ns] = "timeout"
			continue
		}
		progress(ns)
		lr := list(ctx, g, listOptions{Path: namespacedPath(c.res, ns), Kind: c.t.Kind, Namespaced: true,
			PageSize: pageSize, Metadata: c.t.Kind == "Secret" && c.t.Group == ""})
		cov.pages += lr.Pages
		switch {
		case lr.Complete:
			ok := true
			for _, obj := range lr.Items {
				uid := str(get(obj, "metadata", "uid"))
				if seen[uid] || str(get(obj, "metadata", "namespace")) != ns {
					ok = false
				}
			}
			if !ok {
				cov.failed[ns] = "item_identity_invalid_or_duplicate"
				continue
			}
			for _, obj := range lr.Items {
				seen[str(get(obj, "metadata", "uid"))] = true
			}
			items = append(items, lr.Items...)
			cov.complete = append(cov.complete, ns)
			cov.versions[ns] = lr.ResourceVersion
		case lr.Reason == "forbidden":
			cov.forbidden = append(cov.forbidden, ns)
		default:
			cov.failed[ns] = lr.Reason
		}
	}
	c.ns = cov
	c.lr.Items = items
}

// namespacesRecord is inventory.collections.<key>.namespaces.
func (cov *nsCoverage) record() map[string]any {
	list := func(s []string) []any {
		out := []any{}
		for _, x := range s {
			out = append(out, x)
		}
		return out
	}
	failed := map[string]any{}
	for ns, why := range cov.failed {
		failed[ns] = why
	}
	return map[string]any{"enumeration": cov.enumeration, "complete": list(cov.complete),
		"forbidden": list(cov.forbidden), "failed": failed}
}

// clusterIdentity names the cluster: k8s:<uid of the kube-system
// Namespace>, from the Namespace list or a GET of kube-system; when neither
// is readable, k8s-ca:<SHA-256 of the cluster CA certificate> from the
// kube-root-ca.crt ConfigMap of a readable namespace (the one ConfigMap
// value the collector reads: a public certificate, kept only as its hash).
// basis says which.
func clusterIdentity(ctx context.Context, g Getter, cols []*collected, names []string) (id, basis string, err error) {
	if c := find(cols, "", "Namespace"); c != nil && c.lr.Complete {
		for _, ns := range c.lr.Items {
			if str(get(ns, "metadata", "name")) == "kube-system" {
				return "k8s:" + str(get(ns, "metadata", "uid")), "kube_system_uid", nil
			}
		}
		return "", "", errors.New("kube_system_namespace_not_found")
	}
	reasons := []string{}
	if ks, err := getJSON(ctx, g, "/api/v1/namespaces/kube-system", ""); err == nil {
		if uid := str(get(ks, "metadata", "uid")); uid != "" && str(ks["kind"]) == "Namespace" {
			return "k8s:" + uid, "kube_system_uid", nil
		}
		reasons = append(reasons, "kube_system_invalid")
	} else {
		reasons = append(reasons, "kube_system_"+failureReason(err))
	}
	for _, ns := range names {
		cm, err := getJSON(ctx, g, "/api/v1/namespaces/"+url.PathEscape(ns)+"/configmaps/kube-root-ca.crt", "")
		if err != nil {
			reasons = append(reasons, "root_ca_"+ns+"_"+failureReason(err))
			continue
		}
		if fp := caFingerprint(str(get(cm, "data", "ca.crt"))); fp != "" {
			return "k8s-ca:" + fp, "root_ca_sha256", nil
		}
		reasons = append(reasons, "root_ca_"+ns+"_invalid")
	}
	if len(names) == 0 {
		reasons = append(reasons, "no_namespace_to_read")
	}
	return "", "", fmt.Errorf("namespaces_not_collected: %s", strings.Join(reasons, ","))
}

// caFingerprint is the hex SHA-256 of the first certificate of a PEM
// bundle (its DER bytes), or "" when there is none.
func caFingerprint(bundle string) string {
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return ""
		}
		if b.Type == "CERTIFICATE" && len(b.Bytes) > 0 {
			sum := sha256.Sum256(b.Bytes)
			return hex.EncodeToString(sum[:])
		}
	}
}

// nsSource is the source record of a collection read namespace by
// namespace: the resourceVersion of every list, since they are not one.
func (cov *nsCoverage) source() map[string]any {
	v := map[string]any{}
	for ns, rv := range cov.versions {
		v[ns] = rv
	}
	return map[string]any{"resource_versions": v, "pages": wire.NewInt(int64(cov.pages))}
}
