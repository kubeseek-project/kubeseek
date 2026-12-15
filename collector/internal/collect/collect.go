// Package collect builds the scenario engine's input documents (snapshot
// kubeseek.snapshot.v1 and supplement kubeseek.scenario-supplement.v2) from
// the Kubernetes API alone, with read-only requests.
//
// Principles:
//   - Collect what the engine reads (docs/input-contract.md), not whole
//     objects: every kind has an allow-list (project.go).
//   - Never collect values that are sensitive:
//     Secret values and type, ConfigMap values, env values, command lines
//     (only allow-listed control plane flags are derived), annotations,
//     CSR bodies, admission CEL expressions, webhook CA bundles and URLs.
//     Secrets are listed as PartialObjectMetadata only.
//   - Unobserved is not absent: a collection that is not read completely is
//     UNKNOWN with a reason and contributes no rows. A namespaced kind that
//     the reader may list only in some namespaces is read namespace by
//     namespace (namespaces.go): the namespaces read completely give rows
//     and the collection is PARTIAL_SELECTOR, never COMPLETE.
//   - No node access, no proxying to Pods or kubelets, no admission dry-run.
package collect

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/collector/pkg/ingest"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Options configure one collection.
type Options struct {
	PageSize int              // LIST page size; 0 means 500
	Now      func() time.Time // clock; nil means time.Now
	NewID    func() string    // run and snapshot ids; nil means random UUIDv4
	// Progress, when set, is called before each collection is read (Kind
	// set, Done collections read so far) and once when all are read.
	Progress func(Progress)
	// Self, when set, is the identity KubeSeek runs as in the cluster; the
	// snapshot names the objects that carry it (self.go).
	Self *Self
	// APIServer is the Kubernetes API server URL the collection reads. The
	// snapshot records it (collector.api_server, without credentials, query
	// or fragment) so that AWS data collected later can be matched to the
	// cluster (collect-aws).
	APIServer string
	// Namespaces are the namespaces to read a namespaced kind in when it may
	// not be listed cluster-wide and the Namespace list is not readable
	// (--namespaces); ContextNamespace is the kubeconfig context's default
	// namespace, used when Namespaces is empty.
	Namespaces       []string
	ContextNamespace string
}

// Progress is how far a collection run is.
type Progress struct {
	Done, Total int    // collections read, collections in all
	Kind        string // the collection being read ("" at the end)
	Objects     int    // objects read so far
	// Namespace is the namespace being read when a kind is read namespace by
	// namespace (after the cluster-wide lists: Done is then Total)
	Namespace string
}

// Result holds the sealed documents.
type Result struct {
	Snapshot   map[string]any
	Supplement map[string]any
	ClusterID  string
	Complete   int // collections read completely
	Incomplete int // collections not read completely (UNKNOWN or PARTIAL_SELECTOR)
	Partial    int // of those, the ones read in some namespaces (PARTIAL_SELECTOR)
}

const (
	snapshotFormat   = "kubeseek.snapshot.v1"
	supplementFormat = "kubeseek.scenario-supplement.v2"
	collectorProfile = "kubeseek-api-collector/v1"
	// postureFields tells the posture checks that the projection keeps the
	// fields only they read (container hostPort, a type key on every volume,
	// spec.os.name, probe and lifecycle hosts): their absence is then a
	// confirmed absence. A snapshot without it reads them as not collected.
	postureFields = "kubeseek-posture-fields/v1"
)

type collected struct {
	t      target
	res    apiResource
	lr     listResult
	reason string // why the collection is not complete
	at     string
	ns     *nsCoverage // read namespace by namespace (namespaces.go)
}

// Collect reads the cluster and returns the sealed snapshot and supplement.
func Collect(ctx context.Context, g Getter, o Options) (*Result, error) {
	if o.PageSize <= 0 {
		o.PageSize = 500
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewID == nil {
		o.NewID = uuid4
	}
	stamp := func() string { return o.Now().UTC().Format(time.RFC3339Nano) }
	run := o.NewID()
	sources := map[string]any{}

	version, versionErr := readVersion(ctx, g)
	disc := newDiscovery(ctx, g)

	var cols []*collected
	objects := 0
	progress := func(done int, kind string) {
		if o.Progress != nil {
			o.Progress(Progress{Done: done, Total: len(targets), Kind: kind, Objects: objects})
		}
	}
	for i, t := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i > 0 {
			objects += len(cols[i-1].lr.Items)
		}
		progress(i, t.Kind)
		c := &collected{t: t}
		cols = append(cols, c)
		res, why := disc.find(t.Group, t.Kind)
		if why != "" {
			c.reason = why
			continue
		}
		c.res = res
		c.lr = list(ctx, g, listOptions{Path: res.path(), Kind: t.Kind, Namespaced: res.Namespaced,
			PageSize: o.PageSize, Metadata: t.Kind == "Secret" && t.Group == ""})
		c.at = stamp()
		if !c.lr.Complete {
			c.reason = c.lr.Reason
		}
	}
	if n := len(cols); n > 0 {
		objects += len(cols[n-1].lr.Items)
	}
	// namespaced kinds refused cluster-wide, namespace by namespace
	enumeration, names := namespacesToRead(cols, o)
	for _, c := range cols {
		if c.lr.Complete || c.lr.Reason != "forbidden" || !c.res.Namespaced || len(names) == 0 {
			continue
		}
		readByNamespace(ctx, g, c, enumeration, names, o.PageSize, func(ns string) {
			if o.Progress != nil {
				o.Progress(Progress{Done: len(cols), Total: len(targets), Kind: c.t.Kind, Namespace: ns, Objects: objects})
			}
		})
		objects += len(c.lr.Items)
		if c.partial() {
			c.reason = "cluster_list_forbidden"
		}
	}
	progress(len(cols), "")

	var self map[string]any
	if o.Self != nil {
		if o.Self.Exclude {
			self = map[string]any{"namespace": o.Self.Namespace, "service_account": o.Self.ServiceAccount,
				"handling": "excluded", "excluded": excludeSelf(o.Self, cols)}
		} else {
			self = selfRecord(o.Self, cols)
		}
	}

	clusterID, idBasis, err := clusterIdentity(ctx, g, cols, names)
	if err != nil {
		return nil, err
	}
	snapshotID := o.NewID()

	inv := buildInventory(cols, clusterID, snapshotID, sources)
	sets := collectPolicySets(ctx, g, cols, o.PageSize, stamp, sources)
	if versionErr == "" {
		sources["api:/version"] = map[string]any{"kind": "kubernetes-version", "status": "complete", "sha256": wire.MustDigest(version)}
	}
	rawSHA := wire.MustDigest(map[string]any{"collection_run": run, "sources": sources})

	collectedAt := stamp()
	collector := map[string]any{"profile": collectorProfile, "scope": "api-only", "posture_fields": postureFields,
		"cluster_id_basis": idBasis}
	if self != nil {
		collector["self"] = self
	}
	if s := apiServerRecord(o.APIServer); s != "" {
		collector["api_server"] = s
	}
	snap := map[string]any{
		"format": snapshotFormat, "schema_version": "1", "snapshot_id": snapshotID, "cluster_id": clusterID,
		"collection_run": run, "raw_bundle_sha256": rawSHA, "collected_at": collectedAt,
		"collector": collector,
		"sources":   sources, "resources": map[string]any{},
		"datasets": map[string]any{
			"network.external_endpoints": externalEndpoints(cols, clusterID),
			"host.files":                 hostFiles(cols, clusterID),
		},
		"inventory":   map[string]any{"collections": inv.collections, "resources": inv.rows},
		"diagnostics": inv.diagnostics,
	}
	if _, err := wire.Seal(snap); err != nil {
		return nil, err
	}

	apiMeta := map[string]any{"cluster_id": clusterID, "observed_at": collectedAt, "source": "/version", "profile": "kubernetes-version/v1"}
	if versionErr == "" {
		apiMeta["state"], apiMeta["value"] = "PRESENT", version
	} else {
		apiMeta["state"], apiMeta["reason"] = "NOT_COLLECTED", versionErr
	}
	sup := map[string]any{
		"format": supplementFormat, "cluster_id": clusterID, "collection_run": run, "raw_bundle_sha256": rawSHA,
		"execution_verified": false, "collector": map[string]any{"profile": collectorProfile},
		"api_metadata":        map[string]any{"kubernetes_version": apiMeta},
		"items":               supplementItems(cols, clusterID),
		"product_policy_sets": sets,
	}
	if _, err := wire.Seal(sup); err != nil {
		return nil, err
	}
	r := &Result{Snapshot: snap, Supplement: sup, ClusterID: clusterID}
	for _, c := range cols {
		if c.lr.Complete {
			r.Complete++
		} else {
			r.Incomplete++
			if c.partial() {
				r.Partial++
			}
		}
	}
	return r, nil
}

// readVersion reads /version, keeping the build and emulation version
// fields (never build paths or commit details beyond gitVersion).
func readVersion(ctx context.Context, g Getter) (map[string]any, string) {
	doc, err := getJSON(ctx, g, "/version", "")
	if err != nil {
		return nil, failureReason(err)
	}
	out := map[string]any{}
	for _, k := range []string{"major", "minor", "gitVersion", "platform", "emulationMajor", "emulationMinor", "minCompatibilityMajor", "minCompatibilityMinor"} {
		if s, ok := doc[k].(string); ok {
			out[k] = s
		}
	}
	if str(out["gitVersion"]) == "" {
		return nil, "version_response_invalid"
	}
	return out, ""
}

type inventory struct {
	rows        []any
	collections map[string]any
	diagnostics []any
}

func buildInventory(cols []*collected, clusterID, snapshotID string, sources map[string]any) inventory {
	inv := inventory{collections: map[string]any{}, diagnostics: []any{}}
	byUID := map[string]map[string]any{}
	for _, c := range cols {
		key := canonical(c.t.Group, c.t.Kind)
		ref := "inventory:" + key
		col := map[string]any{"status": "UNKNOWN", "count": wire.NewInt(0), "source_refs": []any{ref}}
		src := map[string]any{"kind": "kubernetes-list", "status": "not_collected"}
		if c.res.Resource != "" {
			col["selected"] = map[string]any{"api_version": c.res.GroupVersion, "resource": c.res.Resource,
				"namespaced": c.res.Namespaced, "path": c.res.path()}
			src["path"], src["collected_at"], src["pages"] = c.res.path(), c.at, wire.NewInt(int64(c.lr.Pages))
		}
		if c.ns != nil {
			col["namespaces"] = c.ns.record()
			src["namespaces"] = c.ns.source()
		}
		if !c.hasRows() {
			col["reason"] = c.reason
			src["reason"] = c.reason
			inv.collections[key] = col
			sources[ref] = src
			inv.diagnostics = append(inv.diagnostics, map[string]any{"target": key, "reason": c.reason})
			continue
		}
		items := sortedByUID(c.lr.Items)
		projected := make([]any, 0, len(items))
		for _, obj := range items {
			md, _ := obj["metadata"].(map[string]any)
			uid := str(md["uid"])
			props := project(c.t.Kind, obj)
			projected = append(projected, map[string]any{"uid": uid, "resourceVersion": md["resourceVersion"], "properties": props})
			if prev := byUID[uid]; prev != nil {
				// one object served by two API groups (core and
				// events.k8s.io Event): one row with the other type as alias
				if str(prev["kind"]) == c.t.Kind {
					prev["type_aliases"] = append(asList(prev["type_aliases"]), key)
					prev["source_refs"] = append(asList(prev["source_refs"]), ref)
				} else {
					inv.diagnostics = append(inv.diagnostics, map[string]any{"target": key, "reason": "duplicate_uid_across_kinds", "uid": uid})
				}
				continue
			}
			var ns any
			if c.res.Namespaced {
				ns = str(md["namespace"])
			}
			labels, _ := md["labels"].(map[string]any)
			if labels == nil {
				labels = map[string]any{}
			}
			owners := asList(md["ownerReferences"])
			if owners == nil {
				owners = []any{}
			}
			row := map[string]any{
				"id": "k8s://" + url.QueryEscape(clusterID) + "/" + url.QueryEscape(uid), "type": key,
				"api_version": c.res.GroupVersion, "kind": c.t.Kind, "uid": uid, "name": str(md["name"]), "namespace": ns,
				"labels": wire.Clone(labels), "owner_references": wire.Clone(owners), "resource_version": str(md["resourceVersion"]),
				"properties": props, "source_refs": []any{ref}, "snapshot_id": snapshotID, "execution_verified": false,
			}
			byUID[uid] = row
			inv.rows = append(inv.rows, row)
		}
		col["status"], col["count"] = "COMPLETE", wire.NewInt(int64(len(items)))
		src["status"], src["resource_version"], src["sha256"] = "complete", c.lr.ResourceVersion, wire.MustDigest(projected)
		if c.partial() {
			// rows of the namespaces read completely; the others unknown
			col["status"], col["reason"] = "PARTIAL_SELECTOR", c.reason
			src["status"], src["reason"] = "partial", c.reason
			delete(src, "resource_version")
			inv.diagnostics = append(inv.diagnostics, map[string]any{"target": key, "reason": c.reason})
		}
		inv.collections[key] = col
		sources[ref] = src
	}
	if inv.rows == nil {
		inv.rows = []any{}
	}
	return inv
}

func sortedByUID(items []map[string]any) []map[string]any {
	out := append([]map[string]any(nil), items...)
	sort.Slice(out, func(i, j int) bool {
		return str(get(out[i], "metadata", "uid")) < str(get(out[j], "metadata", "uid"))
	})
	return out
}

func find(cols []*collected, group, kind string) *collected {
	for _, c := range cols {
		if c.t.Group == group && c.t.Kind == kind {
			return c
		}
	}
	return nil
}

// supplementItems carries the derived fields: Pod quota charge and control
// plane mirror Pod options, plus parsed IAM mappings from kube-system/aws-auth.
func supplementItems(cols []*collected, clusterID string) []any {
	items := []any{}
	// a Pod or the aws-auth ConfigMap listed in its namespace counts too:
	// these items describe rows the snapshot holds
	if pods := find(cols, "", "Pod"); pods != nil && pods.hasRows() {
		for _, pod := range sortedByUID(pods.lr.Items) {
			md, _ := pod["metadata"].(map[string]any)
			fields := map[string]any{"scenarioQuotaComputeCharge": quotaChargeField(pod)}
			if f := componentOptionsField(pod); f != nil {
				fields["scenarioCapturedComponentOptions"] = f
			}
			items = append(items, map[string]any{
				"api_key": pods.res.GroupVersion + "/" + pods.res.Resource,
				"resource_ref": map[string]any{"cluster_id": clusterID, "apiVersion": pods.res.GroupVersion, "kind": "Pod",
					"namespace": str(md["namespace"]), "name": str(md["name"]), "uid": str(md["uid"])},
				"resource_version": str(md["resourceVersion"]), "observed_at": pods.at, "fields": fields,
			})
		}
	}
	if cms := find(cols, "", "ConfigMap"); cms != nil && cms.hasRows() {
		for _, cm := range sortedByUID(cms.lr.Items) {
			md, _ := cm["metadata"].(map[string]any)
			if str(md["namespace"]) != "kube-system" || str(md["name"]) != "aws-auth" {
				continue
			}
			items = append(items, map[string]any{
				"api_key": cms.res.GroupVersion + "/" + cms.res.Resource,
				"resource_ref": map[string]any{"cluster_id": clusterID, "apiVersion": cms.res.GroupVersion, "kind": "ConfigMap",
					"namespace": "kube-system", "name": "aws-auth", "uid": str(md["uid"])},
				"resource_version": str(md["resourceVersion"]), "observed_at": cms.at,
				"fields": map[string]any{"scenarioCapturedAwsAuth": awsAuthField(cm)},
			})
		}
	}
	return items
}

// externalEndpoints builds network.external_endpoints from the projected
// Node and Service status (pkg/ingest; engine/docs/required-data.md).
func externalEndpoints(cols []*collected, clusterID string) map[string]any {
	nodes, svcs := find(cols, "", "Node"), find(cols, "", "Service")
	var nodeObjs, svcObjs []map[string]any
	complete := true
	for _, x := range []struct {
		c   *collected
		out *[]map[string]any
	}{{nodes, &nodeObjs}, {svcs, &svcObjs}} {
		if x.c == nil || !x.c.lr.Complete {
			complete = false
			continue
		}
		for _, obj := range sortedByUID(x.c.lr.Items) {
			p := project(x.c.t.Kind, obj)
			md, _ := obj["metadata"].(map[string]any)
			p["metadata"] = map[string]any{"uid": md["uid"], "name": md["name"], "namespace": md["namespace"]}
			*x.out = append(*x.out, p)
		}
	}
	ds := map[string]any(ingest.ExternalEndpoints(clusterID, nodeObjs, svcObjs))
	if !complete {
		col, _ := ds["collection"].(map[string]any)
		col["status"], col["coverage"], col["fields_complete"] = "partial", "partial", false
		col["reason"] = "node_or_service_collection_incomplete"
	}
	return ds
}

// apiServerRecord is the API server URL as the snapshot records it:
// scheme, host, port and path only (no user info, query or fragment), or ""
// when it is not an http(s) URL.
func apiServerRecord(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}
	return clean.String()
}

func uuid4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
