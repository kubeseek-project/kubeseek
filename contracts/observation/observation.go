// Package observation reads collector output (snapshot and optional
// supplement), verifies seals, schemas and bindings, and builds the
// read-only evaluation Context shared by one run.
package observation

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	contract "github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ResourceRef identifies one observed object.
type ResourceRef struct {
	ClusterID  string `json:"cluster_id"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	// NamespaceAbsent preserves whether the original row had no namespace
	// member at all (as opposed to an empty string).
	NamespaceAbsent bool `json:"-"`
}

// Wire renders the reference as a wire object.
func (r ResourceRef) Wire() map[string]any {
	return map[string]any{
		"cluster_id": r.ClusterID, "apiVersion": r.APIVersion, "kind": r.Kind,
		"namespace": r.Namespace, "name": r.Name, "uid": r.UID,
	}
}

// NameKey is the identity of an object by API coordinates, excluding UID.
func (r ResourceRef) NameKey() string {
	return strings.Join([]string{r.ClusterID, apiGroup(r.APIVersion), r.Kind, r.Namespace, r.Name}, "\x00")
}

func apiGroup(apiVersion string) string {
	if g, _, ok := strings.Cut(apiVersion, "/"); ok {
		return g
	}
	return ""
}

// Resource is one inventory row.
type Resource struct {
	Ref             ResourceRef
	ResourceVersion string
	ID              string
	Labels          map[string]any
	Properties      map[string]any
	Row             map[string]any
	Supplement      *SupplementItem // bound supplement facts, if any
}

// Collection is the completeness record of one collected kind.
type Collection struct {
	Key    string
	Status string // COMPLETE / UNKNOWN / ...
	Reason string
	Count  int64
	Row    map[string]any
}

// Snapshot is a validated snapshot document.
type Snapshot struct {
	Doc         map[string]any
	FileSHA256  string
	SHA256      string // canonical bytes including the seal
	ID          string
	ClusterID   string
	Profile     string // "", controller-public-v1, component-source-v1
	Versioned   bool
	Resources   []*Resource
	ByUID       map[string]*Resource
	Collections map[string]*Collection
}

// SupplementItem carries supplemental public fields for one object.
type SupplementItem struct {
	APIKey          string
	Ref             ResourceRef
	ResourceVersion string
	ObservedAt      string
	Fields          map[string]any
	Row             map[string]any
}

// Supplement is a validated supplement document.
type Supplement struct {
	Doc        map[string]any
	FileSHA256 string
	SHA256     string
	Format     string
	ClusterID  string
	Items      []*SupplementItem
	// SupplementOnly holds bound items without an inventory row (allowed
	// only for the component-source profile).
	SupplementOnly []*SupplementItem
}

// Context is the immutable input of one run.
type Context struct {
	Snapshot      *Snapshot
	Supplement    *Supplement
	SnapshotSHA   string
	SupplementSHA string // "" when absent
	ContextSHA    string
	// AdmissionProbes are optional dry-run admission results (probes.go)
	AdmissionProbes *AdmissionProbes
	// ControllerCatalog is the optional controller behavior catalog
	// (ctrlcatalog.go, KubeSeek-070/071)
	ControllerCatalog *ControllerCatalog
	// AWSSupplement is the optional read-only AWS EKS supplement
	// (aws.go, kubeseek.aws-supplement.v1)
	AWSSupplement *AWSSupplement
	// CloudIdentityPaths is set by the runner when the run applies the cloud
	// identity paths (--cloud-paths decided APPLIED). The start pool then also
	// holds node identities obtained through a node's cloud role, so turning
	// the cloud identity paths off leaves every other path as it was. It is a
	// run option, not an input document: it does not enter ContextSHA.
	CloudIdentityPaths bool
}

// InitialStateID is the identifier of the observed (unmodified) state.
func (c *Context) InitialStateID() string { return "current:" + c.ContextSHA }

// SupplementSHAValue returns the report value (nil when absent).
func (c *Context) SupplementSHAValue() any {
	if c.SupplementSHA == "" {
		return nil
	}
	return c.SupplementSHA
}

// InputError marks invocation failures caused by invalid input documents.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func inputErr(format string, a ...any) error { return &InputError{Msg: fmt.Sprintf(format, a...)} }

// LoadContext reads the snapshot and optional supplement and binds them.
func LoadContext(snapshotPath, supplementPath string) (*Context, error) {
	snap, err := LoadSnapshot(snapshotPath)
	if err != nil {
		return nil, err
	}
	ctx := &Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	if supplementPath != "" {
		sup, err := LoadSupplement(supplementPath)
		if err != nil {
			return nil, err
		}
		if err := Bind(snap, sup); err != nil {
			return nil, err
		}
		ctx.Supplement = sup
		ctx.SupplementSHA = sup.SHA256
		ctx.ContextSHA = wire.MustDigest(map[string]any{"snapshot": snap.SHA256, "supplement": sup.SHA256})
	}
	return ctx, nil
}

// InputLimits bound the decoding of snapshot and supplement files; the zero
// value is the wire defaults (run --input-limit-scale raises them for large
// synthetic inputs).
var InputLimits wire.Limits

// LoadSnapshot reads and validates a snapshot file.
func LoadSnapshot(path string) (*Snapshot, error) {
	v, raw, err := wire.ReadFile(path, InputLimits)
	if err != nil {
		return nil, inputErr("snapshot_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("snapshot_invalid: document is not an object")
	}
	s, err := ParseSnapshot(doc)
	if err != nil {
		return nil, err
	}
	s.FileSHA256 = wire.SHA256Hex(raw)
	return s, nil
}

// ParseSnapshot validates a decoded snapshot document.
func ParseSnapshot(doc map[string]any) (*Snapshot, error) {
	if f, _ := doc["format"].(string); f != "kubeseek.snapshot.v1" {
		return nil, inputErr("snapshot_invalid: format must be kubeseek.snapshot.v1")
	}
	profile, hasProfile := doc["schema_profile"]
	_, hasVersion := doc["schema_version"]
	s := &Snapshot{Doc: doc, Versioned: hasVersion}
	if hasProfile {
		p, ok := profile.(string)
		if !ok {
			return nil, inputErr("snapshot_invalid: schema_profile must be a string")
		}
		s.Profile = p
		if !hasVersion {
			return nil, inputErr("snapshot_invalid: schema_profile %q requires schema_version", p)
		}
	}
	if hasVersion {
		schema := contract.SchemaSnapshot
		if hasProfile {
			schema = contract.SchemaControllerPublic
		}
		if err := contract.Validate(schema, doc); err != nil {
			return nil, inputErr("snapshot_invalid: %v", err)
		}
	}
	if err := wire.VerifySeal(doc); err != nil {
		return nil, inputErr("snapshot_invalid: %v", err)
	}
	s.SHA256 = wire.MustDigest(doc)
	id, _ := doc["snapshot_id"].(string)
	if id == "" {
		return nil, inputErr("snapshot_invalid: snapshot_id missing")
	}
	s.ID = id
	switch c := doc["cluster_id"].(type) {
	case string:
		s.ClusterID = c
	case nil:
	default:
		return nil, inputErr("snapshot_invalid: cluster_id must be string or null")
	}
	inv, ok := doc["inventory"].(map[string]any)
	if !ok {
		return nil, inputErr("snapshot_invalid: inventory missing")
	}
	if err := s.indexInventory(inv); err != nil {
		return nil, err
	}
	return s, nil
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func (s *Snapshot) indexInventory(inv map[string]any) error {
	rows, ok := inv["resources"].([]any)
	if !ok {
		return inputErr("snapshot_invalid: inventory.resources must be an array")
	}
	s.ByUID = map[string]*Resource{}
	byName := map[string]string{}
	for i, r := range rows {
		row, ok := r.(map[string]any)
		if !ok {
			return inputErr("snapshot_invalid: inventory.resources[%d] is not an object", i)
		}
		_, hasNS := row["namespace"]
		ref := ResourceRef{
			ClusterID: s.ClusterID, APIVersion: str(row, "api_version"), Kind: str(row, "kind"),
			Namespace: str(row, "namespace"), Name: str(row, "name"), UID: str(row, "uid"),
			NamespaceAbsent: !hasNS,
		}
		if ref.UID == "" || ref.Kind == "" || ref.Name == "" {
			return inputErr("snapshot_invalid: inventory.resources[%d] lacks uid/kind/name", i)
		}
		if sid, ok := row["snapshot_id"].(string); ok && sid != s.ID {
			return inputErr("snapshot_binding_mismatch: resource %s belongs to snapshot %s", ref.UID, sid)
		}
		if _, dup := s.ByUID[ref.UID]; dup {
			return inputErr("snapshot_invalid: duplicate asset uid %s", ref.UID)
		}
		if prev, dup := byName[ref.NameKey()]; dup {
			return inputErr("snapshot_invalid: duplicate asset %s/%s %s/%s (uids %s, %s)", ref.APIVersion, ref.Kind, ref.Namespace, ref.Name, prev, ref.UID)
		}
		byName[ref.NameKey()] = ref.UID
		res := &Resource{Ref: ref, ResourceVersion: str(row, "resource_version"), ID: str(row, "id"), Row: row}
		res.Labels, _ = row["labels"].(map[string]any)
		res.Properties, _ = row["properties"].(map[string]any)
		s.Resources = append(s.Resources, res)
		s.ByUID[ref.UID] = res
	}
	s.Collections = map[string]*Collection{}
	if cols, ok := inv["collections"].(map[string]any); ok {
		for k, v := range cols {
			row, ok := v.(map[string]any)
			if !ok {
				return inputErr("snapshot_invalid: inventory.collections[%s] is not an object", k)
			}
			c := &Collection{Key: k, Status: str(row, "status"), Reason: str(row, "reason"), Row: row}
			c.Count, _ = wire.AsInt64(row["count"])
			s.Collections[k] = c
		}
	}
	return nil
}

// LoadSupplement reads and validates a supplement file.
func LoadSupplement(path string) (*Supplement, error) {
	v, raw, err := wire.ReadFile(path, InputLimits)
	if err != nil {
		return nil, inputErr("supplement_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("supplement_invalid: document is not an object")
	}
	sup, err := ParseSupplement(doc)
	if err != nil {
		return nil, err
	}
	sup.FileSHA256 = wire.SHA256Hex(raw)
	return sup, nil
}

var supplementSchemas = map[string]string{
	"kubeseek.scenario-supplement.v1": contract.SchemaSupplementV1,
	"kubeseek.scenario-supplement.v2": contract.SchemaSupplementV1,
	"kubeseek.scenario-supplement.v3": contract.SchemaSupplementV1,
	"kubeseek.scenario-supplement.v4": contract.SchemaSupplementV4,
}

// ParseSupplement validates a decoded supplement document.
func ParseSupplement(doc map[string]any) (*Supplement, error) {
	format, _ := doc["format"].(string)
	schema, ok := supplementSchemas[format]
	if !ok {
		return nil, inputErr("supplement_invalid: unsupported format %q", format)
	}
	if err := contract.Validate(schema, doc); err != nil {
		return nil, inputErr("supplement_invalid: %v", err)
	}
	if err := wire.VerifySeal(doc); err != nil {
		return nil, inputErr("supplement_invalid: %v", err)
	}
	sup := &Supplement{Doc: doc, Format: format, SHA256: wire.MustDigest(doc), ClusterID: str(doc, "cluster_id")}
	items, _ := doc["items"].([]any)
	for i, it := range items {
		row, ok := it.(map[string]any)
		if !ok {
			return nil, inputErr("supplement_invalid: items[%d] is not an object", i)
		}
		refRow, _ := row["resource_ref"].(map[string]any)
		ref := ResourceRef{
			ClusterID: str(refRow, "cluster_id"), APIVersion: str(refRow, "apiVersion"), Kind: str(refRow, "kind"),
			Namespace: str(refRow, "namespace"), Name: str(refRow, "name"), UID: str(refRow, "uid"),
		}
		fields, _ := row["fields"].(map[string]any)
		sup.Items = append(sup.Items, &SupplementItem{
			APIKey: str(row, "api_key"), Ref: ref, ResourceVersion: str(row, "resource_version"),
			ObservedAt: str(row, "observed_at"), Fields: fields, Row: row,
		})
	}
	return sup, nil
}

// ErrBinding marks supplement/snapshot binding failures.
var ErrBinding = errors.New("supplement_binding_mismatch")

// Bind attaches supplement items to snapshot resources. Every item must name
// an inventory object of the same snapshot with the same UID, coordinates and
// resource version.
func Bind(s *Snapshot, sup *Supplement) error {
	fail := func(format string, a ...any) error {
		return inputErr("%v: %s", ErrBinding, fmt.Sprintf(format, a...))
	}
	if sup.ClusterID != s.ClusterID {
		return fail("cluster_id %q != snapshot %q", sup.ClusterID, s.ClusterID)
	}
	if a, b := str(sup.Doc, "raw_bundle_sha256"), str(s.Doc, "raw_bundle_sha256"); a != b {
		return fail("raw_bundle_sha256 %q != snapshot %q", a, b)
	}
	if run, ok := s.Doc["collection_run"].(string); ok {
		if str(sup.Doc, "collection_run") != run {
			return fail("collection_run differs from snapshot")
		}
	}
	// one object may be served under several API groups with the same uid
	// (core v1 Event and events.k8s.io/v1 Event): the inventory keeps one
	// row with the other groups as type_aliases, the supplement one item per
	// group. Items are keyed by uid and group, and the items of one object
	// are merged.
	seen := map[string]bool{}
	merged := map[string]*SupplementItem{}
	supplementOnly := supplementOnlyAllowed(s, sup)
	for _, it := range sup.Items {
		res := s.ByUID[it.Ref.UID]
		if res == nil && supplementOnly {
			if seen[it.Ref.UID] {
				return fail("duplicate supplement item for uid %s", it.Ref.UID)
			}
			seen[it.Ref.UID] = true
			if it.Ref.ClusterID != s.ClusterID {
				return fail("supplement-only item %s belongs to cluster %q", it.Ref.UID, it.Ref.ClusterID)
			}
			if r2 := findByName(s, it.Ref); r2 != nil {
				return fail("supplement-only item %s reuses the coordinates of inventory object %s (uid replaced)", it.Ref.UID, r2.Ref.UID)
			}
			sup.SupplementOnly = append(sup.SupplementOnly, it)
			continue
		}
		if res == nil {
			return fail("item %s/%s %s has no inventory object with uid %s", it.Ref.Kind, it.Ref.Namespace, it.Ref.Name, it.Ref.UID)
		}
		group := apiGroupOf(it.Ref.APIVersion)
		if seen[it.Ref.UID+"\x00"+group] {
			return fail("duplicate supplement item for uid %s", it.Ref.UID)
		}
		seen[it.Ref.UID+"\x00"+group] = true
		r := res.Ref
		sameVersion := it.Ref.APIVersion == r.APIVersion
		if it.Ref.ClusterID != r.ClusterID || (!sameVersion && !servedAs(res, group)) || it.Ref.Kind != r.Kind ||
			it.Ref.Namespace != r.Namespace || it.Ref.Name != r.Name {
			return fail("item for uid %s names %s/%s %s/%s, inventory has %s/%s %s/%s", it.Ref.UID,
				it.Ref.APIVersion, it.Ref.Kind, it.Ref.Namespace, it.Ref.Name, r.APIVersion, r.Kind, r.Namespace, r.Name)
		}
		if it.ResourceVersion != res.ResourceVersion {
			return fail("item for uid %s has resource_version %s, inventory has %s", it.Ref.UID, it.ResourceVersion, res.ResourceVersion)
		}
		if err := fieldBindings(it, res); err != "" {
			return fail("item for uid %s: %s", it.Ref.UID, err)
		}
		m := merged[it.Ref.UID]
		if m == nil {
			// the item under the inventory row's own version leads; others add
			// the fields only their group serves
			cp := *it
			cp.Fields = map[string]any{}
			m = &cp
			merged[it.Ref.UID] = m
		}
		if sameVersion {
			m.APIKey, m.Ref, m.ObservedAt, m.Row = it.APIKey, it.Ref, it.ObservedAt, it.Row
		}
		for k, v := range it.Fields {
			if old, ok := m.Fields[k]; ok && !wire.Equal(old, v) {
				return fail("items for uid %s disagree on field %s", it.Ref.UID, k)
			}
			m.Fields[k] = v
		}
	}
	for uid, it := range merged {
		if r := s.ByUID[uid]; r != nil {
			r.Supplement = it
		}
	}
	return nil
}

// apiGroupOf returns the group of an apiVersion ("" for the core group).
func apiGroupOf(apiVersion string) string {
	if g, _, ok := strings.Cut(apiVersion, "/"); ok {
		return g
	}
	return ""
}

// servedAs reports whether the inventory row lists the group among its type
// aliases (K8S::<group>::<Kind>, core for the core group).
func servedAs(r *Resource, group string) bool {
	want := group
	if want == "" {
		want = "core"
	}
	aliases, _ := r.Row["type_aliases"].([]any)
	for _, a := range aliases {
		parts := strings.Split(fmt.Sprint(a), "::")
		if len(parts) == 3 && parts[1] == want && parts[2] == r.Ref.Kind {
			return true
		}
	}
	return false
}

// fieldBindings checks the identities embedded in an item's field values
// against the inventory object the item is bound to. Captured facts carry
// a `binding` (name, uid, resourceVersion, namespace) or a `resource_ref`
// of the object they were read from, at the field or the value level; a
// fact read from another object (a replaced Node, a different revision)
// must not be attached to this one, even when the item's outer reference
// matches.
func fieldBindings(it *SupplementItem, res *Resource) string {
	for _, name := range sortedFieldNames(it.Fields) {
		f, _ := it.Fields[name].(map[string]any)
		value, _ := f["value"].(map[string]any)
		for _, where := range []struct {
			label string
			m     map[string]any
		}{{"binding", sub(f, "binding")}, {"value.binding", sub(value, "binding")}, {"value.resource_ref", sub(value, "resource_ref")}} {
			if where.m == nil {
				continue
			}
			for _, c := range []struct{ key, want string }{
				{"uid", res.Ref.UID}, {"name", res.Ref.Name}, {"namespace", res.Ref.Namespace},
				{"kind", res.Ref.Kind}, {"resourceVersion", res.ResourceVersion}, {"resource_version", res.ResourceVersion},
			} {
				got, present := where.m[c.key]
				if !present || got == nil {
					continue
				}
				s, ok := got.(string)
				if !ok || s != c.want {
					return fmt.Sprintf("field %s %s.%s is %v, bound object has %q", name, where.label, c.key, got, c.want)
				}
			}
		}
	}
	return ""
}

func sub(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func sortedFieldNames(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// supplementOnlyAllowed reports whether supplement-only objects are
// accepted: only for the component-source profile and its v2+ formats.
func supplementOnlyAllowed(s *Snapshot, sup *Supplement) bool {
	return s.Profile == "component-source-v1" && sup.Format != "kubeseek.scenario-supplement.v1"
}

func findByName(s *Snapshot, ref ResourceRef) *Resource {
	for _, r := range s.Resources {
		if r.Ref.NameKey() == ref.NameKey() {
			return r
		}
	}
	return nil
}

// SortedUIDs returns inventory UIDs in a stable order.
func (s *Snapshot) SortedUIDs() []string {
	out := make([]string, 0, len(s.ByUID))
	for k := range s.ByUID {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CalicoPolicyCount counts observed Calico network policies (namespaced and
// global) in the supplement's product policy sets.
func (c *Context) CalicoPolicyCount() int {
	if c.Supplement == nil {
		return 0
	}
	n := 0
	sets, _ := c.Supplement.Doc["product_policy_sets"].([]any)
	for _, s := range sets {
		sm, _ := s.(map[string]any)
		cols, _ := sm["collections"].(map[string]any)
		for _, name := range []string{"networkpolicies", "globalnetworkpolicies"} {
			col, _ := cols[name].(map[string]any)
			items, _ := col["items"].([]any)
			n += len(items)
		}
	}
	return n
}
