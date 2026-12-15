// Package metamorph builds metamorphic variants of collector inputs and
// checks the engine's verdicts against them: consistent renaming of names and UIDs, reordering,
// partial collection and assumption release. The relations are Kubernetes
// facts, not expected values: a renamed or reordered cluster is the same
// cluster, an incompletely collected kind can only take decisions away, and
// a run without assumption models can only lose the decisions that used
// them.
package metamorph

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Docs is a snapshot and its optional supplement, decoded.
type Docs struct {
	Snapshot   map[string]any
	Supplement map[string]any
}

// Load reads an input pair (supplementPath may be "").
func Load(snapshotPath, supplementPath string, lim wire.Limits) (*Docs, error) {
	v, _, err := wire.ReadFile(snapshotPath, lim)
	if err != nil {
		return nil, err
	}
	d := &Docs{}
	var ok bool
	if d.Snapshot, ok = v.(map[string]any); !ok {
		return nil, errors.New("snapshot is not an object")
	}
	if supplementPath != "" {
		v, _, err := wire.ReadFile(supplementPath, lim)
		if err != nil {
			return nil, err
		}
		if d.Supplement, ok = v.(map[string]any); !ok {
			return nil, errors.New("supplement is not an object")
		}
	}
	return d, nil
}

// Clone copies the documents.
func (d *Docs) Clone() *Docs {
	c := &Docs{Snapshot: wire.Clone(d.Snapshot).(map[string]any)}
	if d.Supplement != nil {
		c.Supplement = wire.Clone(d.Supplement).(map[string]any)
	}
	return c
}

// Reseal recomputes the integrity seals after a transformation.
func (d *Docs) Reseal() error {
	if _, err := wire.Seal(d.Snapshot); err != nil {
		return err
	}
	if d.Supplement != nil {
		if _, err := wire.Seal(d.Supplement); err != nil {
			return err
		}
	}
	return nil
}

// Mapping records a rename: Forward maps original strings to their
// replacements (names exactly, UIDs also inside longer strings).
type Mapping struct {
	Names map[string]string `json:"names"`
	UIDs  map[string]string `json:"uids"`
}

// reservedNamespaces have Kubernetes meaning by name.
var reservedNamespaces = map[string]bool{"kube-system": true, "kube-public": true, "kube-node-lease": true, "default": true}

// reservedNames have Kubernetes meaning by name in any namespace (the
// default ServiceAccount, the user-facing ClusterRoles, root CA bundles).
var reservedNames = map[string]bool{"default": true, "admin": true, "edit": true, "view": true, "cluster-admin": true}

// renamedKinds are namespaced kinds whose names carry no Kubernetes meaning
// beyond the references to them.
var renamedKinds = map[string]bool{
	"ServiceAccount": true, "Role": true, "RoleBinding": true, "Secret": true, "ConfigMap": true,
	"Deployment": true, "ReplicaSet": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true,
	"Pod": true, "Service": true, "Endpoints": true, "EndpointSlice": true, "PersistentVolumeClaim": true,
	"NetworkPolicy": true, "ControllerRevision": true, "Lease": true, "PodDisruptionBudget": true,
}

func reservedName(n string) bool {
	return reservedNames[n] || strings.HasPrefix(n, "kube-") || strings.HasPrefix(n, "system:") || strings.Contains(n, ":")
}

func inventoryRows(snap map[string]any) []map[string]any {
	inv, _ := snap["inventory"].(map[string]any)
	rows, _ := inv["resources"].([]any)
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func hashed(seed, s string, n int) string {
	h := sha256.Sum256([]byte(seed + "\x00" + s))
	return hex.EncodeToString(h[:])[:n]
}

func newUID(seed, uid string) string {
	h := hashed(seed, "uid:"+uid, 32)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Rename replaces every inventory UID (wherever it occurs, also inside
// longer strings and map keys) and the names of user namespaces and of the
// namespaced objects in them, consistently in snapshot and supplement.
// Names are replaced as whole strings (and as the namespace and name parts
// of service account usernames), so equal names stay equal and every
// reference follows. Names with Kubernetes meaning are kept: reserved
// namespaces and everything in them, cluster-scoped objects, `default`,
// the built-in user-facing roles, and kube-/system: names.
func Rename(d *Docs, seed string) (*Mapping, error) {
	m := &Mapping{Names: map[string]string{}, UIDs: map[string]string{}}
	rows := inventoryRows(d.Snapshot)
	kept := map[string]bool{} // names of objects that keep their name
	userNS := map[string]bool{}
	for _, r := range rows {
		if str(r, "kind") == "Namespace" && !reservedNamespaces[str(r, "name")] && !reservedName(str(r, "name")) {
			userNS[str(r, "name")] = true
		}
	}
	for _, r := range rows {
		uid := str(r, "uid")
		if uid != "" {
			m.UIDs[uid] = newUID(seed, uid)
		}
		name, ns, kind := str(r, "name"), str(r, "namespace"), str(r, "kind")
		switch {
		case kind == "Namespace" && userNS[name]:
			m.Names[name] = ""
		case ns != "" && userNS[ns] && renamedKinds[kind] && !reservedName(name):
			m.Names[name] = ""
		default:
			kept[name] = true
		}
	}
	for name := range m.Names {
		if kept[name] {
			delete(m.Names, name) // the same string names an object that keeps its name
			continue
		}
		m.Names[name] = "mm" + hashed(seed, "name:"+name, 10)
	}
	tr := newTransformer(m.Names, m.UIDs)
	d.Snapshot = tr.walk(d.Snapshot).(map[string]any)
	if d.Supplement != nil {
		d.Supplement = tr.walk(d.Supplement).(map[string]any)
	}
	return m, d.Reseal()
}

// Inverse is the mapping back to the original strings.
func (m *Mapping) Inverse() *Mapping {
	inv := &Mapping{Names: map[string]string{}, UIDs: map[string]string{}}
	for k, v := range m.Names {
		inv.Names[v] = k
	}
	for k, v := range m.UIDs {
		inv.UIDs[v] = k
	}
	return inv
}

// Apply transforms a decoded value with the mapping.
func (m *Mapping) Apply(v any) any { return newTransformer(m.Names, m.UIDs).walk(v) }

type transformer struct {
	names map[string]string
	uids  *strings.Replacer
}

func newTransformer(names, uids map[string]string) *transformer {
	pairs := make([]string, 0, 2*len(uids))
	keys := make([]string, 0, len(uids))
	for k := range uids {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		pairs = append(pairs, k, uids[k])
	}
	return &transformer{names: names, uids: strings.NewReplacer(pairs...)}
}

var untouchedKeys = map[string]bool{"integrity": true, "raw_bundle_sha256": true}

func (t *transformer) str(s string) string {
	if n, ok := t.names[s]; ok {
		return n
	}
	for _, p := range []string{"system:serviceaccount:", "system:serviceaccounts:"} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			parts := strings.Split(rest, ":")
			for i, x := range parts {
				if n, ok := t.names[x]; ok {
					parts[i] = n
				}
			}
			return p + strings.Join(parts, ":")
		}
	}
	return t.uids.Replace(s)
}

func (t *transformer) walk(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if untouchedKeys[k] {
				out[k] = e
				continue
			}
			out[t.str(k)] = t.walk(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = t.walk(e)
		}
		return out
	case string:
		return t.str(x)
	}
	return v
}

// Shuffle reorders the inventory rows and the supplement items.
func Shuffle(d *Docs, seed string) error {
	h := sha256.Sum256([]byte(seed))
	rng := rand.New(rand.NewSource(int64(h[0])<<56 | int64(h[1])<<48 | int64(h[2])<<40 | int64(h[3])<<32 | int64(h[4])<<24 | int64(h[5])<<16 | int64(h[6])<<8 | int64(h[7])))
	if inv, ok := d.Snapshot["inventory"].(map[string]any); ok {
		if rows, ok := inv["resources"].([]any); ok {
			rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		}
	}
	if d.Supplement != nil {
		if items, ok := d.Supplement["items"].([]any); ok {
			rng.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
		}
	}
	return d.Reseal()
}

// Partial marks one inventory collection as not completely collected; its
// rows stay.
func Partial(d *Docs, collection string) error {
	inv, _ := d.Snapshot["inventory"].(map[string]any)
	cols, _ := inv["collections"].(map[string]any)
	c, ok := cols[collection].(map[string]any)
	if !ok {
		return fmt.Errorf("collection %q not in the snapshot", collection)
	}
	c["status"] = "UNKNOWN"
	c["reason"] = "metamorph_partial_collection"
	return d.Reseal()
}

// collectionKey is the inventory collection of a row: K8S::<group>::<Kind>,
// group "core" for the core API group.
func collectionKey(r map[string]any) string {
	group := "core"
	if i := strings.LastIndex(str(r, "api_version"), "/"); i >= 0 {
		group = str(r, "api_version")[:i]
	}
	return "K8S::" + group + "::" + str(r, "kind")
}

// ScopeNamespaces is the input of a reader that may list namespaced kinds
// only in the namespaces keep accepts (docs/namespace-scoped-collection-design.md):
// the rows of every other namespace and their supplement items are dropped,
// and every complete collection holding namespaced rows becomes
// PARTIAL_SELECTOR with the namespaces read and refused. Cluster-scoped rows
// and collections stay. It returns the UIDs dropped.
func ScopeNamespaces(d *Docs, keep func(ns string) bool) ([]string, error) {
	inv, _ := d.Snapshot["inventory"].(map[string]any)
	cols, _ := inv["collections"].(map[string]any)
	rows, _ := inv["resources"].([]any)
	type seen struct{ kept, refused map[string]bool }
	byCol := map[string]*seen{}
	dropped := map[string]bool{}
	out := []any{}
	for _, x := range rows {
		r, _ := x.(map[string]any)
		ns := str(r, "namespace")
		if ns == "" {
			out = append(out, x)
			continue
		}
		key := collectionKey(r)
		s := byCol[key]
		if s == nil {
			s = &seen{kept: map[string]bool{}, refused: map[string]bool{}}
			byCol[key] = s
		}
		if keep(ns) {
			s.kept[ns] = true
			out = append(out, x)
			continue
		}
		s.refused[ns] = true
		dropped[str(r, "uid")] = true
	}
	inv["resources"] = out
	list := func(m map[string]bool) []any {
		var names []string
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		out := []any{}
		for _, n := range names {
			out = append(out, n)
		}
		return out
	}
	for key, s := range byCol {
		c, ok := cols[key].(map[string]any)
		if !ok || c["status"] != "COMPLETE" {
			continue
		}
		n := 0
		for _, x := range out {
			if r, _ := x.(map[string]any); collectionKey(r) == key {
				n++
			}
		}
		c["status"], c["reason"], c["count"] = "PARTIAL_SELECTOR", "cluster_list_forbidden", wire.NewInt(int64(n))
		c["namespaces"] = map[string]any{"enumeration": "listed", "complete": list(s.kept), "forbidden": list(s.refused), "failed": map[string]any{}}
	}
	if d.Supplement != nil {
		items, _ := d.Supplement["items"].([]any)
		kept := []any{}
		for _, x := range items {
			it, _ := x.(map[string]any)
			ref, _ := it["resource_ref"].(map[string]any)
			if !dropped[str(ref, "uid")] {
				kept = append(kept, x)
			}
		}
		d.Supplement["items"] = kept
	}
	uids := make([]string, 0, len(dropped))
	for u := range dropped {
		uids = append(uids, u)
	}
	sort.Strings(uids)
	return uids, d.Reseal()
}

// versionKeys hold an observed component version: the kubelet and
// kube-proxy versions of Node.status.nodeInfo, the API server's /version
// gitVersion and the build version of a component's metrics.
var versionKeys = map[string]bool{"kubeletVersion": true, "kubeProxyVersion": true, "gitVersion": true, "git_version": true}

// Version rewrites every observed component version to ver ("v1.Y.Z") and
// the API server's emulation version to 1.Y, nothing else (a synthetic
// version input: the same cluster observed at another release).
// Empty version fields stay empty. It returns the number of fields changed.
func Version(d *Docs, ver string) (int, error) {
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) != 3 || parts[0] != "1" {
		return 0, fmt.Errorf("version %q is not v1.Y.Z", ver)
	}
	n := 0
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && s != "" {
					switch {
					case versionKeys[k] && strings.HasPrefix(s, "v1."):
						x[k] = ver
						n++
						continue
					case k == "emulationMinor":
						x[k] = parts[1]
						n++
						continue
					case k == "emulationMajor":
						x[k] = "1"
						continue
					}
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(d.Snapshot)
	if d.Supplement != nil {
		walk(d.Supplement)
	}
	return n, d.Reseal()
}
