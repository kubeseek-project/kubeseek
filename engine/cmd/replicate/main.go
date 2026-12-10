// Command replicate builds synthetic scale inputs for the state graph search
// benchmark.
//
// It copies every object of the workload namespaces of a snapshot (and the
// supplement items of those objects) factor-1 times. A copy lives in a new
// namespace (<name>-r<k>) and gets a new UID; names of namespaced objects
// stay as they are, cluster-scoped copies (bindings) get the -r<k> suffix.
// A RoleBinding outside the copied namespaces is copied only with its
// subjects from the copied namespaces, renamed to the copy; a
// ClusterRoleBinding naming such subjects becomes RoleBindings in the
// copy's own namespaces, so no copy gains a permission over another. Cluster-scoped objects
// (nodes, roles, webhooks, ...) and the node datasets are shared. Both
// documents are sealed again with the engine's wire.Seal.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func main() {
	snapPath := flag.String("snapshot", "", "")
	supPath := flag.String("supplement", "", "")
	factor := flag.Int("factor", 10, "")
	outDir := flag.String("out-dir", "", "")
	exclude := flag.String("exclude-ns", "kube-system,kube-public,kube-node-lease,default", "")
	flag.Parse()
	if err := run(*snapPath, *supPath, *factor, *outDir, strings.Split(*exclude, ",")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var big = wire.Limits{MaxBytes: 4 << 30, MaxVisits: 1 << 30}

func load(p string) (map[string]any, error) {
	v, _, err := wire.ReadFile(p, big)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: not an object", p)
	}
	return m, nil
}

func str(v any) string { s, _ := v.(string); return s }

type replica struct {
	ns   map[string]string // old namespace -> copy
	uids map[string]string // old uid -> copy
}

func newUID(old string, k int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s/r%d", old, k)))
	x := hex.EncodeToString(h[:16])
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// rename rewrites references into the copy: UIDs, namespace fields,
// namespace-name labels and selectors, and ServiceAccount user/group names.
func (r *replica) rename(v any, key string) any {
	switch x := v.(type) {
	case string:
		if u, ok := r.uids[x]; ok {
			return u
		}
		if (key == "namespace" || key == "kubernetes.io/metadata.name") && r.ns[x] != "" {
			return r.ns[x]
		}
		if rest, ok := strings.CutPrefix(x, "system:serviceaccount:"); ok {
			if ns, name, ok := strings.Cut(rest, ":"); ok && r.ns[ns] != "" {
				return "system:serviceaccount:" + r.ns[ns] + ":" + name
			}
		}
		if rest, ok := strings.CutPrefix(x, "system:serviceaccounts:"); ok && r.ns[rest] != "" {
			return "system:serviceaccounts:" + r.ns[rest]
		}
		if key == "id" {
			for old, nu := range r.uids {
				if strings.HasSuffix(x, "/"+old) {
					return strings.TrimSuffix(x, old) + nu
				}
			}
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		nsKey := str(x["key"]) == "kubernetes.io/metadata.name"
		for k, e := range x {
			if nsKey && k == "values" {
				if list, ok := e.([]any); ok {
					nl := make([]any, len(list))
					for i, s := range list {
						if n := r.ns[str(s)]; n != "" {
							nl[i] = n
						} else {
							nl[i] = s
						}
					}
					out[k] = nl
					continue
				}
			}
			out[k] = r.rename(e, k)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = r.rename(e, key)
		}
		return out
	}
	return v
}

// copiedSubjects keeps the subjects of a binding that live in copied
// namespaces.
func copiedSubjects(subjects []any, bindingNS string, set map[string]bool) []any {
	var out []any
	for _, s := range subjects {
		sm, _ := s.(map[string]any)
		switch str(sm["kind"]) {
		case "ServiceAccount":
			ns := str(sm["namespace"])
			if ns == "" {
				ns = bindingNS
			}
			if set[ns] {
				out = append(out, s)
			}
		case "Group":
			if rest, ok := strings.CutPrefix(str(sm["name"]), "system:serviceaccounts:"); ok && set[rest] {
				out = append(out, s)
			}
		}
	}
	return out
}

func run(snapPath, supPath string, factor int, outDir string, exclude []string) error {
	if factor < 2 || outDir == "" {
		return fmt.Errorf("--factor >= 2 and --out-dir are required")
	}
	snap, err := load(snapPath)
	if err != nil {
		return err
	}
	sup, err := load(supPath)
	if err != nil {
		return err
	}
	inv := snap["inventory"].(map[string]any)
	rows := inv["resources"].([]any)
	items := sup["items"].([]any)
	skip := map[string]bool{}
	for _, n := range exclude {
		skip[strings.TrimSpace(n)] = true
	}
	set := map[string]bool{}
	for _, x := range rows {
		r := x.(map[string]any)
		if r["kind"] == "Namespace" && !skip[str(r["name"])] {
			set[str(r["name"])] = true
		}
	}
	// what is copied: objects in copied namespaces, the copied Namespaces,
	// and bindings elsewhere that name subjects of copied namespaces
	type plan struct {
		row      map[string]any
		binding  bool // a binding outside the copied namespaces
		nsObject bool
	}
	var plans []plan
	planned := map[string]plan{}
	for _, x := range rows {
		r := x.(map[string]any)
		kind, ns := str(r["kind"]), str(r["namespace"])
		var p plan
		switch {
		case kind == "Namespace" && set[str(r["name"])]:
			p = plan{row: r, nsObject: true}
		case ns != "" && set[ns]:
			p = plan{row: r}
		case kind == "RoleBinding" || kind == "ClusterRoleBinding":
			props, _ := r["properties"].(map[string]any)
			subj, _ := props["subjects"].([]any)
			if len(copiedSubjects(subj, ns, set)) == 0 {
				continue
			}
			p = plan{row: r, binding: true}
		default:
			continue
		}
		plans = append(plans, p)
		planned[str(r["uid"])] = p
	}
	itemOf := map[string]map[string]any{}
	for _, x := range items {
		it := x.(map[string]any)
		ref, _ := it["resource_ref"].(map[string]any)
		itemOf[str(ref["uid"])] = it
	}
	for k := 1; k < factor; k++ {
		suffix := fmt.Sprintf("-r%d", k)
		rp := &replica{ns: map[string]string{}, uids: map[string]string{}}
		for n := range set {
			rp.ns[n] = n + suffix
		}
		for uid := range planned {
			rp.uids[uid] = newUID(uid, k)
		}
		for _, p := range plans {
			uid := str(p.row["uid"])
			row := rp.rename(wire.Clone(p.row), "").(map[string]any)
			it, hasItem := itemOf[uid]
			var item map[string]any
			if hasItem {
				item = rp.rename(wire.Clone(it), "").(map[string]any)
			}
			oldName := str(p.row["name"])
			newName := ""
			switch {
			case p.nsObject:
				newName = rp.ns[oldName]
			case p.binding:
				newName = oldName + suffix
				props, _ := row["properties"].(map[string]any)
				subj, _ := props["subjects"].([]any)
				origProps, _ := p.row["properties"].(map[string]any)
				origSubj, _ := origProps["subjects"].([]any)
				kept := rp.rename(copiedSubjects(origSubj, str(p.row["namespace"]), set), "subjects")
				_ = subj
				props["subjects"] = kept
				if hasItem {
					if obj, ok := celObject(item); ok {
						obj["subjects"] = kept
					}
				}
			}
			if p.binding && str(p.row["kind"]) == "ClusterRoleBinding" {
				// a cluster-wide grant to a copy's subjects would reach every
				// other copy: the copy holds it as RoleBindings in its own
				// namespaces only (no cross-copy permission; rights on
				// cluster-scoped resources are not copied)
				var nss []string
				for n := range set {
					nss = append(nss, rp.ns[n])
				}
				sort.Strings(nss)
				for _, ns := range nss {
					rb := wire.Clone(row).(map[string]any)
					ruid := newUID(uid+"/"+ns, k)
					rb["kind"], rb["type"], rb["namespace"], rb["name"], rb["uid"] = "RoleBinding", "K8S::rbac.authorization.k8s.io::RoleBinding", ns, newName, ruid
					if id := str(rb["id"]); strings.Contains(id, "/") {
						rb["id"] = id[:strings.LastIndex(id, "/")+1] + ruid
					}
					rows = append(rows, rb)
					if hasItem {
						ri := wire.Clone(item).(map[string]any)
						ri["api_key"] = "rbac.authorization.k8s.io/v1/rolebindings"
						ref := ri["resource_ref"].(map[string]any)
						ref["kind"], ref["namespace"], ref["name"], ref["uid"] = "RoleBinding", ns, newName, ruid
						if obj, ok := celObject(ri); ok {
							obj["kind"] = "RoleBinding"
							if md, ok := obj["metadata"].(map[string]any); ok {
								md["name"], md["namespace"], md["uid"] = newName, ns, ruid
							}
						}
						items = append(items, ri)
					}
				}
				continue
			}
			if newName != "" {
				row["name"] = newName
				if hasItem {
					ref := item["resource_ref"].(map[string]any)
					ref["name"] = newName
					if obj, ok := celObject(item); ok {
						if md, ok := obj["metadata"].(map[string]any); ok {
							md["name"] = newName
						}
					}
				}
			}
			rows = append(rows, row)
			if hasItem {
				items = append(items, item)
			}
		}
	}
	inv["resources"] = rows
	sup["items"] = items
	counts := map[string]int64{}
	for _, x := range rows {
		counts[str(x.(map[string]any)["type"])]++
	}
	if cols, ok := inv["collections"].(map[string]any); ok {
		for t, c := range cols {
			if cm, ok := c.(map[string]any); ok {
				cm["count"] = wire.NewInt(counts[t])
			}
		}
	}
	if _, err := wire.Seal(snap); err != nil {
		return err
	}
	if _, err := wire.Seal(sup); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	for name, doc := range map[string]map[string]any{"snapshot.json": snap, "supplement.json": sup} {
		b, err := wire.Canonical(doc)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(outDir, name), b, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("namespaces copied: %d x %d, objects copied per replica: %d, rows: %d, supplement items: %d\n",
		len(set), factor-1, len(plans), len(rows), len(items))
	return nil
}

func celObject(item map[string]any) (map[string]any, bool) {
	f, _ := item["fields"].(map[string]any)
	c, _ := f["scenarioCELInput"].(map[string]any)
	v, _ := c["value"].(map[string]any)
	o, ok := v["object"].(map[string]any)
	return o, ok
}
