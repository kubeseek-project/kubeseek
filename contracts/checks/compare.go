package checks

import "sort"

// Change is one check × object whose result differs between two files.
// Old or New is empty when the object is not in that file.
type Change struct {
	Check     string `json:"check"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Old       string `json:"old,omitempty"`
	New       string `json:"new,omitempty"`
}

// Comparison is what changed from an older checks file to a newer one.
// Every changed check × object is in exactly one group.
type Comparison struct {
	// NewlyFailing: passing or absent before, failing now
	NewlyFailing []Change `json:"newly_failing"`
	// Resolved: failing before, passing or absent now
	Resolved []Change `json:"resolved"`
	// Decided: unknown before, passing or failing now
	Decided []Change `json:"decided"`
	// BecameUnknown: passing, failing or absent before, unknown now
	BecameUnknown []Change `json:"became_unknown"`
	// Gone: passing or unknown before, absent now
	Gone []Change `json:"gone"`
	// CatalogChanged: the check definitions differ (catalog_sha256), so a
	// change may come from a definition and not from the cluster
	CatalogChanged bool `json:"catalog_changed"`
}

// Compare compares two checks files. An object is keyed by its check (an
// older ID that is now an alias counts as the new ID) and its kind,
// namespace and name, not its uid: an object made again is the same
// object. A passing object that is new is not a change.
func Compare(older, newer *Results) *Comparison {
	cmp := &Comparison{NewlyFailing: []Change{}, Resolved: []Change{}, Decided: []Change{},
		BecameUnknown: []Change{}, Gone: []Change{}, CatalogChanged: older.CatalogSHA256 != newer.CatalogSHA256}
	current := map[string]string{}
	for _, c := range newer.Checks {
		current[c.ID] = c.ID
		for _, a := range c.Aliases {
			current[a] = c.ID
		}
	}
	type key struct{ check, kind, ns, name string }
	results := func(r *Results, rename bool) map[key]string {
		out := map[key]string{}
		for _, c := range r.Checks {
			id := c.ID
			if n, ok := current[id]; rename && ok {
				id = n
			}
			for _, o := range c.Objects {
				k := key{check: id, kind: o.Kind, name: o.Name}
				if o.Namespace != nil {
					k.ns = *o.Namespace
				}
				out[k] = o.Result
			}
		}
		return out
	}
	was, now := results(older, true), results(newer, false)
	keys := map[key]bool{}
	for k := range was {
		keys[k] = true
	}
	for k := range now {
		keys[k] = true
	}
	for k := range keys {
		o, n := was[k], now[k]
		if o == n {
			continue
		}
		ch := Change{Check: k.check, Kind: k.kind, Namespace: k.ns, Name: k.name, Old: o, New: n}
		switch {
		case o == Unknown && (n == Pass || n == Fail):
			cmp.Decided = append(cmp.Decided, ch)
		case n == Unknown:
			cmp.BecameUnknown = append(cmp.BecameUnknown, ch)
		case n == Fail:
			cmp.NewlyFailing = append(cmp.NewlyFailing, ch)
		case o == Fail:
			cmp.Resolved = append(cmp.Resolved, ch)
		case n == "":
			cmp.Gone = append(cmp.Gone, ch)
		}
	}
	for _, g := range [][]Change{cmp.NewlyFailing, cmp.Resolved, cmp.Decided, cmp.BecameUnknown, cmp.Gone} {
		sort.Slice(g, func(i, j int) bool {
			a, b := g[i], g[j]
			if a.Check != b.Check {
				return a.Check < b.Check
			}
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			return a.Name < b.Name
		})
	}
	return cmp
}
