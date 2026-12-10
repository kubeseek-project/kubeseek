package observation

import "strings"

// Collection status vocabulary.
//
// A collection is COMPLETE when the collector listed the API across every
// namespace, without a namespace, label or field selector, paged to the end
// under one consistent resourceVersion. Only then does an object's absence
// from the inventory prove that it does not exist.
//
// The other statuses keep the reason a collection is not complete; the
// engine treats all of them alike (the kind's domain is undecided: U) and
// reports the status as the reason — except API_NOT_SERVED, which is a
// confirmed absence: the server does not serve the API, so no object of it
// exists (an empty, decided domain).
//
//   - NOT_COLLECTED_BY_SCOPE: the collector did not include the resource
//   - NOT_OBSERVABLE: the source cannot be read (managed control plane, no
//     node access)
//   - PARTIAL_SELECTOR: listed with a namespace, label or field selector
//   - API_NOT_SERVED: discovery confirmed the server does not serve the API
//   - UNKNOWN and any other value: not complete; the
//     collector's reason is kept as is
const (
	CollectionComplete           = "COMPLETE"
	CollectionAPINotServed       = "API_NOT_SERVED"
	CollectionNotCollectedScope  = "NOT_COLLECTED_BY_SCOPE"
	CollectionNotObservable      = "NOT_OBSERVABLE"
	CollectionPartialSelector    = "PARTIAL_SELECTOR"
	collectionStatusInconsistent = "collection_status_inconsistent"
)

// Decided reports whether the collection decides the domain of its kind
// given the inventory objects of that group and kind (counted only when
// needed): COMPLETE, or API_NOT_SERVED with no object. reason explains an
// undecided collection.
func (c *Collection) Decided(objects func() int) (bool, string) {
	switch c.Status {
	case CollectionComplete:
		return true, ""
	case CollectionAPINotServed:
		if c.Count == 0 && objects() == 0 {
			return true, ""
		}
		return false, collectionStatusInconsistent + ":api_not_served_with_objects"
	case CollectionNotCollectedScope, CollectionNotObservable, CollectionPartialSelector:
		r := strings.ToLower(c.Status)
		if c.Reason != "" {
			r += ":" + c.Reason
		}
		return false, r
	}
	if c.Reason != "" {
		return false, c.Reason
	}
	return false, strings.ToLower(c.Status)
}

// ObjectsOf counts the inventory objects of a collection key
// (K8S::<group>::<Kind>, group "core" for the core API group).
func (s *Snapshot) ObjectsOf(key string) int {
	parts := strings.Split(key, "::")
	if len(parts) != 3 {
		return 0
	}
	group, kind := parts[1], parts[2]
	if group == "core" {
		group = ""
	}
	n := 0
	for _, r := range s.Resources {
		if r.Ref.Kind != kind {
			continue
		}
		g := ""
		if i := strings.LastIndex(r.Ref.APIVersion, "/"); i >= 0 {
			g = r.Ref.APIVersion[:i]
		}
		if g == group {
			n++
		}
	}
	return n
}
