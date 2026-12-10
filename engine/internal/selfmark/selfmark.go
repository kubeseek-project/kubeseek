// Package selfmark reads collector.self of a snapshot: the identity
// KubeSeek itself ran as inside the cluster (namespace and
// ServiceAccount), and the uids of the objects that carry it. The report
// views use it to show the connections that start from KubeSeek's own
// identity apart from the rest. It changes no verdict: those connections
// are real, KubeSeek's permissions make them possible.
package selfmark

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Self is a snapshot's collector.self.
type Self struct {
	Namespace, ServiceAccount string
	// Handling is "marked" (the objects are in the snapshot) or
	// "excluded" (the collector left them out; Excluded counts them per
	// kind).
	Handling   string
	Excluded   map[string]int64
	principals map[string]bool
}

// Read returns the snapshot's collector.self, or nil when the snapshot has
// none.
func Read(snap map[string]any) *Self {
	col, _ := snap["collector"].(map[string]any)
	raw, _ := col["self"].(map[string]any)
	if raw == nil {
		return nil
	}
	s := &Self{principals: map[string]bool{}, Excluded: map[string]int64{}}
	s.Namespace, _ = raw["namespace"].(string)
	s.ServiceAccount, _ = raw["service_account"].(string)
	s.Handling, _ = raw["handling"].(string)
	if l, ok := raw["principals"].([]any); ok {
		for _, u := range l {
			if uid, ok := u.(string); ok && uid != "" {
				s.principals[uid] = true
			}
		}
	}
	if m, ok := raw["excluded"].(map[string]any); ok {
		for k, v := range m {
			if n, ok := count(v); ok {
				s.Excluded[k] = n
			}
		}
	}
	return s
}

func count(v any) (int64, bool) {
	switch x := v.(type) {
	case wire.Int:
		return x.Int64()
	case int64:
		return x, true
	case float64:
		return int64(x), x == float64(int64(x))
	}
	return 0, false
}

// Starts reports whether a connection starts from KubeSeek's own identity:
// its source, or a ServiceAccount it goes through, is one of the objects
// that carry the identity. A connection that only reaches a KubeSeek object
// is not marked: someone else attacking KubeSeek is an ordinary finding.
func (s *Self) Starts(source map[string]any, via []string) bool {
	if s == nil || len(s.principals) == 0 {
		return false
	}
	if uid, _ := source["uid"].(string); s.principals[uid] {
		return true
	}
	if sa, _ := source["service_account"].(map[string]any); sa != nil {
		if uid, _ := sa["uid"].(string); s.principals[uid] {
			return true
		}
	}
	for _, uid := range via {
		if s.principals[uid] {
			return true
		}
	}
	return false
}

// ExcludedKinds lists the kinds the collector left out, sorted, with their
// counts.
func (s *Self) ExcludedKinds() []KindCount {
	var out []KindCount
	for k, n := range s.Excluded {
		out = append(out, KindCount{k, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// KindCount is one kind the collector left out and how many objects.
type KindCount struct {
	Kind  string
	Count int64
}
