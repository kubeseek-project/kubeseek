package eval

import (
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// SeqMatch is one group that completed a sequence.
type SeqMatch struct {
	Key   string   `json:"group"`
	First []string `json:"first_times"`
}

// EventTime reads requestReceivedTimestamp or stageTimestamp.
func EventTime(ev map[string]any) (time.Time, bool) {
	for _, k := range []string{"requestReceivedTimestamp", "stageTimestamp", "@timestamp"} {
		if s, ok := ev[k].(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// Sequence evaluates a temporal_ordered correlation with the same plan the
// compilers use: keep the first time each step matched per group key, and
// require all steps present, in order, inside the span.
func Sequence(c *sigma.Correlation, steps []*Compiled, spanSeconds int64, events []map[string]any) []SeqMatch {
	type acc struct{ first []time.Time }
	groups := map[string]*acc{}
	for _, ev := range events {
		t, ok := EventTime(ev)
		if !ok {
			continue
		}
		var hit []int
		for i, s := range steps {
			if s.Match(ev).Matched {
				hit = append(hit, i)
			}
		}
		if len(hit) == 0 {
			continue
		}
		var parts []string
		missing := false
		for _, g := range c.GroupBy {
			vs := Values(ev, g)
			if len(vs) == 0 {
				missing = true
				break
			}
			s, _ := vs[0].(string)
			parts = append(parts, s)
		}
		if missing {
			continue
		}
		key := strings.Join(parts, "|")
		a := groups[key]
		if a == nil {
			a = &acc{first: make([]time.Time, len(steps))}
			groups[key] = a
		}
		for _, step := range hit {
			if a.first[step].IsZero() || t.Before(a.first[step]) {
				a.first[step] = t
			}
		}
	}
	var out []SeqMatch
	for k, a := range groups {
		ok := true
		for i, t := range a.first {
			if t.IsZero() || (i > 0 && t.Before(a.first[i-1])) {
				ok = false
				break
			}
		}
		if ok && a.first[len(a.first)-1].Sub(a.first[0]) > time.Duration(spanSeconds)*time.Second {
			ok = false
		}
		if ok {
			m := SeqMatch{Key: k}
			for _, t := range a.first {
				m.First = append(m.First, t.UTC().Format(time.RFC3339))
			}
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
