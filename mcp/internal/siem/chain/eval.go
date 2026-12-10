package chain

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Event is one audit event or runtime event of a mixed corpus.
type Event struct {
	ID        string
	Telemetry string // fields.Audit | fields.Runtime
	Time      time.Time
	// Data is the raw audit event, or the runtime event nested by Falco
	// field name (the shape rules are evaluated on).
	Data map[string]any
	// Kind labels replayed chain events ("chain", "decoy"); "" otherwise.
	Kind string
	// Instance is the replayed chain instance the event belongs to.
	Instance string
}

// Corpus is a mixed corpus with per-rule match caches.
type Corpus struct {
	Events []*Event
	hits   map[string][]int
}

// NewCorpus sorts the events by time and returns a corpus.
func NewCorpus(evs []*Event) *Corpus {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Time.Equal(evs[j].Time) {
			return evs[i].Time.Before(evs[j].Time)
		}
		return evs[i].ID < evs[j].ID
	})
	return &Corpus{Events: evs, hits: map[string][]int{}}
}

// Hits returns the indices of the events a base rule matches (cached by id).
// Rules only see events of their own telemetry.
func (c *Corpus) Hits(id string, r *sigma.Rule, tel string) ([]int, error) {
	if h, ok := c.hits[id]; ok {
		return h, nil
	}
	cr, err := eval.Compile(r)
	if err != nil {
		return nil, err
	}
	h := []int{}
	for i, e := range c.Events {
		if e.Telemetry == tel && cr.Match(e.Data).Matched {
			h = append(h, i)
		}
	}
	c.hits[id] = h
	return h, nil
}

// Entity computes an entity key from an event ("" when a part is missing).
func Entity(e *Event, key string) string {
	switch key {
	case fields.EntityObjectRef:
		if e.Telemetry != fields.Audit {
			return ""
		}
		return fields.EntityValue(str(e.Data, "objectRef", "namespace"), str(e.Data, "objectRef", "name"))
	case fields.EntityToken:
		if e.Telemetry != fields.Audit {
			return ""
		}
		ns := fields.SANamespace(str(e.Data, "user", "username"))
		return fields.EntityValue(ns, podName(e.Data))
	case fields.EntityRuntime:
		if e.Telemetry != fields.Runtime {
			return ""
		}
		return fields.EntityValue(str(e.Data, "k8s", "ns", "name"), str(e.Data, "k8s", "pod", "name"))
	}
	return ""
}

func str(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	s, _ := cur.(string)
	return s
}

func podName(ev map[string]any) string {
	u, _ := ev["user"].(map[string]any)
	ex, _ := u["extra"].(map[string]any)
	switch v := ex[fields.PodNameExtra].(type) {
	case []any:
		if len(v) > 0 {
			s, _ := v[0].(string)
			return s
		}
	case []string:
		if len(v) > 0 {
			return v[0]
		}
	case string:
		return v
	}
	return ""
}

// Evaluate runs a chain rule on a corpus with the compilers' plan: an event
// that matches step i counts for step i under step i's entity key, whatever
// other steps it also matches (an event can belong to several entities); per
// entity keep the first time each step matched; all steps present, in order,
// inside the span.
func Evaluate(r *sigma.Rule, bases map[string]*sigma.Rule, tels map[string]string, span int64, c *Corpus) ([]eval.SeqMatch, error) {
	if !IsChain(r) {
		return nil, fmt.Errorf("%s is not a workload chain", r.ID)
	}
	keys := Keys(r)
	ids := r.Correlation.Rules
	evSteps := map[int][]int{}
	for i, id := range ids {
		b := bases[id]
		if b == nil {
			return nil, fmt.Errorf("chain %s: referenced rule %s is not available", r.ID, id)
		}
		h, err := c.Hits(id, b, tels[id])
		if err != nil {
			return nil, err
		}
		for _, ev := range h {
			evSteps[ev] = append(evSteps[ev], i)
		}
	}
	first := map[string][]time.Time{}
	for ev, steps := range evSteps {
		e := c.Events[ev]
		for _, s := range steps {
			k := Entity(e, keys[s])
			if k == "" {
				continue
			}
			f := first[k]
			if f == nil {
				f = make([]time.Time, len(ids))
				first[k] = f
			}
			if f[s].IsZero() || e.Time.Before(f[s]) {
				f[s] = e.Time
			}
		}
	}
	var out []eval.SeqMatch
	for k, f := range first {
		ok := true
		for i, t := range f {
			if t.IsZero() || (i > 0 && t.Before(f[i-1])) {
				ok = false
				break
			}
		}
		if ok && f[len(f)-1].Sub(f[0]) > time.Duration(span)*time.Second {
			ok = false
		}
		if ok {
			m := eval.SeqMatch{Key: strings.ToLower(k)}
			for _, t := range f {
				m.First = append(m.First, t.UTC().Format(time.RFC3339))
			}
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
