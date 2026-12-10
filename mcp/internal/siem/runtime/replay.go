package runtime

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Base is the start of the synthetic runtime days (same as the audit replay).
var Base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Event is one labelled runtime event. Fields are flat Falco field names.
type Event struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	RuleKey  string         `json:"rule_key,omitempty"`
	Variant  string         `json:"variant,omitempty"`
	Template string         `json:"template,omitempty"`
	Day      int            `json:"day"`
	Time     string         `json:"timestamp"`
	Fields   map[string]any `json:"fields"`
	nested   map[string]any
}

// IsAttack reports whether the event comes from an attack variant.
func (e *Event) IsAttack() bool { return e.Kind == KindPrimary || e.Kind == KindVariant }

// Nested returns the event nested by dotted field names, the shape the
// evaluator and Elasticsearch read.
func (e *Event) Nested() map[string]any {
	if e.nested != nil {
		return e.nested
	}
	out := map[string]any{}
	defer func() { e.nested = out }()
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cur := out
		parts := strings.Split(k, ".")
		for _, p := range parts[:len(parts)-1] {
			next, ok := cur[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[p] = next
			}
			cur = next
		}
		cur[parts[len(parts)-1]] = e.Fields[k]
	}
	return out
}

// attackContext is the compromised workload every attack variant runs in.
var attackContext = map[string]any{
	"container.id":               "3f9c1a7be2d4",
	"container.image.repository": "registry.example/shop/checkout",
	"k8s.ns.name":                "shop",
	"k8s.pod.name":               "checkout-6c9f7d8b5-x2kq4",
	"user.name":                  "app",
	"user.uid":                   int64(1000),
}

// AttackEvents synthesizes the attack variants of the given rule keys.
func AttackEvents(c *Catalog, keys []string) []Event {
	var out []Event
	for ki, k := range keys {
		e := c.Actions[k]
		if e == nil {
			continue
		}
		for vi, v := range e.Attack {
			ev := Event{ID: fmt.Sprintf("rt-attack-%s-%d", k, vi), Kind: v.Kind, RuleKey: k, Variant: v.Name,
				Time: Base.Add(time.Duration(2+ki)*time.Hour + time.Duration(vi)*time.Minute).Format(time.RFC3339), Fields: map[string]any{}}
			for f, val := range attackContext {
				ev.Fields[f] = val
			}
			for f, val := range v.Fields {
				ev.Fields[f] = val
			}
			out = append(out, ev)
		}
	}
	return out
}

// BenignEvents synthesizes one day of benign runtime activity. Day changes
// the timing and rotation, so day 0 can tune and day 1 can measure.
func BenignEvents(c *Catalog, day int) []Event {
	var out []Event
	for ti, t := range c.Benign {
		step := 86400.0 / float64(t.PerDay)
		for i := 0; i < t.PerDay; i++ {
			sec := float64(i)*step + float64((i*7919+ti*104729+day*31)%int(step+1))
			ev := Event{ID: fmt.Sprintf("rt-benign-d%d-%d-%d", day, ti, i), Kind: t.Kind, Template: t.Name, Day: day,
				Time: Base.Add(time.Duration(day)*24*time.Hour + time.Duration(sec*float64(time.Second))).Format(time.RFC3339), Fields: map[string]any{}}
			// The workload context of benign events: one container per
			// image (rotating with the image list when there is one).
			idx := i + day
			for f, vals := range t.Fields {
				ev.Fields[f] = vals[idx%len(vals)]
			}
			img, _ := ev.Fields["container.image.repository"].(string)
			if _, ok := ev.Fields["container.id"]; !ok {
				ev.Fields["container.id"] = fmt.Sprintf("%012x", hash(img)%0xffffffffffff)
			}
			if _, ok := ev.Fields["k8s.pod.name"]; !ok {
				ev.Fields["k8s.pod.name"] = podName(img)
			}
			if _, ok := ev.Fields["k8s.ns.name"]; !ok {
				ev.Fields["k8s.ns.name"] = nsOf(img)
			}
			out = append(out, ev)
		}
	}
	return out
}

func hash(s string) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func podName(img string) string {
	p := img[strings.LastIndex(img, "/")+1:]
	return fmt.Sprintf("%s-%x", p, hash(img)%0xfffff)
}

func nsOf(img string) string {
	switch {
	case strings.Contains(img, "/shop/"):
		return "shop"
	case strings.Contains(img, "/data/"):
		return "data"
	case strings.Contains(img, "netshoot"), strings.Contains(img, "busybox"):
		return "default"
	}
	return "platform"
}

// RuleScore measures one runtime rule.
type RuleScore struct {
	AttackEvents     int      `json:"attack_events"`
	Detected         int      `json:"attack_events_detected"`
	Recall           float64  `json:"recall"`
	Missed           []string `json:"missed_variants,omitempty"`
	NoisePerDay      float64  `json:"fp_noise_per_day"`
	LookalikesPerDay float64  `json:"lookalikes_per_day"`
	CrossHits        int      `json:"cross_hits"`
	Grade            string   `json:"grade"`
	NoisySources     []string `json:"noisy_sources,omitempty"`
}

// Suggestion is one tuning filter: a process in one image.
type Suggestion struct {
	Image   string `json:"container.image.repository"`
	Proc    string `json:"proc.name"`
	Removes int    `json:"removes_per_day"`
}

func compiled(r *Rule) (*eval.Compiled, error) { return eval.Compile(r.Sigma) }

// Score evaluates a rule on its attack variants and one benign day.
func Score(r *Rule, attack, benign []Event) (*RuleScore, error) {
	c, err := compiled(r)
	if err != nil {
		return nil, err
	}
	s := &RuleScore{}
	for i := range attack {
		ev := &attack[i]
		hit := c.Match(ev.Nested()).Matched
		if ev.RuleKey != r.Key {
			if hit {
				s.CrossHits++
			}
			continue
		}
		s.AttackEvents++
		if hit {
			s.Detected++
		} else {
			s.Missed = append(s.Missed, ev.Variant)
		}
	}
	if s.AttackEvents > 0 {
		s.Recall = float64(s.Detected) / float64(s.AttackEvents)
	}
	src := map[string]int{}
	for i := range benign {
		ev := &benign[i]
		if !c.Match(ev.Nested()).Matched {
			continue
		}
		if ev.Kind == KindLookalike {
			s.LookalikesPerDay++
		} else {
			s.NoisePerDay++
			src[fmt.Sprintf("%v in %v", ev.Fields["proc.name"], ev.Fields["container.image.repository"])]++
		}
	}
	for k, n := range src {
		s.NoisySources = append(s.NoisySources, fmt.Sprintf("%s (%d/day)", k, n))
	}
	sort.Strings(s.NoisySources)
	s.Grade = grade(s.Recall, s.NoisePerDay+s.LookalikesPerDay, s.Detected)
	return s, nil
}

// grade uses the audit replay's scale (A: recall >= 0.9 and <= 5 alerts/day).
func grade(recall, perDay float64, detected int) string {
	switch {
	case recall >= 0.9 && perDay <= 5:
		return "A"
	case recall >= 0.75 && perDay <= 25:
		return "B"
	case recall >= 0.5:
		return "C"
	case detected > 0:
		return "D"
	}
	return "F"
}

// Suggest proposes at most max (image, process) filters from one tuning day.
// A pair is never proposed when any attack variant or lookalike event of any
// day has it: tuning removes unrelated noise, not the technique.
func Suggest(r *Rule, attack, tune, lookalikes []Event, max int) ([]Suggestion, error) {
	c, err := compiled(r)
	if err != nil {
		return nil, err
	}
	pair := func(e *Event) (string, string) {
		img, _ := e.Fields["container.image.repository"].(string)
		p, _ := e.Fields["proc.name"].(string)
		return img, p
	}
	protected := map[[2]string]bool{}
	for _, set := range [][]Event{attack, lookalikes} {
		for i := range set {
			im, p := pair(&set[i])
			protected[[2]string{im, p}] = true
		}
	}
	count := map[[2]string]int{}
	for i := range tune {
		ev := &tune[i]
		if ev.Kind != KindNoise || !c.Match(ev.Nested()).Matched {
			continue
		}
		im, p := pair(ev)
		if im == "" || p == "" || protected[[2]string{im, p}] {
			continue
		}
		count[[2]string{im, p}]++
	}
	var out []Suggestion
	for k, n := range count {
		out = append(out, Suggestion{Image: k[0], Proc: k[1], Removes: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Removes != out[j].Removes {
			return out[i].Removes > out[j].Removes
		}
		return out[i].Image+out[i].Proc < out[j].Image+out[j].Proc
	})
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Apply adds the suggestions as filter items to the rule's Sigma.
func Apply(r *Rule, sg []Suggestion) {
	if len(sg) == 0 {
		return
	}
	for i, s := range sg {
		r.Sigma.Detection.Items = append(r.Sigma.Detection.Items, sigma.Item{
			Name: fmt.Sprintf("filter_tune_%d", i+1),
			Matches: []sigma.FieldMatch{
				{Field: "container.image.repository", Values: []sigma.Value{sigma.S(s.Image)}},
				{Field: "proc.name", Values: []sigma.Value{sigma.S(s.Proc)}},
			},
		})
	}
	r.Sigma.Detection.Condition = "(" + r.Sigma.Detection.Condition + ") and not 1 of filter_tune_*"
	r.Tuning = sg
}

// ChainFields returns the flat Falco fields of a rule key's attack variant
// (index vi, falling back to the primary) as seen inside one workload: the
// variant's fields over the attack context, with the given namespace, pod
// and a container id derived from the pod.
func (c *Catalog) ChainFields(key string, vi int, ns, pod string) (map[string]any, string, bool) {
	e := c.Actions[key]
	if e == nil || len(e.Attack) == 0 {
		return nil, "", false
	}
	if vi < 0 || vi >= len(e.Attack) {
		vi = 0
	}
	v := e.Attack[vi]
	out := map[string]any{}
	for f, val := range attackContext {
		out[f] = val
	}
	for f, val := range v.Fields {
		out[f] = val
	}
	out["k8s.ns.name"], out["k8s.pod.name"] = ns, pod
	out["container.id"] = fmt.Sprintf("%012x", hash(ns+"/"+pod)%0xffffffffffff)
	return out, v.Name, true
}

// NestFields nests flat Falco fields by their dotted names.
func NestFields(f map[string]any) map[string]any {
	e := Event{Fields: f}
	return e.Nested()
}
