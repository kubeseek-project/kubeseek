package engine

import (
	"crypto/sha256"
	"reflect"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Refutation cover.
//
// A candidate that is F because one check is F, reached from the candidate
// root through ALL aggregates only, is F for every assignment that gives the
// check the same arguments: an ALL with a false operand is false whatever
// its other operands are, and an operation is a function of its arguments
// within one path evaluation. The check's arguments are a function of the
// choice values recorded as its reads (bindings, entry inputs, earlier step
// outputs and the provenance of the states it reads). So a queued
// candidate whose choices already hold the same value for every read key
// is refuted too, and so is every candidate it would spawn: spawned
// candidates keep the queued prefix of choices.

type coverPattern map[string]string // choice key -> value digest

// digestEntry keeps the digested value alive so its address is never
// reused for another value while the cache exists.
type digestEntry struct {
	ref any
	d   string
}

// digestOf returns the canonical digest of a choice value. Maps and lists
// (rows produced by sources, never mutated afterwards) are cached by
// identity for the path evaluation.
func (e *pathEval) digestOf(v any) string {
	var p uintptr
	switch x := v.(type) {
	case map[string]any:
		if x != nil {
			p = reflect.ValueOf(x).Pointer()
		}
	case []any:
		if len(x) > 0 {
			p = reflect.ValueOf(x).Pointer()
		}
	}
	if p != 0 {
		if de, ok := e.digests[p]; ok {
			return de.d
		}
	}
	d := wire.MustDigest(toWire(v))
	if p != 0 {
		if e.digests == nil {
			e.digests = map[uintptr]digestEntry{}
		}
		e.digests[p] = digestEntry{ref: v, d: d}
	}
	return d
}

// coverSet indexes patterns by their key set: a candidate is covered when,
// for some key set, the digest of its values for those keys is recorded.
type coverSet struct {
	sets  map[string]*keySet // joined sorted keys -> set
	order []string           // key sets in insertion order
}

type keySet struct {
	keys   []string
	values map[[32]byte]bool // digest of the joined value digests
}

// valuesKey is the digest of the value digests of one key set, in key
// order: a fixed 32 bytes per recorded pattern however many keys it reads
// (the joined digests themselves grow with the number of keys read and can
// take hundreds of MB of the live heap in a large search).
func valuesKey(vals []string) [32]byte {
	return sha256.Sum256([]byte(strings.Join(vals, "\x00")))
}

// add records the refuting pattern of an F candidate, when one exists.
func (cs *coverSet) add(c *candidateRun, res *evaluate.Result) {
	r := decidingCheck(res, c.checkReads)
	if r == nil {
		return
	}
	reads := c.checkReads[r]
	if len(reads) == 0 {
		return // a refutation independent of all choices: the gates cover it
	}
	cs.addPattern(coverPattern(reads))
}

func (cs *coverSet) addPattern(p coverPattern) {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	id := strings.Join(keys, "\x00")
	if cs.sets == nil {
		cs.sets = map[string]*keySet{}
	}
	ks, ok := cs.sets[id]
	if !ok {
		ks = &keySet{keys: keys, values: map[[32]byte]bool{}}
		cs.sets[id] = ks
		cs.order = append(cs.order, id)
	}
	vals := make([]string, len(keys))
	for i, k := range keys {
		vals[i] = p[k]
	}
	ks.values[valuesKey(vals)] = true
}

// decidingCheck walks from the candidate root through false ALL aggregates
// to a false check result with recorded reads.
func decidingCheck(r *evaluate.Result, reads map[*evaluate.Result]map[string]string) *evaluate.Result {
	if r == nil || r.Value != evaluate.False {
		return nil
	}
	if _, ok := reads[r]; ok {
		return r
	}
	if !strings.HasPrefix(r.Reason, "decisive_all") {
		return nil
	}
	for _, op := range r.Operands {
		if op.Value == evaluate.False {
			if d := decidingCheck(op, reads); d != nil {
				return d
			}
		}
	}
	return nil
}

// addNonT records, for a T-only search, the reads of a check that
// makes the candidate not T: any operand of an ALL that is not T makes the
// ALL not T, so every assignment agreeing on that check's reads is not a
// witness either. The pattern is valid for the T-only search only.
func (cs *coverSet) addNonT(c *candidateRun, res *evaluate.Result) {
	r := decidingNonT(res, c.checkReads)
	if r == nil {
		return
	}
	if reads := c.checkReads[r]; len(reads) > 0 {
		cs.addPattern(coverPattern(reads))
	}
}

func decidingNonT(r *evaluate.Result, reads map[*evaluate.Result]map[string]string) *evaluate.Result {
	if r == nil || r.Value == evaluate.True {
		return nil
	}
	if _, ok := reads[r]; ok {
		return r
	}
	if !strings.HasPrefix(r.Reason, "decisive_all") && !strings.HasPrefix(r.Reason, "incomplete_all") {
		return nil // not an ALL (ANY, NOT, a check without reads)
	}
	for i := len(r.Operands) - 1; i >= 0; i-- {
		if op := r.Operands[i]; op.Value != evaluate.True {
			if d := decidingNonT(op, reads); d != nil {
				return d
			}
		}
	}
	return nil
}

func (cs *coverSet) covered(choices map[string]any, digestOf func(any) string) bool {
	if len(cs.order) == 0 || len(choices) == 0 {
		return false
	}
	digests := map[string]string{}
	value := func(k string) (string, bool) {
		if d, ok := digests[k]; ok {
			return d, true
		}
		var v any
		var ok bool
		if name, isEntry := strings.CutPrefix(k, "entry/"); isEntry {
			if m, isMap := choices["entry"].(map[string]any); isMap {
				v, ok = m[name]
			}
		} else {
			v, ok = choices[k]
		}
		if !ok {
			return "", false
		}
		d := digestOf(v)
		digests[k] = d
		return d, true
	}
	for _, id := range cs.order {
		ks := cs.sets[id]
		vals := make([]string, len(ks.keys))
		complete := true
		for i, k := range ks.keys {
			d, ok := value(k)
			if !ok {
				complete = false
				break
			}
			vals[i] = d
		}
		if complete && ks.values[valuesKey(vals)] {
			return true
		}
	}
	return false
}
