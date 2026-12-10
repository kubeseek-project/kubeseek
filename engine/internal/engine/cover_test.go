package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func TestCoverMatching(t *testing.T) {
	d := func(v any) string { return wire.MustDigest(toWire(v)) }
	var cs coverSet
	cs.addPattern(coverPattern{"s01.proposal": d("p1"), "entry/operator": d("sa-a")})
	base := map[string]any{"entry": map[string]any{"operator": "sa-a", "source": "x"}, "s01.proposal": "p1"}
	if !cs.covered(base, d) {
		t.Fatal("same reads must be covered")
	}
	other := map[string]any{"entry": map[string]any{"operator": "sa-b"}, "s01.proposal": "p1"}
	if cs.covered(other, d) {
		t.Fatal("a different entry operator must not be covered")
	}
	lacking := map[string]any{"entry": map[string]any{"operator": "sa-a"}}
	if cs.covered(lacking, d) {
		t.Fatal("a candidate that has not bound a read key yet must not be covered")
	}
	extra := map[string]any{"entry": map[string]any{"operator": "sa-a"}, "s01.proposal": "p1", "path.file": "f9"}
	if !cs.covered(extra, d) {
		t.Fatal("choices outside the reads do not matter")
	}
}

// A recorded pattern keeps a fixed-size digest of its values whatever the
// number of keys it reads (not the joined value digests, 64 bytes per key);
// matching is exact, also for values that differ in one key only.
func TestCoverPatternValuesAreDigests(t *testing.T) {
	d := func(v any) string { return wire.MustDigest(toWire(v)) }
	var cs coverSet
	p := coverPattern{}
	choices := map[string]any{}
	for i := 0; i < 40; i++ {
		k := "s02.k" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		p[k] = d(i)
		choices[k] = i
	}
	cs.addPattern(p)
	if len(cs.sets) != 1 {
		t.Fatalf("one key set: %d", len(cs.sets))
	}
	for _, ks := range cs.sets {
		for v := range ks.values {
			if len(v) != 32 {
				t.Fatalf("value key of %d bytes", len(v))
			}
		}
	}
	if !cs.covered(choices, d) {
		t.Fatal("the same values must be covered")
	}
	for k := range choices {
		changed := map[string]any{}
		for x, v := range choices {
			changed[x] = v
		}
		changed[k] = -1
		if cs.covered(changed, d) {
			t.Fatalf("a value differing in %s must not be covered", k)
		}
	}
}

func TestDecidingCheckFollowsOnlyAll(t *testing.T) {
	leaf := evaluate.Decided(false, "denied", nil)
	reads := map[*evaluate.Result]map[string]string{leaf: {"k": "v"}}
	all := evaluate.All([]evaluate.Lazy{evaluate.Of(evaluate.Decided(true, "ok", nil)), evaluate.Of(leaf)})
	if decidingCheck(all, reads) != leaf {
		t.Fatal("a false ALL must lead to its false check")
	}
	// a false ANY is false only because all operands are: no single check
	// refutes it
	other := evaluate.Decided(false, "denied2", nil)
	reads[other] = map[string]string{"k2": "v2"}
	anyR := evaluate.Any([]evaluate.Lazy{evaluate.Of(leaf), evaluate.Of(other)})
	if decidingCheck(anyR, reads) != nil {
		t.Fatal("a false ANY must not yield a single refuting check")
	}
}
