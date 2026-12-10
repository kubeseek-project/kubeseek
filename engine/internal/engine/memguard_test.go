package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Over the guard limit, a path is not evaluated: it ends U
// (RESOURCE_LIMIT, memory_limit_reached) and the run goes on to the end.
func TestMemoryGuardSkipsPath(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-910": objTrue, "CUSTOM-911": objFalse})
	models := []ModelProfile{{ID: "general-v1", Kind: "GENERAL"}, {ID: "vulnerable-v1", Kind: "VULNERABLE"}}
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, MaxCandidates: 4, Started: time.Now(), MemoryGuard: 1})
	if err != nil {
		t.Fatalf("a memory-limited path must not end the run: %v", err)
	}
	paths := byID(r)
	if len(paths) != 2 {
		t.Fatalf("every path is reported, got %d", len(paths))
	}
	for id, p := range paths {
		if p.Result.Value != evaluate.Unknown || p.Result.Status != evaluate.StatusResourceLimit {
			t.Fatalf("%s: want U (RESOURCE_LIMIT), got %s %s", id, p.Result.Value.Letter(), p.Result.Status)
		}
		for _, m := range p.Models {
			if !m.MemoryLimited || m.Result.Reason != ErrMemoryLimit.Error() {
				t.Fatalf("%s %s: want memory_limit_reached, got %s", id, m.Profile.ID, m.Result.Reason)
			}
		}
	}
}

// A path canceled by the guard is U (RESOURCE_LIMIT) for a memory reason;
// a run time limit keeps its own reason.
func TestMemoryGuardCancelReason(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-911": objFalse})
	_ = sel
	def := cat.ByRef["user:CUSTOM-911:user"]
	decl, _ := def.Path("p001")
	for _, c := range []struct {
		cause  error
		reason string
		memory bool
	}{{ErrMemoryLimit, "memory_limit_reached", true}, {context.DeadlineExceeded, "run_time_limit_reached", false}} {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(c.cause)
		pe := &pathEval{ctx: ctx, oc: oc, def: def, path: decl, model: ModelProfile{ID: "general-v1", Kind: "GENERAL"},
			opt: Options{MaxCandidates: 4}, share: newShareCache(), selected: []string{"p001"}}
		mr := pe.evaluate()
		if mr.Result.Value != evaluate.Unknown || mr.Result.Status != evaluate.StatusResourceLimit {
			t.Fatalf("%v: a canceled search never proves F: got %s %s", c.cause, mr.Result.Value.Letter(), mr.Result.Status)
		}
		if mr.MemoryLimited != c.memory || !hasReason(mr.Result, c.reason) {
			t.Fatalf("%v: want reason %s (memory=%v), got memory=%v %+v", c.cause, c.reason, c.memory, mr.MemoryLimited, mr.Result)
		}
		if !errors.Is(context.Cause(ctx), c.cause) {
			t.Fatal("cause lost")
		}
	}
}

func hasReason(r *evaluate.Result, reason string) bool {
	if r == nil {
		return false
	}
	if r.Reason == reason {
		return true
	}
	for _, op := range r.Operands {
		if hasReason(op, reason) {
			return true
		}
	}
	return false
}
