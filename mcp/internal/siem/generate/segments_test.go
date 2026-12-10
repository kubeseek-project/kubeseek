package generate

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
)

func sig(step, action, resource string) *ir.Signal {
	return &ir.Signal{SignalID: "sig-" + step, StepID: step, Action: action,
		Selection: map[string][]any{"verb": {"create"}, "objectRef.resource": {resource}, "user.username": {"system:anonymous"}}}
}

func TestSegmentsMergeIdenticalSteps(t *testing.T) {
	x := &ir.IR{StepOrder: []string{"s1", "s2", "s3"}}
	never := func(string) bool { return false }

	// s1 and s2 match the same events: no sequence is left.
	segs, notes := Segments(x, []*ir.Signal{sig("s1", "use_anonymous_api_create_cronjob", "cronjobs"), sig("s2", "create_cronjob_from_anonymous", "cronjobs")}, never)
	if len(segs) != 0 {
		t.Fatalf("identical steps must not form a sequence: %v", segs)
	}
	if !strings.Contains(strings.Join(notes, "\\n"), "same audit signature") {
		t.Fatalf("missing merge note: %v", notes)
	}

	// s1 = s2 != s3: one sequence of two distinct steps.
	segs, _ = Segments(x, []*ir.Signal{sig("s1", "a", "cronjobs"), sig("s2", "b", "cronjobs"), sig("s3", "c", "secrets")}, never)
	if len(segs) != 1 || len(segs[0]) != 2 || segs[0][0].StepID != "s1" || segs[0][1].StepID != "s3" {
		t.Fatalf("want [s1 s3], got %v", segs)
	}

	// A, B, A stays: the repeat after B is ordering evidence.
	segs, _ = Segments(x, []*ir.Signal{sig("s1", "a", "cronjobs"), sig("s2", "b", "secrets"), sig("s3", "c", "cronjobs")}, never)
	if len(segs) != 1 || len(segs[0]) != 3 {
		t.Fatalf("non-adjacent repeat must stay: %v", segs)
	}
}
