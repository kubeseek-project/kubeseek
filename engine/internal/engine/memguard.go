package engine

import (
	"context"
	"errors"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Memory guard.
//
// The process may run under a hard memory cap enforced from outside (a
// process over the cap is killed and leaves no report). The guard watches
// the memory the Go runtime holds from the OS; when it passes the guard
// limit, the path being evaluated is canceled with ErrMemoryLimit: its
// models end U (RESOURCE_LIMIT, memory_limit_reached), its states are
// dropped and the run goes on with the next path. A path that would start
// over the limit even after a collection is not evaluated (the same result).

// ErrMemoryLimit is the cancel cause of a path stopped by the memory guard.
var ErrMemoryLimit = errors.New("memory_limit_reached")

type memGuard struct {
	limit uint64
	mu    sync.Mutex
	// cancel is the path a sequential run evaluates; onTrip is how a
	// parallel run (parallel.go) chooses which of its jobs a trip stops.
	cancel context.CancelCauseFunc
	onTrip func()
	stop   chan struct{}
	hits   int
}

// ErrMemoryPressure is the cancel cause of a parallel job stopped to make
// room for an earlier one; it is evaluated again later (parallel.go).
var ErrMemoryPressure = errors.New("memory_pressure")

var memSamples = []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}

// goMemoryHeld is the memory the Go runtime has mapped and not returned to
// the OS (what the process cap sees of it).
func goMemoryHeld() uint64 {
	s := make([]metrics.Sample, len(memSamples))
	copy(s, memSamples)
	metrics.Read(s)
	total, released := s[0].Value.Uint64(), s[1].Value.Uint64()
	if released > total {
		return 0
	}
	return total - released
}

func startMemGuard(limit int64) *memGuard {
	if limit <= 0 {
		return nil
	}
	g := &memGuard{limit: uint64(limit), stop: make(chan struct{})}
	go func() {
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-g.stop:
				return
			case <-t.C:
				if goMemoryHeld() > g.limit {
					g.trip()
				}
			}
		}
	}()
	return g
}

func (g *memGuard) trip() {
	g.mu.Lock()
	c, h := g.cancel, g.onTrip
	g.cancel = nil
	if c != nil {
		g.hits++
	}
	g.mu.Unlock()
	if c != nil {
		c(ErrMemoryLimit)
	}
	if h != nil {
		h()
	}
}

// setOnTrip installs the parallel run's trip handler (nil removes it).
func (g *memGuard) setOnTrip(f func()) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.onTrip = f
	g.mu.Unlock()
}

// held is the Go-held memory the guard compares with its limit.
func (g *memGuard) held() uint64 { return goMemoryHeld() }

// jobStop names why a parallel job's context ended: the guard stopped it
// as the earliest job (evaluated again alone) or to make room (evaluated
// again later); nil otherwise.
func jobStop(ctx context.Context) error {
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, ErrMemoryLimit):
		return errJobLimited
	case errors.Is(cause, ErrMemoryPressure):
		return errJobPressure
	}
	return nil
}

// watch makes cancel the one the guard calls (nil: no path running).
func (g *memGuard) watch(cancel context.CancelCauseFunc) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.cancel = cancel
	g.mu.Unlock()
}

// over reports whether the held memory is past the limit after a
// collection that returns freed memory to the OS.
func (g *memGuard) over() bool {
	if g == nil || goMemoryHeld() <= g.limit {
		return false
	}
	debug.FreeOSMemory()
	return goMemoryHeld() > g.limit
}

// release returns the memory of a stopped path to the OS.
func (g *memGuard) release() {
	runtime.GC()
	debug.FreeOSMemory()
}

func (g *memGuard) close() {
	if g != nil {
		close(g.stop)
	}
}

// memoryLimited reports whether ctx was canceled by the memory guard.
func memoryLimited(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), ErrMemoryLimit)
}

// limitReason names why an evaluation was canceled.
func limitReason(ctx context.Context) string {
	if memoryLimited(ctx) {
		return ErrMemoryLimit.Error()
	}
	return "run_time_limit_reached"
}

// memoryLimitedRun is the run of a path not evaluated because the memory
// was over the limit.
func memoryLimitedRun(m ModelProfile) *ModelRun {
	return &ModelRun{Profile: m, Canceled: true, MemoryLimited: true,
		Result: evaluate.Unresolved(evaluate.StatusResourceLimit, ErrMemoryLimit.Error(), nil)}
}
