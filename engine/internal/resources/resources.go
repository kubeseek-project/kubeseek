// Package resources observes process memory and CPU capacity, derives the
// worker admission limit and reports the observations at the end of a run.
// It does not claim to enforce OS limits: hard per-process caps are the
// external supervisor's job (Windows Job objects, Linux cgroups).
package resources

import (
	"errors"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

// ProcessCap is the per-process memory cap of the report contract.
const ProcessCap = 2_000_000_000

// GoMemoryLimit is the Go runtime's soft memory limit under ProcessCap: the
// collector runs before the heap reaches it and returns freed pages to the
// OS, instead of letting the heap grow to twice its live size (GOGC). The
// rest of ProcessCap is left to memory the runtime does not count (the
// executable, OS buffers). It is a target, not a cap: a live heap above it
// still grows.
const GoMemoryLimit = ProcessCap / 10 * 8

// GuardBytes is the Go-held memory past which the engine stops the path
// being evaluated as RESOURCE_LIMIT (memory guard) instead of reaching ProcessCap
// and being killed without a report.
const GuardBytes = ProcessCap / 10 * 9

// ApplyMemoryLimit sets GoMemoryLimit unless the GOMEMLIMIT environment
// variable sets a limit; it returns the limit in effect.
func ApplyMemoryLimit() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1)
	}
	debug.SetMemoryLimit(GoMemoryLimit)
	return GoMemoryLimit
}

const slotBytes = 256 << 20

// Observation is one sample.
type Observation struct {
	At             time.Time
	OwnedBytes     uint64 // working set / RSS of this process
	GoHeapBytes    uint64
	CPUCapacity    int
	GoMaxProcs     int
	PhysicalMemory uint64
}

func (o Observation) wire() map[string]any {
	return map[string]any{
		"at": o.At.UTC().Format(time.RFC3339Nano), "owned_bytes": int64(o.OwnedBytes), "go_heap_bytes": int64(o.GoHeapBytes),
		"cpu_capacity": o.CPUCapacity, "gomaxprocs": o.GoMaxProcs, "physical_memory_bytes": int64(o.PhysicalMemory),
	}
}

// Decision is the admission decision derived from an observation.
type Decision struct {
	CPUSlots    int
	MemorySlots int
	Workers     int
}

func (d Decision) wire() map[string]any {
	return map[string]any{"cpu_slots": d.CPUSlots, "memory_slots": d.MemorySlots, "workers": d.Workers}
}

// Controller samples resources periodically.
type Controller struct {
	mu       sync.Mutex
	interval time.Duration
	explicit int
	first    Observation
	last     Observation
	firstDec Decision
	lastDec  Decision
	changes  []any
	samples  int
	failures int
	peak     uint64
	stop     chan struct{}
	done     chan struct{}
}

// ErrAdmission is returned when no work slot can be admitted.
var ErrAdmission = errors.New("resource_admission_unavailable")

// Start observes once (failing when admission is impossible) and then
// samples every interval until Stop.
func Start(workers int, interval time.Duration) (*Controller, error) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	c := &Controller{interval: interval, explicit: workers, stop: make(chan struct{}), done: make(chan struct{})}
	o, err := observe()
	if err != nil {
		return nil, ErrAdmission
	}
	d := decide(o, workers)
	if d.Workers <= 0 {
		return nil, ErrAdmission
	}
	c.first, c.last, c.firstDec, c.lastDec = o, o, d, d
	c.samples = 1
	c.peak = o.OwnedBytes
	go c.loop()
	return c, nil
}

func (c *Controller) loop() {
	defer close(c.done)
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			c.sample()
			return
		case <-t.C:
			c.sample()
		}
	}
}

func (c *Controller) sample() {
	o, err := observe()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.failures++
		return
	}
	c.samples++
	c.last = o
	if o.OwnedBytes > c.peak {
		c.peak = o.OwnedBytes
	}
	d := decide(o, c.explicit)
	if d != c.lastDec {
		if len(c.changes) < 64 {
			c.changes = append(c.changes, map[string]any{"at": o.At.UTC().Format(time.RFC3339Nano), "decision": d.wire()})
		}
		c.lastDec = d
	}
}

// Workers returns the current admission limit.
func (c *Controller) Workers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastDec.Workers
}

// Stop ends sampling and returns the resource_control event.
func (c *Controller) Stop() map[string]any {
	close(c.stop)
	<-c.done
	c.mu.Lock()
	defer c.mu.Unlock()
	changes := c.changes
	if changes == nil {
		changes = []any{}
	}
	return map[string]any{
		"phase": "resource_control", "policy": "observe_and_admit_v1",
		"hard_limit_enforcement": "EXTERNAL_SUPERVISOR",
		"samples":                c.samples, "observation_failures": c.failures,
		"first": c.firstDec.wire(), "last": c.lastDec.wire(),
		"first_observation": c.first.wire(), "last_observation": c.last.wire(),
		"decision_changes": changes, "omitted_decision_changes": 0, "limit_changes": len(changes),
		"final_controller":                map[string]any{"process_cap_bytes": ProcessCap, "workers": c.lastDec.Workers},
		"helper_processes":                map[string]any{"started": 0, "reclaimed": 0, "running": 0},
		"peak_sampled_owned_memory_bytes": int64(c.peak),
	}
}

func decide(o Observation, explicit int) Decision {
	cpu := o.CPUCapacity
	if o.GoMaxProcs < cpu {
		cpu = o.GoMaxProcs
	}
	if cpu < 1 {
		cpu = 1
	}
	if explicit > 0 && explicit < cpu {
		cpu = explicit
	}
	// group budget: 4/5 of physical memory, keep 10% (min 64 MiB) reserve
	budget := float64(o.PhysicalMemory) * 0.8
	free := budget - float64(o.OwnedBytes)
	reserve := math.Max(free*0.10, 64<<20)
	free -= reserve
	slot := float64(slotBytes)
	if ProcessCap < slot {
		slot = ProcessCap
	}
	mem := int(free / slot)
	if o.PhysicalMemory == 0 {
		mem = cpu // capacity unknown to the OS probe: do not invent a limit
	}
	w := cpu
	if mem < w {
		w = mem
	}
	return Decision{CPUSlots: cpu, MemorySlots: mem, Workers: w}
}

func observe() (Observation, error) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	owned, phys, err := processMemory()
	if err != nil {
		return Observation{}, err
	}
	return Observation{
		At: time.Now(), OwnedBytes: owned, GoHeapBytes: ms.HeapAlloc,
		CPUCapacity: runtime.NumCPU(), GoMaxProcs: runtime.GOMAXPROCS(0), PhysicalMemory: phys,
	}, nil
}
