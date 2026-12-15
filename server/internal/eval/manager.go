// Package eval runs evaluations: it seals the input, starts the runner,
// takes the runner's events and result, and decides when to evaluate on
// its own after the cluster changed.
package eval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/server/internal/launch"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// Errors the API maps to HTTP statuses.
var (
	ErrBusy     = errors.New("an evaluation is already running")
	ErrFinished = errors.New("the evaluation has finished")
	ErrRunning  = errors.New("the evaluation is still running")
	ErrNoInput  = errors.New("no such input")
)

// InvalidResult is an uploaded result the server refuses.
type InvalidResult struct{ Msg string }

func (e *InvalidResult) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &InvalidResult{Msg: fmt.Sprintf(format, a...)} }

// Settings are the values a user changes from the dashboard.
type Settings struct {
	Auto               bool `json:"auto"`
	QuietPeriodSeconds int  `json:"quiet_period_seconds"`
	MinIntervalSeconds int  `json:"min_interval_seconds"`
}

// DefaultSettings: 60 seconds of quiet, at most one evaluation per 15
// minutes; both can be changed in the settings.
var DefaultSettings = Settings{Auto: true, QuietPeriodSeconds: 60, MinIntervalSeconds: 900}

func (s Settings) Valid() error {
	if s.QuietPeriodSeconds < 0 || s.QuietPeriodSeconds > 86400 {
		return errors.New("quiet_period_seconds must be between 0 and 86400")
	}
	if s.MinIntervalSeconds < 0 || s.MinIntervalSeconds > 7*86400 {
		return errors.New("min_interval_seconds must be between 0 and 604800")
	}
	return nil
}

const settingsKey = "evaluation"

// Limits bound an uploaded result.
type Limits struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
}

// DefaultLimits leave room for the reports of large clusters.
var DefaultLimits = Limits{MaxFileBytes: 1 << 30, MaxTotalBytes: 2 << 30}

// Config builds a Manager.
type Config struct {
	Store     *store.Store
	Source    source.Source
	Launcher  launch.Launcher
	ServerURL string        // base URL runners call back
	Timeout   time.Duration // whole evaluation; 0 for none
	Limits    Limits
	Now       func() time.Time
	Log       *log.Logger
}

// Manager owns the evaluations of one server. At most one runs at a time:
// an evaluation may use most of a node's memory.
type Manager struct {
	st       *store.Store
	src      source.Source
	launcher launch.Launcher
	url      string
	timeout  time.Duration
	limits   Limits
	now      func() time.Time
	log      *log.Logger

	mu       sync.Mutex
	current  *run // the unfinished evaluation, or nil
	settings Settings
	sched    scheduler
	closed   bool
	wg       sync.WaitGroup
}

type run struct {
	id      string
	cancel  context.CancelFunc
	lastErr string
	// progress is the engine's last path count the runner sent; kept in memory only
	progress *store.Progress
	done     bool // the result was accepted
	cancelR  bool // canceled by a user
}

// New makes a Manager. Evaluations left unfinished by an earlier server
// process are marked failed: their runners belonged to that process.
func New(c Config) (*Manager, error) {
	m := &Manager{st: c.Store, src: c.Source, launcher: c.Launcher, url: c.ServerURL, timeout: c.Timeout,
		limits: c.Limits, now: c.Now, log: c.Log, settings: DefaultSettings}
	if m.now == nil {
		m.now = time.Now
	}
	if m.log == nil {
		m.log = log.New(io.Discard, "", 0)
	}
	if m.limits.MaxFileBytes <= 0 {
		m.limits = DefaultLimits
	}
	if _, err := m.st.Setting(settingsKey, &m.settings); err != nil {
		return nil, err
	}
	left, err := m.st.Unfinished()
	if err != nil {
		return nil, err
	}
	for _, e := range left {
		t := m.now()
		e.State, e.FinishedAt, e.Error, e.TokenSHA256 = store.Failed, &t, "the server restarted during the evaluation", ""
		if err := m.st.Update(e); err != nil {
			return nil, err
		}
	}
	m.fillFailObjects()
	m.fillPathsBySeverity()
	m.sched.m = m
	return m, nil
}

// Close stops the running evaluation and the scheduler and waits.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.sched.stop()
	if m.current != nil {
		m.current.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// Settings returns the current settings.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings
}

// SetSettings stores new settings and re-plans the next automatic
// evaluation.
func (m *Manager) SetSettings(s Settings) error {
	if err := s.Valid(); err != nil {
		return err
	}
	if err := m.st.SetSetting(settingsKey, s); err != nil {
		return err
	}
	m.mu.Lock()
	m.settings = s
	m.sched.replan()
	m.mu.Unlock()
	return nil
}

// Busy returns the id of the unfinished evaluation, or "".
func (m *Manager) Busy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return ""
	}
	return m.current.id
}

func newID(t time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

func newToken() (token, sum string) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	token = hex.EncodeToString(b[:])
	h := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(h[:])
}

// Start begins an evaluation. It returns ErrBusy while another one is
// unfinished.
func (m *Manager) Start(trigger string) (*store.Evaluation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("the server is stopping")
	}
	if m.current != nil {
		return nil, ErrBusy
	}
	now := m.now()
	e := &store.Evaluation{ID: newID(now), State: store.Queued, Trigger: trigger, CreatedAt: now}
	if err := m.st.Create(e); err != nil {
		return nil, err
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if m.timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), m.timeout)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	r := &run{id: e.ID, cancel: cancel}
	m.current = r
	m.sched.started(now)
	m.wg.Add(1)
	go m.execute(ctx, r, e)
	return e, nil
}

func (m *Manager) execute(ctx context.Context, r *run, e *store.Evaluation) {
	defer m.wg.Done()
	defer r.cancel()
	err := m.prepareAndRun(ctx, r, e)

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, gerr := m.st.Get(e.ID)
	if gerr == nil && !cur.Finished() {
		t := m.now()
		cur.FinishedAt, cur.TokenSHA256 = &t, ""
		switch {
		case r.cancelR:
			cur.State, cur.Error = store.Canceled, "canceled"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			cur.State, cur.Error = store.Failed, fmt.Sprintf("the evaluation took longer than %s", m.timeout)
		case r.lastErr != "":
			cur.State, cur.Error = store.Failed, r.lastErr
		case err != nil:
			cur.State, cur.Error = store.Failed, err.Error()
		default:
			cur.State, cur.Error = store.Failed, "the runner ended without a result"
		}
		if uerr := m.st.Update(cur); uerr != nil {
			m.log.Printf("evaluation %s: %v", e.ID, uerr)
		}
		m.log.Printf("evaluation %s: %s: %s", e.ID, cur.State, cur.Error)
	} else if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
		m.log.Printf("evaluation %s: %v", e.ID, gerr)
	}
	if m.current == r {
		m.current = nil
	}
	m.sched.finished()
}

// prepareAndRun seals the input, binds it and runs the runner to its end.
func (m *Manager) prepareAndRun(ctx context.Context, r *run, e *store.Evaluation) error {
	dir := m.st.Dir(e.ID)
	if err := m.src.Seal(ctx, dir); err != nil {
		return fmt.Errorf("sealing the input (%s): %w", m.src.Name(), err)
	}
	sup := filepath.Join(dir, source.SupplementFile)
	if _, err := os.Stat(sup); err != nil {
		sup = ""
	}
	c, err := observation.LoadContext(filepath.Join(dir, source.SnapshotFile), sup)
	if err != nil {
		return fmt.Errorf("the input is not a valid snapshot: %w", err)
	}
	token, sum := newToken()
	m.mu.Lock()
	cur, err := m.st.Get(e.ID)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	t := m.now()
	cur.State, cur.Phase, cur.StartedAt, cur.TokenSHA256 = store.Running, "", &t, sum
	cur.SnapshotSHA256, cur.SupplementSHA256 = c.SnapshotSHA, c.SupplementSHA
	cur.ClusterID, _ = c.Snapshot.Doc["cluster_id"].(string)
	cur.CollectedAt, _ = c.Snapshot.Doc["collected_at"].(string)
	err = m.st.Update(cur)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	h, err := m.launcher.Launch(ctx, launch.Spec{EvaluationID: e.ID, ServerURL: m.url, Token: token})
	if err != nil {
		return err
	}
	return h.Wait()
}

// Authorize reports whether token is the running evaluation's.
func (m *Manager) Authorize(id, token string) bool {
	if token == "" {
		return false
	}
	e, err := m.st.Get(id)
	if err != nil || e.State != store.Running || e.TokenSHA256 == "" {
		return false
	}
	h := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(e.TokenSHA256)) == 1
}

// Input is the path of an evaluation's sealed input: "snapshot" or
// "supplement".
func (m *Manager) Input(id, name string) (string, error) {
	var file string
	switch name {
	case "snapshot":
		file = source.SnapshotFile
	case "supplement":
		file = source.SupplementFile
	default:
		return "", ErrNoInput
	}
	p := filepath.Join(m.st.Dir(id), file)
	if _, err := os.Stat(p); err != nil {
		return "", ErrNoInput
	}
	return p, nil
}

// Event records a runner's phase or error.
func (m *Manager) Event(id, phase, errMsg string, progress *store.Progress) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.st.Get(id)
	if err != nil {
		return err
	}
	if e.Finished() {
		return ErrFinished
	}
	current := m.current != nil && m.current.id == id
	if current && errMsg != "" {
		m.current.lastErr = errMsg
	}
	if current && progress != nil {
		p := *progress
		m.current.progress = &p
	}
	if phase != "" && phase != e.Phase {
		e.Phase = phase
		return m.st.Update(e)
	}
	return nil
}

// Progress is the engine's last path count for the running evaluation id, or nil.
func (m *Manager) Progress(id string) *store.Progress {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil || m.current.id != id || m.current.progress == nil {
		return nil
	}
	p := *m.current.progress
	return &p
}

// Cancel stops an unfinished evaluation.
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.st.Get(id)
	if err != nil {
		return err
	}
	if e.Finished() {
		return ErrFinished
	}
	if m.current != nil && m.current.id == id {
		m.current.cancelR = true
		m.current.cancel()
	}
	return nil
}

// Delete removes a finished evaluation and its files.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.st.Get(id)
	if err != nil {
		return err
	}
	if !e.Finished() {
		return ErrRunning
	}
	return m.st.Delete(id)
}
