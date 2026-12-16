// Package store keeps the server's state: evaluation metadata, audit
// records and settings in SQLite, and each evaluation's files in its own
// directory under the data directory.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	_ "modernc.org/sqlite"
)

// Evaluation states.
const (
	Queued    = "QUEUED"
	Running   = "RUNNING"
	Succeeded = "SUCCEEDED"
	Failed    = "FAILED"
	Canceled  = "CANCELED"
)

// Triggers.
const (
	Manual = "MANUAL"
	Auto   = "AUTO"
	Import = "IMPORT" // kubeseek-server import: an existing report, the engine not run
)

// Progress is how many of the engine's paths are done (report.json.progress.jsonl).
type Progress struct {
	CompletedPaths int `json:"completed_paths"`
	TotalPaths     int `json:"total_paths"`
}

// Evaluation is one evaluation's metadata.
type Evaluation struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Trigger string `json:"trigger"`
	Phase   string `json:"phase,omitempty"`
	// Progress is the engine's path count while it runs. It is not stored:
	// the API fills it in from the evaluation manager.
	Progress    *Progress  `json:"progress,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	ClusterID   string     `json:"cluster_id,omitempty"`
	CollectedAt string     `json:"collected_at,omitempty"`
	// EvaluatedAt is the time the evaluation takes its place in the list by
	// (orderAt); the store sets it.
	EvaluatedAt      *time.Time      `json:"evaluated_at,omitempty"`
	SnapshotSHA256   string          `json:"snapshot_sha256,omitempty"`
	SupplementSHA256 string          `json:"supplement_sha256,omitempty"`
	ReportSHA256     string          `json:"report_sha256,omitempty"`
	Summary          json.RawMessage `json:"summary,omitempty"`
	Warnings         []string        `json:"warnings,omitempty"`
	TokenSHA256      string          `json:"-"`
}

// Finished reports whether the evaluation reached a final state.
func (e *Evaluation) Finished() bool {
	return e.State == Succeeded || e.State == Failed || e.State == Canceled
}

// AuditRecord is one audit entry: what, when, from where (no "who": the
// server has no login).
type AuditRecord struct {
	Seq    int64     `json:"seq"`
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Source string    `json:"source,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// ErrNotFound is returned for an unknown evaluation.
var ErrNotFound = errors.New("not found")

// Store is the SQLite database and the evaluation file tree.
type Store struct {
	db  *sql.DB
	dir string
}

const schema = `
CREATE TABLE IF NOT EXISTS evaluations (
  id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  trigger TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error TEXT NOT NULL DEFAULT '',
  cluster_id TEXT NOT NULL DEFAULT '',
  collected_at TEXT NOT NULL DEFAULT '',
  snapshot_sha256 TEXT NOT NULL DEFAULT '',
  supplement_sha256 TEXT NOT NULL DEFAULT '',
  report_sha256 TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  warnings TEXT NOT NULL DEFAULT '[]',
  token_sha256 TEXT NOT NULL DEFAULT '',
  sort_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS evaluations_created ON evaluations(created_at);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  namespaces TEXT NOT NULL DEFAULT '[]',
  labels TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exceptions (
  id TEXT PRIMARY KEY,
  path_key TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decided_at TEXT,
  match_json TEXT NOT NULL DEFAULT '',
  check_id TEXT NOT NULL DEFAULT '',
  object_json TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS remediations (
  key TEXT PRIMARY KEY,
  label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
`

// Open opens (and creates) the store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "evaluations"), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "kubeseek.db"))+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; the server is a single replica
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store schema: %w", err)
	}
	for _, col := range []string{"match_json", "check_id", "object_json"} {
		if err := addColumn(db, "exceptions", col, `TEXT NOT NULL DEFAULT ''`); err != nil {
			db.Close()
			return nil, fmt.Errorf("store schema: %w", err)
		}
	}
	if err := addColumn(db, "evaluations", "sort_at", `TEXT NOT NULL DEFAULT ''`); err == nil {
		err = fillOrder(db)
		if err == nil {
			_, err = db.Exec(`CREATE INDEX IF NOT EXISTS evaluations_sort ON evaluations(sort_at, id)`)
		}
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("store schema: %w", err)
		}
	} else {
		db.Close()
		return nil, fmt.Errorf("store schema: %w", err)
	}
	return &Store{db: db, dir: dir}, nil
}

// sortLayout is a fixed-width UTC time, so the text orders as the time does.
const sortLayout = "2006-01-02T15:04:05.000000000Z"

// orderAt is the time an evaluation takes its place in the list by: when
// the server's engine ran it (its start; before that, when it was asked
// for), so the same snapshot evaluated again comes first. An imported report
// ran its engine elsewhere at a time the report does not record; it goes by
// when its input was collected, the nearest time known, so an older scan
// imported late is not the newest. "" when none of these is known.
func orderAt(trigger, collected string, started *time.Time, created time.Time) string {
	if trigger == Import {
		if t, err := time.Parse(time.RFC3339Nano, collected); err == nil {
			return t.UTC().Format(sortLayout)
		}
	}
	if started != nil {
		return started.UTC().Format(sortLayout)
	}
	if created.IsZero() {
		return ""
	}
	return created.UTC().Format(sortLayout)
}

// fillOrder gives every row its order time as orderAt words it now: a store
// made before the column, or before the rule changed, is put in order.
func fillOrder(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, trigger, created_at, started_at, collected_at, sort_at FROM evaluations`)
	if err != nil {
		return err
	}
	type row struct{ id, at string }
	var fill []row
	for rows.Next() {
		var id, trigger, created, collected, had string
		var started sql.NullString
		if err := rows.Scan(&id, &trigger, &created, &started, &collected, &had); err != nil {
			rows.Close()
			return err
		}
		var st *time.Time
		if started.Valid {
			t := parseTS(started.String)
			st = &t
		}
		if at := orderAt(trigger, collected, st, parseTS(created)); at != "" && at != had {
			fill = append(fill, row{id, at})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range fill {
		if _, err := db.Exec(`UPDATE evaluations SET sort_at=? WHERE id=?`, r.at, r.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

// addColumn adds a column a store created before it lacks (CREATE TABLE IF
// NOT EXISTS leaves an existing table as it is).
func addColumn(db *sql.DB, table, column, def string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + def)
	return err
}

var idRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)

// ValidID reports whether id has the form NewID makes; anything else is
// never a directory name.
func ValidID(id string) bool { return idRE.MatchString(id) }

// Dir is the evaluation's file directory.
func (s *Store) Dir(id string) string { return filepath.Join(s.dir, "evaluations", id) }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func tsPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// Create inserts a new evaluation and makes its directory.
func (s *Store) Create(e *Evaluation) error {
	if !ValidID(e.ID) {
		return fmt.Errorf("invalid evaluation id %q", e.ID)
	}
	if err := os.MkdirAll(s.Dir(e.ID), 0o700); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO evaluations (id, state, trigger, created_at, sort_at) VALUES (?, ?, ?, ?, ?)`,
		e.ID, e.State, e.Trigger, ts(e.CreatedAt), orderAt(e.Trigger, e.CollectedAt, e.StartedAt, e.CreatedAt))
	return err
}

// Update writes every field of e, and its place in the order (orderAt) as
// its start or its input's collection time becomes known.
func (s *Store) Update(e *Evaluation) error {
	warn, _ := json.Marshal(nonNil(e.Warnings))
	var order any
	if at := orderAt(e.Trigger, e.CollectedAt, e.StartedAt, e.CreatedAt); at != "" {
		order = at
	}
	res, err := s.db.Exec(`UPDATE evaluations SET state=?, phase=?, started_at=?, finished_at=?, error=?, cluster_id=?,
		collected_at=?, snapshot_sha256=?, supplement_sha256=?, report_sha256=?, summary=?, warnings=?, token_sha256=?,
		sort_at=COALESCE(?, sort_at) WHERE id=?`,
		e.State, e.Phase, tsPtr(e.StartedAt), tsPtr(e.FinishedAt), e.Error, e.ClusterID, e.CollectedAt,
		e.SnapshotSHA256, e.SupplementSHA256, e.ReportSHA256, string(e.Summary), string(warn), e.TokenSHA256, order, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

const evalCols = `id, state, trigger, phase, created_at, started_at, finished_at, error, cluster_id, collected_at,
	snapshot_sha256, supplement_sha256, report_sha256, summary, warnings, token_sha256, sort_at`

func scanEval(row interface{ Scan(...any) error }) (*Evaluation, error) {
	var e Evaluation
	var created, summary, warnings, order string
	var started, finished sql.NullString
	if err := row.Scan(&e.ID, &e.State, &e.Trigger, &e.Phase, &created, &started, &finished, &e.Error, &e.ClusterID,
		&e.CollectedAt, &e.SnapshotSHA256, &e.SupplementSHA256, &e.ReportSHA256, &summary, &warnings, &e.TokenSHA256, &order); err != nil {
		return nil, err
	}
	if t, err := time.Parse(sortLayout, order); err == nil {
		e.EvaluatedAt = &t
	}
	e.CreatedAt = parseTS(created)
	if started.Valid {
		t := parseTS(started.String)
		e.StartedAt = &t
	}
	if finished.Valid {
		t := parseTS(finished.String)
		e.FinishedAt = &t
	}
	if summary != "" {
		e.Summary = json.RawMessage(summary)
	}
	_ = json.Unmarshal([]byte(warnings), &e.Warnings)
	return &e, nil
}

// Get returns one evaluation.
func (s *Store) Get(id string) (*Evaluation, error) {
	e, err := scanEval(s.db.QueryRow(`SELECT `+evalCols+` FROM evaluations WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

// List returns evaluations newest first, by their order time (orderAt),
// then by id: at most
// limit, after the evaluation named by before in that order ("" for the
// newest). A before that names no evaluation lists nothing.
func (s *Store) List(limit int, before string) ([]*Evaluation, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q := `SELECT ` + evalCols + ` FROM evaluations`
	args := []any{}
	if before != "" {
		q += ` WHERE (sort_at, id) < (SELECT sort_at, id FROM evaluations WHERE id = ?)`
		args = append(args, before)
	}
	q += ` ORDER BY sort_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Evaluation{}
	for rows.Next() {
		e, err := scanEval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Unfinished returns the evaluations not in a final state.
func (s *Store) Unfinished() ([]*Evaluation, error) {
	rows, err := s.db.Query(`SELECT `+evalCols+` FROM evaluations WHERE state IN (?, ?) ORDER BY id`, Queued, Running)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Evaluation
	for rows.Next() {
		e, err := scanEval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastFinished returns the newest evaluation, in List's order, that reached
// a final state, or nil.
func (s *Store) LastFinished() (*Evaluation, error) {
	e, err := scanEval(s.db.QueryRow(`SELECT `+evalCols+` FROM evaluations WHERE state IN (?, ?, ?) ORDER BY sort_at DESC, id DESC LIMIT 1`,
		Succeeded, Failed, Canceled))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return e, err
}

// Delete removes an evaluation and its files.
func (s *Store) Delete(id string) error {
	res, err := s.db.Exec(`DELETE FROM evaluations WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if ValidID(id) {
		return os.RemoveAll(s.Dir(id))
	}
	return nil
}

// Audit appends an audit record. There is no API to remove one.
func (s *Store) Audit(r AuditRecord) error {
	_, err := s.db.Exec(`INSERT INTO audit (at, action, target, source, detail) VALUES (?, ?, ?, ?, ?)`,
		ts(r.At), r.Action, r.Target, r.Source, r.Detail)
	return err
}

// AuditList returns audit records newest first, before seq (0: newest).
func (s *Store) AuditList(limit int, before int64) ([]AuditRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q := `SELECT seq, at, action, target, source, detail FROM audit`
	args := []any{}
	if before > 0 {
		q += ` WHERE seq < ?`
		args = append(args, before)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditRecord{}
	for rows.Next() {
		var r AuditRecord
		var at string
		if err := rows.Scan(&r.Seq, &at, &r.Action, &r.Target, &r.Source, &r.Detail); err != nil {
			return nil, err
		}
		r.At = parseTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Setting reads a JSON setting into v; it reports whether it was stored.
func (s *Store) Setting(key string, v any) (bool, error) {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// SetSetting stores v as JSON.
func (s *Store) SetSetting(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, string(b))
	return err
}
