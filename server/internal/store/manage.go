package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// Project is a named part of the cluster: namespaces and labels that the
// dashboard uses as a filter. It grants nothing.
type Project struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Namespaces []string          `json:"namespaces"`
	Labels     map[string]string `json:"labels"`
	CreatedAt  time.Time         `json:"created_at"`
}

// Exception states. An approved exception past its expiry is EXPIRED when
// read (EffectiveStatus).
const (
	ExceptionPending  = "PENDING"
	ExceptionApproved = "APPROVED"
	ExceptionRevoked  = "REVOKED"
	ExceptionExpired  = "EXPIRED"
)

// Exception accepts, until it expires, the risk of one path, named by
// scenario and path ID (the path result key; with Match only the
// connections of the path that match), or the failures of one posture
// check (Check, its ID or alias; with Object only the objects of that
// name, without it every object of the check). PathKey is empty for a
// check exception.
type Exception struct {
	ID              string            `json:"id"`
	PathKey         string            `json:"path_key"`
	Match           *exceptions.Match `json:"match,omitempty"`
	Check           string            `json:"check,omitempty"`
	Object          *exceptions.Ref   `json:"object,omitempty"`
	Label           string            `json:"label,omitempty"`
	Reason          string            `json:"reason"`
	ExpiresAt       time.Time         `json:"expires_at"`
	Status          string            `json:"status"`
	EffectiveStatus string            `json:"effective_status"`
	CreatedAt       time.Time         `json:"created_at"`
	DecidedAt       *time.Time        `json:"decided_at,omitempty"`
}

// Remediation states of a recommended fix.
const (
	RemediationOpen       = "OPEN"
	RemediationInProgress = "IN_PROGRESS"
	RemediationDone       = "REPORTED_DONE"
)

// Remediation is the progress of one recommended fix, named by the
// candidate key of the action recommendation (its family and target
// names, stable across evaluations).
type Remediation struct {
	Key       string    `json:"key"`
	Label     string    `json:"label,omitempty"`
	Status    string    `json:"status"`
	Note      string    `json:"note,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

var manageIDRE = regexp.MustCompile(`^[0-9a-f]{12}$`)

// ValidManageID reports whether id has the form of a project or exception id.
func ValidManageID(id string) bool { return manageIDRE.MatchString(id) }

func newManageID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- projects ----

func (s *Store) Projects() ([]Project, error) {
	rows, err := s.db.Query(`SELECT id, name, namespaces, labels, created_at FROM projects ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		var p Project
		var ns, labels, created string
		if err := rows.Scan(&p.ID, &p.Name, &ns, &labels, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ns), &p.Namespaces)
		_ = json.Unmarshal([]byte(labels), &p.Labels)
		if p.Namespaces == nil {
			p.Namespaces = []string{}
		}
		if p.Labels == nil {
			p.Labels = map[string]string{}
		}
		p.CreatedAt = parseTS(created)
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddProject stores p with a new id and returns it.
func (s *Store) AddProject(p Project, now time.Time) (Project, error) {
	p.ID, p.CreatedAt = newManageID(), now.UTC()
	if p.Namespaces == nil {
		p.Namespaces = []string{}
	}
	if p.Labels == nil {
		p.Labels = map[string]string{}
	}
	ns, _ := json.Marshal(p.Namespaces)
	labels, _ := json.Marshal(p.Labels)
	_, err := s.db.Exec(`INSERT INTO projects (id, name, namespaces, labels, created_at) VALUES (?, ?, ?, ?, ?)`,
		p.ID, p.Name, string(ns), string(labels), ts(p.CreatedAt))
	return p, err
}

func (s *Store) DeleteProject(id string) error {
	res, err := s.db.Exec(`DELETE FROM projects WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- exceptions ----

func effective(e *Exception, now time.Time) {
	e.EffectiveStatus = e.Status
	if e.Status == ExceptionApproved && !now.Before(e.ExpiresAt) {
		e.EffectiveStatus = ExceptionExpired
	}
}

func scanException(row interface{ Scan(...any) error }, now time.Time) (*Exception, error) {
	var e Exception
	var expires, created, match, object string
	var decided sql.NullString
	if err := row.Scan(&e.ID, &e.PathKey, &e.Label, &e.Reason, &expires, &e.Status, &created, &decided, &match, &e.Check, &object); err != nil {
		return nil, err
	}
	if object != "" {
		var o exceptions.Ref
		if err := json.Unmarshal([]byte(object), &o); err != nil {
			return nil, err
		}
		e.Object = &o
	}
	if match != "" {
		var m exceptions.Match
		if err := json.Unmarshal([]byte(match), &m); err != nil {
			return nil, err
		}
		e.Match = &m
	}
	e.ExpiresAt, e.CreatedAt = parseTS(expires), parseTS(created)
	if decided.Valid {
		t := parseTS(decided.String)
		e.DecidedAt = &t
	}
	effective(&e, now)
	return &e, nil
}

const exceptionCols = `id, path_key, label, reason, expires_at, status, created_at, decided_at, match_json, check_id, object_json`

// Exceptions lists every exception, newest first, with its status as of now.
func (s *Store) Exceptions(now time.Time) ([]Exception, error) {
	rows, err := s.db.Query(`SELECT ` + exceptionCols + ` FROM exceptions ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exception{}
	for rows.Next() {
		e, err := scanException(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// AddException stores a pending exception.
func (s *Store) AddException(e Exception, now time.Time) (Exception, error) {
	e.ID, e.Status, e.CreatedAt, e.DecidedAt = newManageID(), ExceptionPending, now.UTC(), nil
	effective(&e, now)
	match, object := "", ""
	if e.Match != nil {
		b, err := json.Marshal(e.Match)
		if err != nil {
			return e, err
		}
		match = string(b)
	}
	if e.Object != nil {
		b, err := json.Marshal(e.Object)
		if err != nil {
			return e, err
		}
		object = string(b)
	}
	_, err := s.db.Exec(`INSERT INTO exceptions (id, path_key, label, reason, expires_at, status, created_at, match_json, check_id, object_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.PathKey, e.Label, e.Reason, ts(e.ExpiresAt), e.Status, ts(e.CreatedAt), match, e.Check, object)
	return e, err
}

// ErrState is returned for a change the exception's state does not allow.
var ErrState = errors.New("not allowed in this state")

// DecideException approves a pending exception or revokes one that is not
// revoked yet.
func (s *Store) DecideException(id, status string, now time.Time) (Exception, error) {
	e, err := scanException(s.db.QueryRow(`SELECT `+exceptionCols+` FROM exceptions WHERE id=?`, id), now)
	if errors.Is(err, sql.ErrNoRows) {
		return Exception{}, ErrNotFound
	}
	if err != nil {
		return Exception{}, err
	}
	switch {
	case status == ExceptionApproved && e.Status != ExceptionPending,
		status == ExceptionRevoked && e.Status == ExceptionRevoked:
		return Exception{}, ErrState
	}
	t := now.UTC()
	if _, err := s.db.Exec(`UPDATE exceptions SET status=?, decided_at=? WHERE id=?`, status, ts(t), id); err != nil {
		return Exception{}, err
	}
	e.Status, e.DecidedAt = status, &t
	effective(e, now)
	return *e, nil
}

// ---- remediations ----

func (s *Store) Remediations() ([]Remediation, error) {
	rows, err := s.db.Query(`SELECT key, label, status, note, updated_at FROM remediations ORDER BY updated_at DESC, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Remediation{}
	for rows.Next() {
		var r Remediation
		var at string
		if err := rows.Scan(&r.Key, &r.Label, &r.Status, &r.Note, &at); err != nil {
			return nil, err
		}
		r.UpdatedAt = parseTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetRemediation stores the state of one fix, replacing the earlier one.
func (s *Store) SetRemediation(r Remediation, now time.Time) (Remediation, error) {
	r.UpdatedAt = now.UTC()
	_, err := s.db.Exec(`INSERT INTO remediations (key, label, status, note, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET label=excluded.label, status=excluded.status, note=excluded.note, updated_at=excluded.updated_at`,
		r.Key, r.Label, r.Status, r.Note, ts(r.UpdatedAt))
	return r, err
}
