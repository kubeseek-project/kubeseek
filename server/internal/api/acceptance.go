package api

import (
	"encoding/json"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// Risk acceptance: the approved, unexpired
// exceptions applied to an evaluation's digest by the same code the CLI
// uses (contracts/exceptions), when read. The stored results do not change.

// acceptance is the exceptions applied to one digest.
type acceptance struct {
	res *exceptions.Result
	by  map[string]*store.Exception // approved exceptions by id
}

// pathState is what the paths API says of a path an exception touches.
type pathState struct {
	State       exceptions.State `json:"state"`
	Exceptions  []string         `json:"exceptions"`
	Connections int              `json:"connections"`
	Matched     int              `json:"matched"`
	Why         string           `json:"why,omitempty"`
}

// approved is the approved, unexpired exceptions as the shared code reads
// them, path and check ones alike (Apply takes the path ones, ApplyChecks
// the check ones), and the stored exceptions by id.
func (s *server) approved() (*exceptions.Set, map[string]*store.Exception, error) {
	list, err := s.Store.Exceptions(s.Now())
	if err != nil {
		return nil, nil, err
	}
	by := map[string]*store.Exception{}
	set := &exceptions.Set{Format: exceptions.Format}
	for i := range list {
		e := &list[i]
		if e.EffectiveStatus != store.ExceptionApproved {
			continue
		}
		if e.Check != "" {
			by[e.ID] = e
			set.Exceptions = append(set.Exceptions, exceptions.MakeCheck(e.ID, e.Check, e.Object, e.Reason, e.ExpiresAt))
			continue
		}
		scenario, path, ok := strings.Cut(e.PathKey, "/")
		if !ok {
			continue
		}
		by[e.ID] = e
		set.Exceptions = append(set.Exceptions, exceptions.Make(e.ID, scenario, path, e.Match, e.Reason, e.ExpiresAt))
	}
	return set, by, nil
}

func (s *server) accept(d *digestDoc) (*acceptance, error) {
	set, by, err := s.approved()
	if err != nil {
		return nil, err
	}
	return &acceptance{by: by, res: exceptions.Apply(set, excDigest(d), s.Now())}, nil
}

// excDigest is digest.json as the shared exceptions code reads it.
func excDigest(d *digestDoc) *exceptions.Digest {
	out := &exceptions.Digest{ObjectNames: d.ObjectNames, Names: map[string]exceptions.Name{}}
	out.ClusterID, _ = d.ClusterID.(string)
	for k, v := range d.Names {
		var n exceptions.Name
		if json.Unmarshal(v, &n) == nil {
			out.Names[k] = n
		}
	}
	for _, raw := range d.Paths {
		var p exceptions.DigestPath
		if json.Unmarshal(raw, &p) == nil {
			out.Paths = append(out.Paths, p)
		}
	}
	return out
}

// state is the paths API entry of a path, nil when no exception touches it.
func (a *acceptance) state(scenario, path string) *pathState {
	p := a.res.Path(scenario, path)
	if p == nil || len(p.Exceptions) == 0 {
		return nil
	}
	return &pathState{State: p.State, Exceptions: p.Exceptions, Connections: p.Connections, Matched: p.Matched, Why: p.Why}
}
