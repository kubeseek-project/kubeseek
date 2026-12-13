package exceptions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Digest is what Apply reads of `scenario-engine digest`
// (kubeseek.report-digest.v1): the cluster, the object names of the
// snapshot and, per path, its value, connections and witness retention.
type Digest struct {
	ClusterID   string          `json:"cluster_id"`
	ObjectNames bool            `json:"object_names"`
	Names       map[string]Name `json:"names"`
	Paths       []DigestPath    `json:"paths"`
}

// Name is a snapshot object as the digest names it.
type Name struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// DigestPath is one path of the digest.
type DigestPath struct {
	Scenario    string       `json:"scenario"`
	Path        string       `json:"path"`
	Value       string       `json:"value"`
	Connections []Connection `json:"connections"`
	Retention   *Retention   `json:"witness_retention"`
}

// Connection is one connection of a path that holds.
type Connection struct {
	Source map[string]any `json:"source"`
	Via    []string       `json:"via"`
	Target map[string]any `json:"target"`
}

// Retention says whether the digest's connections stand for every way the
// path holds. Every field must be present: a digest without one (an older
// engine) is not complete.
type Retention struct {
	Status              string `json:"status"`
	EnumerationComplete *bool  `json:"enumeration_complete"`
	StoppedOnWitness    *bool  `json:"stopped_on_witness"`
	Untraced            *int64 `json:"untraced_witnesses"`
	Unprojected         *int64 `json:"unprojected_witnesses"`
}

// Complete: the witness coverage is COMPLETE, enumeration finished without
// stopping at the first witness, no true lineage went untraced and every
// retained witness has a connection.
func (r *Retention) Complete() bool {
	return r != nil && r.Status == "COMPLETE" &&
		r.EnumerationComplete != nil && *r.EnumerationComplete &&
		r.StoppedOnWitness != nil && !*r.StoppedOnWitness &&
		r.Untraced != nil && *r.Untraced == 0 &&
		r.Unprojected != nil && *r.Unprojected == 0
}

// ReadDigest decodes a digest.
func ReadDigest(data []byte) (*Digest, error) {
	var d Digest
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("digest: %v", err)
	}
	return &d, nil
}

// State of a TRUE path after the exceptions.
type State string

const (
	// Open: no exception covers the path.
	Open State = "open"
	// Accepted: an exception covers the whole path, or exceptions cover
	// every connection and the connections stand for every witness.
	Accepted State = "accepted"
	// PartiallyAccepted: exceptions cover some connections, or every
	// retained connection while some witnesses were not retained. Counted
	// as open.
	PartiallyAccepted State = "partially_accepted"
)

// Why a path is only partially accepted.
const (
	WhyConnectionsUnmatched = "connections_unmatched"
	WhyWitnessesIncomplete  = "witnesses_incomplete"
)

// PathResult is a TRUE path after the exceptions.
type PathResult struct {
	Scenario string `json:"scenario"`
	Path     string `json:"path"`
	State    State  `json:"state"`
	// Exceptions are the ids that cover the path or some of its connections
	Exceptions []string `json:"exceptions,omitempty"`
	// Connections, Matched: connections of the path and those an exception
	// covers (a whole-path exception covers them all)
	Connections int    `json:"connections"`
	Matched     int    `json:"matched"`
	Why         string `json:"why,omitempty"`
}

// Key is the path key, SCENARIO/PATH.
func (p *PathResult) Key() string { return p.Scenario + "/" + p.Path }

// Open reports whether the path counts as open (not accepted).
func (p *PathResult) Open() bool { return p.State != Accepted }

// Result is the exceptions applied to a digest.
type Result struct {
	// Paths are the TRUE paths, in digest order
	Paths []PathResult `json:"paths"`
	// Accepted, Partial count the paths in those states
	Accepted int `json:"accepted"`
	Partial  int `json:"partially_accepted"`
	// Expired: past their expiry, not applied
	Expired []string `json:"expired,omitempty"`
	// OtherCluster: written for another cluster, not applied
	OtherCluster []string `json:"other_cluster,omitempty"`
	// Unused: in force but covering no path or connection
	Unused []string `json:"unused,omitempty"`
	// SHA256 of the exceptions file
	SHA256 string `json:"sha256"`
}

// Path returns the result of one path, or nil when it does not hold.
func (r *Result) Path(scenario, path string) *PathResult {
	for i := range r.Paths {
		if r.Paths[i].Scenario == scenario && r.Paths[i].Path == path {
			return &r.Paths[i]
		}
	}
	return nil
}

// Apply marks every TRUE path of the digest with the path exceptions; check
// exceptions are ApplyChecks'. It reads the verdicts and changes none. now
// decides which exceptions have expired.
func Apply(s *Set, d *Digest, now time.Time) *Result {
	res := &Result{Paths: []PathResult{}}
	if s == nil {
		s = &Set{}
	}
	res.SHA256 = s.SHA256
	var live []*Exception
	for i := range s.Exceptions {
		e := &s.Exceptions[i]
		switch {
		case e.IsCheck():
		case !now.Before(e.expiry):
			res.Expired = append(res.Expired, e.ID)
		case e.Cluster != "" && e.Cluster != d.ClusterID:
			res.OtherCluster = append(res.OtherCluster, e.ID)
		default:
			live = append(live, e)
		}
	}
	used := map[string]bool{}
	for _, p := range d.Paths {
		if p.Value != "TRUE" {
			continue
		}
		pr := PathResult{Scenario: p.Scenario, Path: p.Path, State: Open, Connections: len(p.Connections)}
		var whole, scoped []*Exception
		for _, e := range live {
			if e.Scenario != p.Scenario || (e.Path != "" && e.Path != p.Path) {
				continue
			}
			if e.Match == nil {
				whole = append(whole, e)
			} else {
				scoped = append(scoped, e)
			}
		}
		ids := map[string]bool{}
		if len(whole) > 0 {
			pr.State, pr.Matched = Accepted, len(p.Connections)
			for _, e := range whole {
				ids[e.ID] = true
			}
		} else if len(scoped) > 0 {
			for _, c := range p.Connections {
				hit := false
				for _, e := range scoped {
					if d.matches(e.Match, c) {
						ids[e.ID], hit = true, true
					}
				}
				if hit {
					pr.Matched++
				}
			}
			switch {
			case pr.Matched == 0:
			case pr.Matched < len(p.Connections):
				pr.State, pr.Why = PartiallyAccepted, WhyConnectionsUnmatched
			case !p.Retention.Complete():
				pr.State, pr.Why = PartiallyAccepted, WhyWitnessesIncomplete
			default:
				pr.State = Accepted
			}
		}
		for id := range ids {
			pr.Exceptions = append(pr.Exceptions, id)
			used[id] = true
		}
		sort.Strings(pr.Exceptions)
		switch pr.State {
		case Accepted:
			res.Accepted++
		case PartiallyAccepted:
			res.Partial++
		}
		res.Paths = append(res.Paths, pr)
	}
	for _, e := range live {
		if !used[e.ID] {
			res.Unused = append(res.Unused, e.ID)
		}
	}
	return res
}

// matches reports whether a connection meets every condition of m. An
// object whose name the digest does not give meets no condition.
func (d *Digest) matches(m *Match, c Connection) bool {
	if m.Source != nil && !m.Source.meets(d.resolve(c.Source)) {
		return false
	}
	if m.Target != nil && !m.Target.meets(d.resolve(c.Target)) {
		return false
	}
	if m.Via != nil {
		hit := false
		for _, uid := range c.Via {
			if m.Via.meets(d.name(uid)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func (r *Ref) meets(n *Name) bool {
	return n != nil && (r.Kind == "" || r.Kind == n.Kind) &&
		(r.Namespace == "" || r.Namespace == n.Namespace) && (r.Name == "" || r.Name == n.Name)
}

func (d *Digest) name(uid string) *Name {
	if !d.ObjectNames || uid == "" {
		return nil
	}
	n, ok := d.Names[uid]
	if !ok {
		return nil
	}
	return &n
}

// resolve names a connection end of the engine's connection projection:
// a {kind, uid} object by the snapshot, a service endpoint by its Service,
// a host file by its Node, a node start by its node and an external
// receiver by its own name.
func (d *Digest) resolve(o map[string]any) *Name {
	if o == nil {
		return nil
	}
	// A cloud identity is named by its own id even when it also carries the
	// node it was reached through (EC2 IMDS targets have node_uid).
	if kind, _ := o["kind"].(string); kind == "CloudIdentity" {
		if id, _ := o["id"].(string); id != "" {
			return &Name{Kind: kind, Name: id}
		}
		return nil
	}
	if uid, ok := o["uid"].(string); ok {
		return d.name(uid)
	}
	for _, k := range []string{"service_ref", "node_ref"} {
		if r, ok := o[k].(map[string]any); ok {
			return d.resolve(r)
		}
	}
	if uid, ok := o["node_uid"].(string); ok {
		return d.name(uid)
	}
	if kind, _ := o["kind"].(string); kind == "Receiver" {
		if name, _ := o["name"].(string); name != "" {
			return &Name{Kind: kind, Name: name}
		}
	}
	return nil
}

