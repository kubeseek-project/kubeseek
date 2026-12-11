package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// decodeJSON reads a JSON request body into v; it answers the request and
// returns false when the body is not one.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "bad_request", "send application/json")
		return false
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return false
	}
	return true
}

func badRequest(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "bad_request", msg)
}

// ---- projects ----

var (
	// DNS-1123 label, the form of a namespace name
	namespaceRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// a label key: optional DNS prefix and a name
	labelKeyRE   = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	labelValueRE = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?$`)
)

func (s *server) listProjects(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Projects()
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": list})
}

func (s *server) addProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string            `json:"name"`
		Namespaces []string          `json:"namespaces"`
		Labels     map[string]string `json:"labels"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 100 {
		badRequest(w, "name is required, at most 100 characters")
		return
	}
	if len(in.Namespaces) == 0 && len(in.Labels) == 0 {
		badRequest(w, "give namespaces or labels")
		return
	}
	if len(in.Namespaces) > 500 || len(in.Labels) > 20 {
		badRequest(w, "at most 500 namespaces and 20 labels")
		return
	}
	for _, ns := range in.Namespaces {
		if !namespaceRE.MatchString(ns) {
			badRequest(w, "namespace "+ns+" is not a namespace name")
			return
		}
	}
	for k, v := range in.Labels {
		if !labelKeyRE.MatchString(k) || len(k) > 316 || !labelValueRE.MatchString(v) {
			badRequest(w, "label "+k+"="+v+" is not a Kubernetes label")
			return
		}
	}
	p, err := s.Store.AddProject(store.Project{Name: in.Name, Namespaces: in.Namespaces, Labels: in.Labels}, s.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	b, _ := json.Marshal(map[string]any{"name": p.Name, "namespaces": p.Namespaces, "labels": p.Labels})
	s.record(r, "project.create", p.ID, string(b))
	writeJSON(w, http.StatusCreated, p)
}

func (s *server) deleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("pid")
	if !store.ValidManageID(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such project")
		return
	}
	if err := s.Store.DeleteProject(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such project")
			return
		}
		s.fail(w, err)
		return
	}
	s.record(r, "project.delete", id, "")
	w.WriteHeader(http.StatusNoContent)
}

// ---- exceptions ----

// pathKeyRE is a path result key: scenario ID and path ID.
var pathKeyRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}/[A-Za-z0-9._:-]{1,128}$`)

// checkIDRE is a posture check ID or alias (checks-results-v1: pod.privileged).
var checkIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// target is what an exception accepts, as the audit log records it.
func target(e store.Exception) string {
	if e.Check == "" {
		return e.PathKey
	}
	if e.Object == nil {
		return "check " + e.Check + " (every object)"
	}
	return "check " + e.Check + " " + e.Object.Kind + " " + e.Object.Namespace + "/" + e.Object.Name
}

func (s *server) listExceptions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Exceptions(s.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": list})
}

func (s *server) addException(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PathKey   string            `json:"path_key"`
		Match     *exceptions.Match `json:"match"`
		Check     string            `json:"check"`
		Object    *exceptions.Ref   `json:"object"`
		Label     string            `json:"label"`
		Reason    string            `json:"reason"`
		ExpiresAt time.Time         `json:"expires_at"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case (in.PathKey == "") == (in.Check == ""):
		badRequest(w, "give path_key (a path) or check (a posture check), not both")
	case in.PathKey != "" && !pathKeyRE.MatchString(in.PathKey):
		badRequest(w, "path_key must be SCENARIO/PATH")
	case in.Check != "" && !checkIDRE.MatchString(in.Check):
		badRequest(w, "check must be a posture check ID such as pod.privileged")
	case in.Check != "" && in.Match != nil:
		badRequest(w, "a check exception takes object, not match")
	case in.PathKey != "" && in.Object != nil:
		badRequest(w, "a path exception takes match, not object")
	case in.Object.Check() != nil:
		badRequest(w, in.Object.Check().Error())
	case in.Reason == "" || utf8.RuneCountInString(in.Reason) > 2000:
		badRequest(w, "reason is required, at most 2000 characters")
	case utf8.RuneCountInString(in.Label) > 300:
		badRequest(w, "label is at most 300 characters")
	case !in.ExpiresAt.After(s.Now()):
		badRequest(w, "expires_at must be in the future")
	case in.Match.Check() != nil:
		badRequest(w, in.Match.Check().Error())
	default:
		e, err := s.Store.AddException(store.Exception{PathKey: in.PathKey, Match: in.Match, Check: in.Check, Object: in.Object,
			Label: in.Label, Reason: in.Reason, ExpiresAt: in.ExpiresAt}, s.Now())
		if err != nil {
			s.fail(w, err)
			return
		}
		detail := map[string]any{"path_key": e.PathKey, "match": e.Match, "reason": e.Reason, "expires_at": e.ExpiresAt}
		if e.Check != "" {
			detail = map[string]any{"check": e.Check, "object": e.Object, "reason": e.Reason, "expires_at": e.ExpiresAt}
		}
		b, _ := json.Marshal(detail)
		s.record(r, "exception.request", e.ID, string(b))
		writeJSON(w, http.StatusCreated, e)
	}
}

func (s *server) decideException(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("xid")
	if !store.ValidManageID(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such exception")
		return
	}
	var in struct {
		Operation string `json:"operation"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	status := map[string]string{"approve": store.ExceptionApproved, "revoke": store.ExceptionRevoked}[in.Operation]
	if status == "" {
		badRequest(w, "operation must be approve or revoke")
		return
	}
	e, err := s.Store.DecideException(id, status, s.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such exception")
		return
	case errors.Is(err, store.ErrState):
		writeError(w, http.StatusConflict, "exception_state", "cannot "+in.Operation+": approve takes a pending exception, revoke one not revoked yet")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	s.record(r, "exception."+in.Operation, id, target(e))
	writeJSON(w, http.StatusOK, e)
}

// ---- remediations ----

func (s *server) listRemediations(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Remediations()
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remediations": list})
}

func (s *server) setRemediation(w http.ResponseWriter, r *http.Request) {
	var in store.Remediation
	if !decodeJSON(w, r, &in) {
		return
	}
	switch {
	case in.Key == "" || len(in.Key) > 1024 || strings.ContainsAny(in.Key, "\n\r"):
		badRequest(w, "key is the candidate key of the action recommendation")
	case in.Status != store.RemediationOpen && in.Status != store.RemediationInProgress && in.Status != store.RemediationDone:
		badRequest(w, "status must be OPEN, IN_PROGRESS or REPORTED_DONE")
	case utf8.RuneCountInString(in.Label) > 300 || utf8.RuneCountInString(in.Note) > 2000:
		badRequest(w, "label is at most 300 characters, note 2000")
	default:
		out, err := s.Store.SetRemediation(in, s.Now())
		if err != nil {
			s.fail(w, err)
			return
		}
		s.record(r, "remediation.update", out.Key, out.Status)
		writeJSON(w, http.StatusOK, out)
	}
}
