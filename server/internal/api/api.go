// Package api is the server's HTTP interface: the public /api/v1 the
// dashboard uses and the internal /internal/v1 the runner and the
// collector call (contracts/api/openapi.yaml).
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// Config builds the handler.
type Config struct {
	Version string
	Store   *store.Store
	Manager *eval.Manager
	Source  string // name of the input source, for /status
	Tools   tools.Finder
	// AllowSnapshotDownload lets /files serve the sealed input (off by default).
	AllowSnapshotDownload bool
	// CollectorToken authorizes /internal/v1/observation/notify; "" turns
	// the endpoint off.
	CollectorToken string
	// Dashboard is the directory of the dashboard's static files; "" for none.
	Dashboard string
	// AllowedHosts are host names the server answers besides IP addresses
	// and localhost, such as its Service name in the cluster (allowedHost).
	AllowedHosts []string
	Log          *log.Logger
	Now          func() time.Time
}

type server struct {
	Config
	catalogOnce sync.Once
	catalog     []byte
	catalogErr  error
	snaps       snapshots
	chks        checkFiles
	chains      chainCache
}

// New returns the server's handler.
func New(c Config) http.Handler {
	if c.Log == nil {
		c.Log = log.New(io.Discard, "", 0)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	s := &server{Config: c}
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.HandleFunc(rt.pattern, rt.h)
	}
	notFound := func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such API path")
	}
	mux.HandleFunc("/api/", notFound)
	mux.HandleFunc("/internal/", notFound)

	if c.Dashboard != "" {
		// "/" without a method: "GET /" would conflict with "/api/" in
		// ServeMux (neither is more specific than the other).
		mux.Handle("/", dashboard(c.Dashboard))
	}
	return allowedHost(c.AllowedHosts, sameOrigin(mux))
}

// dashboardCSP keeps the dashboard to its own files: scripts and styles
// from the server only (React's style attributes need 'unsafe-inline' for
// styles), API calls to the server, no plugins, no framing.
const dashboardCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
	"font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// dashboard serves the dashboard's static files, read-only.
func dashboard(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "the dashboard is read-only")
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", dashboardCSP)
		// Vite names the files under /assets/ by content hash; everything
		// else (index.html) is checked again on each load, so a new image's
		// dashboard shows without a forced reload.
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

type route struct {
	pattern string // "METHOD /path", as in contracts/api/openapi.yaml
	h       http.HandlerFunc
}

func (s *server) routes() []route {
	return []route{
		{"GET /api/v1/status", s.status},
		{"GET /api/v1/scenarios", s.scenarios},
		{"GET /api/v1/scenarios/{id}", s.scenario},
		{"POST /api/v1/evaluations", s.startEvaluation},
		{"GET /api/v1/evaluations", s.listEvaluations},
		{"GET /api/v1/evaluations/{id}", s.getEvaluation},
		{"POST /api/v1/evaluations/{id}/cancel", s.cancelEvaluation},
		{"DELETE /api/v1/evaluations/{id}", s.deleteEvaluation},
		{"GET /api/v1/evaluations/{id}/paths", s.paths},
		{"GET /api/v1/evaluations/{id}/paths/{scenario}/{path}", s.path},
		{"GET /api/v1/evaluations/{id}/recommendations", s.recommendations},
		{"GET /api/v1/evaluations/{id}/identity-chains", s.identityChains},
		{"GET /api/v1/evaluations/{id}/checks", s.listChecks},
		{"GET /api/v1/evaluations/{id}/checks/frameworks/{fid}", s.framework},
		{"GET /api/v1/evaluations/{id}/checks/{check}", s.getCheck},
		{"GET /api/v1/evaluations/{id}/files/{name}", s.file},
		{"GET /api/v1/evaluations/{id}/assets", s.assets},
		{"GET /api/v1/evaluations/{id}/assets/{uid}", s.asset},
		{"GET /api/v1/evaluations/{id}/export/{format}", s.export},
		{"GET /api/v1/comparisons", s.comparison},
		{"GET /api/v1/projects", s.listProjects},
		{"POST /api/v1/projects", s.addProject},
		{"DELETE /api/v1/projects/{pid}", s.deleteProject},
		{"GET /api/v1/exceptions", s.listExceptions},
		{"POST /api/v1/exceptions", s.addException},
		{"PATCH /api/v1/exceptions/{xid}", s.decideException},
		{"GET /api/v1/remediations", s.listRemediations},
		{"PUT /api/v1/remediations", s.setRemediation},
		{"GET /api/v1/settings", s.getSettings},
		{"PUT /api/v1/settings", s.putSettings},
		{"GET /api/v1/audit", s.audit},
		{"GET /internal/v1/evaluations/{id}/input/{name}", s.runnerOnly(s.input)},
		{"POST /internal/v1/evaluations/{id}/events", s.runnerOnly(s.event)},
		{"PUT /internal/v1/evaluations/{id}/result", s.runnerOnly(s.result)},
		{"POST /internal/v1/observation/notify", s.notify},
	}
}

// Patterns lists the routes the server serves, for the contract test.
func Patterns() []string {
	var out []string
	for _, rt := range (&server{}).routes() {
		out = append(out, rt.pattern)
	}
	return out
}

// ---- responses ----

// jsonType names the charset for clients that do not assume UTF-8.
const jsonType = "application/json; charset=utf-8"

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	w.Header().Set("Content-Type", jsonType)
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	w.Header().Set("Content-Type", jsonType)
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"code": kind, "message": msg}})
	_, _ = w.Write(append(b, '\n'))
}

// fail maps the errors of the store and the manager to HTTP.
func (s *server) fail(w http.ResponseWriter, err error) {
	var inv *eval.InvalidResult
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such evaluation")
	case errors.Is(err, eval.ErrBusy):
		writeError(w, http.StatusConflict, "evaluation_running", err.Error())
	case errors.Is(err, eval.ErrFinished):
		writeError(w, http.StatusConflict, "evaluation_finished", err.Error())
	case errors.Is(err, eval.ErrRunning):
		writeError(w, http.StatusConflict, "evaluation_running", err.Error())
	case errors.Is(err, eval.ErrNoInput):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.As(err, &inv):
		writeError(w, http.StatusUnprocessableEntity, "invalid_result", inv.Msg)
	default:
		s.Log.Printf("error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// sameOrigin refuses a state-changing request a browser sent from
// another origin (CSRF).
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					writeError(w, http.StatusForbidden, "cross_origin", "request from another origin")
					return
				}
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeError(w, http.StatusForbidden, "cross_origin", "request from another site")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// allowedHost answers only requests whose Host names this server: an IP
// address, localhost or a name under .localhost, or one of names. Any other
// name is a DNS rebinding page (a site whose name was made to resolve to
// this address, so the browser treats the server as that site's own and
// the Origin check passes); it is refused before anything is read or
// changed. The server has no login, so this is what keeps a web
// page the user opens away from the cluster data on 127.0.0.1.
func allowedHost(names []string, next http.Handler) http.Handler {
	known := map[string]bool{}
	for _, n := range names {
		if n = hostName(n); n != "" {
			known[n] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostName(r.Host)
		if h == "" || !(net.ParseIP(h) != nil || h == "localhost" || strings.HasSuffix(h, ".localhost") || known[h]) {
			writeError(w, http.StatusForbidden, "host_not_allowed",
				"this server does not answer to that host name; open it by IP address or localhost, or start it with --allowed-host")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostName is host without its port, brackets or trailing dot, in lower case.
func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *server) record(r *http.Request, action, target, detail string) {
	if err := s.Store.Audit(store.AuditRecord{At: s.Now(), Action: action, Target: target, Source: clientAddr(r), Detail: detail}); err != nil {
		s.Log.Printf("audit: %v", err)
	}
}

// evaluation reads the {id} of the path; an id of another form is not found.
func (s *server) evaluation(w http.ResponseWriter, r *http.Request) (*store.Evaluation, bool) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such evaluation")
		return nil, false
	}
	e, err := s.Store.Get(id)
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return e, true
}

// ---- public ----

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	pending, due := s.Manager.Pending()
	out := map[string]any{
		"version":         s.Version,
		"source":          s.Source,
		"running":         nil,
		"pending_changes": pending,
		"next_automatic":  nil,
		"settings":        s.Manager.Settings(),
	}
	if id := s.Manager.Busy(); id != "" {
		out["running"] = id
	}
	if !due.IsZero() {
		out["next_automatic"] = due.UTC()
	}
	if last, err := s.Store.LastFinished(); err == nil && last != nil {
		out["last_finished"] = last
		out["cluster_id"] = last.ClusterID
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) scenarios(w http.ResponseWriter, r *http.Request) {
	s.catalogOnce.Do(func() {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		s.catalogErr = s.Tools.Run(ctx, tools.Engine, []string{"catalog"}, &out, nil)
		s.catalog = out.Bytes()
	})
	if s.catalogErr != nil {
		s.Log.Printf("catalog: %v", s.catalogErr)
		writeError(w, http.StatusInternalServerError, "engine", "scenario-engine catalog failed")
		return
	}
	w.Header().Set("Content-Type", jsonType)
	_, _ = w.Write(s.catalog)
}

func (s *server) scenario(w http.ResponseWriter, r *http.Request) {
	var out bytes.Buffer
	err := s.Tools.Run(r.Context(), tools.Engine, []string{"show", "--id", r.PathValue("id")}, &out, nil)
	var te *tools.Error
	if errors.As(err, &te) {
		writeError(w, http.StatusNotFound, "not_found", te.Msg)
		return
	}
	if err != nil {
		s.Log.Printf("show: %v", err)
		writeError(w, http.StatusInternalServerError, "engine", "scenario-engine show failed")
		return
	}
	w.Header().Set("Content-Type", jsonType)
	_, _ = w.Write(out.Bytes())
}

func (s *server) startEvaluation(w http.ResponseWriter, r *http.Request) {
	e, err := s.Manager.Start(store.Manual)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.record(r, "evaluation.start", e.ID, "")
	w.Header().Set("Location", "/api/v1/evaluations/"+e.ID)
	writeJSON(w, http.StatusAccepted, e)
}

func (s *server) listEvaluations(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before := r.URL.Query().Get("before")
	if before != "" && !store.ValidID(before) {
		writeError(w, http.StatusBadRequest, "bad_request", "before must be an evaluation id")
		return
	}
	list, err := s.Store.List(limit, before)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, e := range list {
		if !e.Finished() {
			e.Progress = s.Manager.Progress(e.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluations": list})
}

func (s *server) getEvaluation(w http.ResponseWriter, r *http.Request) {
	if e, ok := s.evaluation(w, r); ok {
		if !e.Finished() {
			e.Progress = s.Manager.Progress(e.ID)
		}
		writeJSON(w, http.StatusOK, e)
	}
}

func (s *server) cancelEvaluation(w http.ResponseWriter, r *http.Request) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return
	}
	if err := s.Manager.Cancel(e.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.record(r, "evaluation.cancel", e.ID, "")
	w.WriteHeader(http.StatusAccepted)
}

func (s *server) deleteEvaluation(w http.ResponseWriter, r *http.Request) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return
	}
	if err := s.Manager.Delete(e.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.snaps.drop(e.ID)
	s.chks.drop(e.ID)
	s.record(r, "evaluation.delete", e.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

// succeeded is the evaluation of the path when it has a result.
func (s *server) succeeded(w http.ResponseWriter, r *http.Request) (*store.Evaluation, bool) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return nil, false
	}
	if e.State != store.Succeeded {
		writeError(w, http.StatusConflict, "no_result", "the evaluation has no result ("+e.State+")")
		return nil, false
	}
	return e, true
}

// digestDoc is digest.json with the paths kept raw.
type digestDoc struct {
	Format      string                     `json:"format"`
	ClusterID   any                        `json:"cluster_id"`
	CollectedAt any                        `json:"collected_at"`
	ObjectNames bool                       `json:"object_names"`
	Names       map[string]json.RawMessage `json:"names"`
	Paths       []json.RawMessage          `json:"paths"`
}

type pathHead struct {
	Scenario string `json:"scenario"`
	Path     string `json:"path"`
	Value    string `json:"value"`
}

func (s *server) readDigest(e *store.Evaluation) (*digestDoc, error) {
	b, err := os.ReadFile(filepath.Join(s.Store.Dir(e.ID), bundle.Digest))
	if err != nil {
		return nil, err
	}
	var d digestDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// paths lists an evaluation's paths, filtered by value and scenario, with
// the names of the objects they mention (resolved from the evaluation's
// own snapshot).
func (s *server) paths(w http.ResponseWriter, r *http.Request) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return
	}
	d, err := s.readDigest(e)
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	value, scenario := strings.ToUpper(q.Get("value")), q.Get("scenario")
	switch value {
	case "", "TRUE", "FALSE", "UNKNOWN":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "value must be TRUE, FALSE or UNKNOWN")
		return
	}
	acc, err := s.accept(d)
	if err != nil {
		s.fail(w, err)
		return
	}
	paths := []json.RawMessage{}
	states := map[string]*pathState{}
	for _, p := range d.Paths {
		var h pathHead
		_ = json.Unmarshal(p, &h)
		if (value == "" || h.Value == value) && (scenario == "" || strings.EqualFold(h.Scenario, scenario)) {
			paths = append(paths, p)
			if st := acc.state(h.Scenario, h.Path); st != nil {
				states[h.Scenario+"/"+h.Path] = st
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluation": e.ID, "cluster_id": d.ClusterID, "collected_at": d.CollectedAt,
		"paths": paths, "names": namesIn(d.Names, paths), "acceptance": states})
}

func (s *server) path(w http.ResponseWriter, r *http.Request) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return
	}
	d, err := s.readDigest(e)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, p := range d.Paths {
		var h pathHead
		_ = json.Unmarshal(p, &h)
		if strings.EqualFold(h.Scenario, r.PathValue("scenario")) && h.Path == r.PathValue("path") {
			acc, err := s.accept(d)
			if err != nil {
				s.fail(w, err)
				return
			}
			out := map[string]any{"evaluation": e.ID, "path": p, "names": namesIn(d.Names, []json.RawMessage{p})}
			if st := acc.state(h.Scenario, h.Path); st != nil {
				out["acceptance"] = st
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such path in the evaluation")
}

// namesIn keeps the names whose keys occur as strings in the paths.
func namesIn(names map[string]json.RawMessage, paths []json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	if len(names) == 0 {
		return out
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if n, ok := names[x]; ok {
				out[x] = n
			}
		case []any:
			for _, y := range x {
				walk(y)
			}
		case map[string]any:
			for _, y := range x {
				walk(y)
			}
		}
	}
	for _, p := range paths {
		var v any
		if json.Unmarshal(p, &v) == nil {
			walk(v)
		}
	}
	return out
}

func (s *server) recommendations(w http.ResponseWriter, r *http.Request) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return
	}
	p := filepath.Join(s.Store.Dir(e.ID), bundle.Recommendations)
	if _, err := os.Stat(p); err != nil {
		writeError(w, http.StatusNotFound, "no_recommendations", "the evaluation has no action recommendation (see its warnings)")
		return
	}
	w.Header().Set("Content-Type", jsonType)
	http.ServeFile(w, r, p)
}

// downloadable are the files /files serves, with their content types.
var downloadable = map[string]string{
	bundle.Report:          jsonType,
	bundle.Summary:         "text/plain; charset=utf-8",
	bundle.Progress:        "application/x-ndjson",
	bundle.HTML:            "text/html; charset=utf-8",
	bundle.Digest:          jsonType,
	bundle.Connections:     jsonType,
	bundle.Recommendations: jsonType,
	bundle.Checks:          jsonType,
	bundle.RunnerInfo:      jsonType,
}

func (s *server) file(w http.ResponseWriter, r *http.Request) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	ctype, known := downloadable[name]
	if name == source.SnapshotFile || name == source.SupplementFile {
		if !s.AllowSnapshotDownload {
			writeError(w, http.StatusForbidden, "download_disabled", "snapshot download is off (chart value downloads.snapshot)")
			return
		}
		ctype, known = jsonType, true
	}
	if !known {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	p := filepath.Join(s.Store.Dir(e.ID), name)
	if _, err := os.Stat(p); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "the evaluation has no "+name)
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if name == bundle.HTML {
		// the report page is shown as is, without running in the API origin
		w.Header().Set("Content-Security-Policy", "sandbox allow-scripts")
	} else {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": e.ID + "-" + name}))
	}
	http.ServeFile(w, r, p)
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Manager.Settings())
}

func (s *server) putSettings(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "bad_request", "send application/json")
		return
	}
	// Every field is required: the request replaces the settings, and a
	// missing interval must not silently become 0.
	var in struct {
		Auto               *bool `json:"auto"`
		QuietPeriodSeconds *int  `json:"quiet_period_seconds"`
		MinIntervalSeconds *int  `json:"min_interval_seconds"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if in.Auto == nil || in.QuietPeriodSeconds == nil || in.MinIntervalSeconds == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "auto, quiet_period_seconds and min_interval_seconds are required")
		return
	}
	set := eval.Settings{Auto: *in.Auto, QuietPeriodSeconds: *in.QuietPeriodSeconds, MinIntervalSeconds: *in.MinIntervalSeconds}
	if err := s.Manager.SetSettings(set); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	b, _ := json.Marshal(set)
	s.record(r, "settings.update", "evaluation", string(b))
	writeJSON(w, http.StatusOK, set)
}

func (s *server) audit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	list, err := s.Store.AuditList(limit, before)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": list})
}

// ---- internal ----

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

// runnerOnly lets through the runner of the running evaluation.
func (s *server) runnerOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !store.ValidID(id) || !s.Manager.Authorize(id, bearer(r)) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "not the runner of a running evaluation")
			return
		}
		h(w, r)
	}
}

func (s *server) input(w http.ResponseWriter, r *http.Request) {
	p, err := s.Manager.Input(r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", jsonType)
	http.ServeFile(w, r, p)
}

func (s *server) event(w http.ResponseWriter, r *http.Request) {
	var ev struct {
		Phase    string          `json:"phase"`
		Error    string          `json:"error"`
		Progress *store.Progress `json:"progress"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&ev); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(ev.Error) > 4096 {
		ev.Error = ev.Error[:4096]
	}
	if p := ev.Progress; p != nil && (p.CompletedPaths < 0 || p.TotalPaths < 0 || p.CompletedPaths > p.TotalPaths) {
		badRequest(w, "progress: completed_paths must be between 0 and total_paths")
		return
	}
	if err := s.Manager.Event(r.PathValue("id"), ev.Phase, ev.Error, ev.Progress); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) result(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := s.Manager.Complete(r.PathValue("id"), mr); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// notify takes the collector's change count.
func (s *server) notify(w http.ResponseWriter, r *http.Request) {
	if s.CollectorToken == "" {
		writeError(w, http.StatusNotFound, "not_found", "no collector is configured")
		return
	}
	if subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(s.CollectorToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized", "not the collector")
		return
	}
	var body struct {
		Changes int `json:"changes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil || body.Changes < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "send {\"changes\": N}")
		return
	}
	s.Manager.Notify(body.Changes)
	w.WriteHeader(http.StatusNoContent)
}
