package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// apiClient reads a kubeseek-server's API: GET requests only, to the address
// the operator gave (kubeseek mcp serve passes the local end of its kubectl
// port-forward). Documents of a finished evaluation never change, so the
// last few are cached.

const (
	apiTimeout   = 8 * time.Second
	maxAPIBytes  = 64 << 20
	apiCacheSize = 12
	// the cache holds at most this many bytes: a large cluster's documents
	// would otherwise keep up to apiCacheSize × maxAPIBytes in memory
	apiCacheBytes = 96 << 20
)

var reEvalID = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)

type apiClient struct {
	base   string
	http   *http.Client
	mu     sync.Mutex
	cache  map[string][]byte
	order  []string
	cached int // bytes in cache
}

// checkServerURL accepts https anywhere and plain http on loopback only.
func checkServerURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("--server %q is not a base URL like http://127.0.0.1:18080", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("--server %q: plain http only to this computer (127.0.0.1); use https for another host", raw)
		}
	default:
		return "", fmt.Errorf("--server %q: scheme must be http or https", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func newAPIClient(base string) *apiClient {
	return &apiClient{base: base, cache: map[string][]byte{},
		http: &http.Client{Timeout: apiTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// get fetches one API path. cacheable: a document of a finished evaluation.
func (c *apiClient) get(p string, q url.Values, cacheable bool) ([]byte, error) {
	u := c.base + "/api/v1" + p
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	if cacheable {
		c.mu.Lock()
		b, ok := c.cache[u]
		c.mu.Unlock()
		if ok {
			return b, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &toolError{Code: "E-SERVER-UNREACHABLE", Message: "the KubeSeek server does not answer: " + err.Error(),
			Hint: "kubeseek mcp serve keeps a kubectl port-forward to the server; check that the server Pod runs (kubeseek dashboard)"}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBytes+1))
	if err != nil {
		return nil, &toolError{Code: "E-SERVER", Message: err.Error()}
	}
	if len(b) > maxAPIBytes {
		return nil, &toolError{Code: "E-LIMIT", Message: "the server's answer is larger than 64 MiB"}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		json.Unmarshal(b, &e)
		code := "E-SERVER"
		if resp.StatusCode == http.StatusNotFound {
			code = "E-NOT-FOUND"
		}
		msg := e.Error.Message
		if msg == "" {
			msg = resp.Status
		}
		if e.Error.Code != "" {
			msg = e.Error.Code + ": " + msg
		}
		return nil, &toolError{Code: code, Message: msg}
	}
	if cacheable && len(b) <= apiCacheBytes/4 {
		c.mu.Lock()
		if _, ok := c.cache[u]; !ok {
			c.cache[u] = b
			c.order = append(c.order, u)
			c.cached += len(b)
			for len(c.order) > apiCacheSize || c.cached > apiCacheBytes {
				c.cached -= len(c.cache[c.order[0]])
				delete(c.cache, c.order[0])
				c.order = c.order[1:]
			}
		}
		c.mu.Unlock()
	}
	return b, nil
}

func (c *apiClient) getJSON(p string, q url.Values, cacheable bool, v any) error {
	b, err := c.get(p, q, cacheable)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return &toolError{Code: "E-SERVER", Message: "unreadable answer from " + p + ": " + err.Error()}
	}
	return nil
}

// evaluations are the server's evaluations, newest first.
func (c *apiClient) evaluations(limit int) ([]map[string]any, error) {
	var doc struct {
		Evaluations []map[string]any `json:"evaluations"`
	}
	err := c.getJSON("/evaluations", url.Values{"limit": {fmt.Sprint(limit)}}, false, &doc)
	return doc.Evaluations, err
}

// succeeded returns the ids of the newest succeeded evaluations.
func (c *apiClient) succeeded(n int) ([]string, error) {
	evs, err := c.evaluations(100)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range evs {
		// the id goes into later request paths: only the server's id form
		if id, _ := e["id"].(string); e["state"] == "SUCCEEDED" && reEvalID.MatchString(id) {
			ids = append(ids, id)
			if len(ids) == n {
				break
			}
		}
	}
	return ids, nil
}

// evaluation checks an evaluation id; empty means the newest succeeded one.
func (c *apiClient) evaluation(id string) (string, error) {
	if id != "" {
		if !reEvalID.MatchString(id) {
			return "", &invalidParams{msg: fmt.Sprintf("evaluation %q is not an evaluation id like 20261214T025243Z-3d8dad", id)}
		}
		return id, nil
	}
	ids, err := c.succeeded(1)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", &toolError{Code: "E-NOT-FOUND", Message: "the server has no succeeded evaluation", Hint: "start one in the dashboard or wait for the scheduled one"}
	}
	return ids[0], nil
}
