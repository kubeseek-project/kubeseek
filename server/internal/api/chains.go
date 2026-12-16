package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
)

// errNoChains: the report has no top-level identity_chains (an engine
// before them, or an imported report without them).
var errNoChains = errors.New("no identity chains in the report")

// identityChains serves the report's identity_chains as the engine wrote it
// (contracts/report/identity-chains-v1.json). The server copies it and
// decides nothing.
func (s *server) identityChains(w http.ResponseWriter, r *http.Request) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return
	}
	b, err := s.chains.get(filepath.Join(s.Store.Dir(e.ID), bundle.Report))
	switch {
	case errors.Is(err, errNoChains), errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "no_identity_chains", "the evaluation's report has no identity chains (an engine before them)")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", jsonType)
	_, _ = w.Write(b)
}

// chainCache keeps the identity_chains of the last reports read: a report
// does not change once its evaluation succeeded, and reading one walks a
// file of several MB.
type chainCache struct {
	mu   sync.Mutex
	keys []string
	docs map[string]chainDoc
}

type chainDoc struct {
	mod  time.Time
	size int64
	b    []byte
	err  error
}

const chainCacheSize = 4

func (c *chainCache) get(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if d, ok := c.docs[path]; ok && d.mod.Equal(fi.ModTime()) && d.size == fi.Size() {
		c.mu.Unlock()
		return d.b, d.err
	}
	c.mu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	b, err := topLevel(f, "identity_chains")
	f.Close()
	if err != nil && !errors.Is(err, errNoChains) {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.docs == nil {
		c.docs = map[string]chainDoc{}
	}
	if _, ok := c.docs[path]; !ok {
		c.keys = append(c.keys, path)
		if len(c.keys) > chainCacheSize {
			delete(c.docs, c.keys[0])
			c.keys = c.keys[1:]
		}
	}
	c.docs[path] = chainDoc{mod: fi.ModTime(), size: fi.Size(), b: b, err: err}
	return b, err
}

// topLevel returns one member of a JSON object read from r, as written,
// without holding the other members: errNoChains when the object has no
// such member or its value is null.
func topLevel(r io.Reader, key string) ([]byte, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if t, err := dec.Token(); err != nil {
		return nil, err
	} else if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("report: not a JSON object")
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		if k != key {
			if err := skipValue(dec); err != nil {
				return nil, err
			}
			continue
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, errNoChains
		}
		return raw, nil
	}
	return nil, errNoChains
}

// skipValue reads past the next value, an object or array included.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}
