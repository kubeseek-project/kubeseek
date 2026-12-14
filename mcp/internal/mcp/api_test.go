package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An id from the server goes into later request paths: one not of the
// server's form is skipped, never requested.
func TestAPIServerIDsChecked(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"evaluations":[{"id":"../../exceptions","state":"SUCCEEDED"},{"id":"20261214T025243Z-3d8dad","state":"SUCCEEDED"}]}`))
	}))
	defer ts.Close()
	ids, err := newAPIClient(ts.URL).succeeded(5)
	if err != nil || len(ids) != 1 || ids[0] != "20261214T025243Z-3d8dad" {
		t.Fatalf("ids %v err %v", ids, err)
	}
}

// The cache keeps at most apiCacheBytes, and no single document over a
// quarter of it.
func TestAPICacheBudget(t *testing.T) {
	hits := map[string]int{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		n := apiCacheBytes/5 + 1 // five do not fit
		if r.URL.Path == "/api/v1/huge" {
			n = apiCacheBytes/4 + 1
		}
		w.Write([]byte(strings.Repeat("x", n)))
	}))
	defer ts.Close()
	c := newAPIClient(ts.URL)
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e", "/f", "/huge", "/huge"} {
		if _, err := c.get(p, nil, true); err != nil {
			t.Fatal(err)
		}
	}
	if c.cached > apiCacheBytes || len(c.order) != 4 || c.order[0] != c.base+"/api/v1/c" {
		t.Fatalf("cached %d order %v", c.cached, c.order)
	}
	if hits["/api/v1/huge"] != 2 {
		t.Fatalf("huge document cached: %v", hits)
	}
}
