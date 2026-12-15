package eval

import (
	"encoding/json"
	"testing"
)

func TestPathsBySeverity(t *testing.T) {
	var d Digest
	_ = json.Unmarshal([]byte(`{"paths": [
		{"scenario": "KubeSeek-001", "path": "p001", "value": "TRUE"},
		{"scenario": "KubeSeek-001", "path": "p002", "value": "TRUE"},
		{"scenario": "KubeSeek-002", "path": "p001", "value": "TRUE"},
		{"scenario": "KubeSeek-003", "path": "p001", "value": "TRUE"},
		{"scenario": "KubeSeek-004", "path": "p001", "value": "FALSE"}
	]}`), &d)
	rec := []byte(`{"path_results": [
		{"path_id": "KubeSeek-001/p001", "impact": {"severity": "CRITICAL"}},
		{"path_id": "kubeseek-001/P002", "impact": {"severity": "low"}},
		{"path_id": "KubeSeek-002/p001", "impact": {"severity": "SEVERE"}},
		{"path_id": "KubeSeek-004/p001", "impact": {"severity": "HIGH"}}
	]}`)
	got, err := pathsBySeverity(&d, rec)
	if err != nil {
		t.Fatal(err)
	}
	// a severity outside the four and a TRUE path without a result count as NONE; FALSE paths not at all
	want := map[string]int{"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 1, "NONE": 2}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s = %d, want %d (%v)", k, got[k], n, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("keys %v", got)
	}
	if _, err := pathsBySeverity(&d, []byte("{")); err == nil {
		t.Error("a broken recommendation counted")
	}
}
