package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastProgress(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "report.json.progress.jsonl")
	if p := lastProgress(file); p != nil {
		t.Fatalf("no file: %+v", *p)
	}
	// a long path line pushes the start of the file out of the tail that is read
	long := `{"completed_paths":3,"total_paths":9,"phase":"path_completed","path":{"note":"` + strings.Repeat("x", 300<<10) + `"}}`
	body := `{"completed_paths":1,"total_paths":9}` + "\n" + long + "\n" +
		`{"completed_paths":4,"total_paths":9,"phase":"model_started"}` + "\n" + `{"completed_paths":5,"tot` // still being written
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := lastProgress(file); p == nil || *p != (Progress{CompletedPaths: 4, TotalPaths: 9}) {
		t.Fatalf("got %+v, want 4/9 from the last complete line", p)
	}
	if err := os.WriteFile(file, []byte(`{"completed_paths":2,"total_paths":1}`+"\n"+`{"phase":"started"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := lastProgress(file); p != nil {
		t.Fatalf("an impossible or missing count is no progress: %+v", *p)
	}
}
