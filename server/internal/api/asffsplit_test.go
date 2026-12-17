package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func asffDoc(n int) []byte {
	f := make([]map[string]string, n)
	for i := range f {
		f[i] = map[string]string{"Id": fmt.Sprintf("f%d", i+1)}
	}
	b, _ := json.Marshal(map[string]any{"Findings": f})
	return b
}

// Up to 100 findings an ASFF export is the CLI's document as it is; past
// that, a zip of 100 findings a file with the command that sends each.
func TestWriteASFF(t *testing.T) {
	for _, n := range []int{0, 100} {
		rec := httptest.NewRecorder()
		writeASFF(rec, "e1-asff", "ap-northeast-2", asffDoc(n))
		if rec.Header().Get("Content-Type") != jsonType || !strings.Contains(rec.Header().Get("Content-Disposition"), "e1-asff.json") ||
			!bytes.Equal(rec.Body.Bytes(), asffDoc(n)) {
			t.Errorf("%d findings: %s %s", n, rec.Header(), rec.Body.Bytes())
		}
	}
	// another shape (an older CLI) goes out as it is
	other := []byte(`{"format":"kubeseek.asff-export.v1","findings":[]}`)
	rec := httptest.NewRecorder()
	writeASFF(rec, "e1-asff", "ap-northeast-2", other)
	if !bytes.Equal(rec.Body.Bytes(), other) {
		t.Errorf("another shape: %s", rec.Body.Bytes())
	}

	rec = httptest.NewRecorder()
	writeASFF(rec, "e1-checks-asff", "ap-northeast-2", asffDoc(250))
	if rec.Header().Get("Content-Type") != "application/zip" || !strings.Contains(rec.Header().Get("Content-Disposition"), "e1-checks-asff.zip") {
		t.Fatalf("250 findings: %s", rec.Header())
	}
	z, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	var order []string
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		files[f.Name] = b
		order = append(order, f.Name)
	}
	if want := "e1-checks-asff.json e1-checks-asff-2.json e1-checks-asff-3.json upload.txt"; strings.Join(order, " ") != want {
		t.Fatalf("files %v, want %s", order, want)
	}
	first := ""
	for i, name := range order[:3] {
		var doc struct {
			Findings []struct {
				ID string `json:"Id"`
			} `json:"Findings"`
		}
		if err := json.Unmarshal(files[name], &doc); err != nil {
			t.Fatal(name, err)
		}
		if want := []int{100, 100, 50}[i]; len(doc.Findings) != want {
			t.Errorf("%s: %d findings, want %d", name, len(doc.Findings), want)
		}
		if i == 2 && doc.Findings[len(doc.Findings)-1].ID != "f250" {
			t.Errorf("the last finding is %s, want f250", doc.Findings[len(doc.Findings)-1].ID)
		}
		if i == 0 {
			first = doc.Findings[0].ID
		}
	}
	if first != "f1" {
		t.Errorf("the first finding is %s, want f1", first)
	}
	note := string(files["upload.txt"])
	for _, name := range order[:3] {
		if !strings.Contains(note, "batch-import-findings --region ap-northeast-2 --cli-input-json file://"+name+"\n") {
			t.Errorf("upload.txt does not send %s:\n%s", name, note)
		}
	}
}
