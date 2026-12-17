package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"
)

// asffBatch is how many findings Security Hub's BatchImportFindings takes in
// one call.
const asffBatch = 100

// writeASFF answers an ASFF export. The CLI writes {"Findings": [...]}, the
// document BatchImportFindings takes (aws securityhub batch-import-findings
// --cli-input-json). Up to asffBatch findings it goes out as it is, as
// base.json; past that, as base.zip holding base.json, base-2.json, ... of
// asffBatch findings each, the way `kubeseek ... --format asff -o FILE` splits
// them, and upload.txt with the command that sends each file. Output of
// another shape goes out as it is.
func writeASFF(w http.ResponseWriter, base, region string, out []byte) {
	var doc struct {
		Findings []json.RawMessage `json:"Findings"`
	}
	if json.Unmarshal(out, &doc) != nil || len(doc.Findings) <= asffBatch {
		w.Header().Set("Content-Type", jsonType)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": base + ".json"}))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	}
	b, err := asffZip(base, region, doc.Findings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": base + ".zip"}))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func asffZip(base, region string, findings []json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	now := time.Now()
	add := func(name string, body []byte) error {
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = f.Write(body)
		return err
	}
	var names []string
	for i := 0; i < len(findings); i += asffBatch {
		part := findings[i:min(i+asffBatch, len(findings))]
		name := base + ".json"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.json", base, i/asffBatch+1)
		}
		body, err := json.Marshal(map[string]any{"Findings": part})
		if err != nil {
			return nil, err
		}
		if err := add(name, append(body, '\n')); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	var note strings.Builder
	fmt.Fprintf(&note, "# 결과 %d건을 %d건씩 파일 %d개로 나눴습니다. Security Hub는 한 번에 %d건까지 받습니다.\n", len(findings), asffBatch, len(names), asffBatch)
	note.WriteString("# 압축을 푼 폴더에서 파일마다 아래 명령을 실행하세요 (AWS CLI v2).\n")
	for _, n := range names {
		fmt.Fprintf(&note, "aws securityhub batch-import-findings --region %s --cli-input-json file://%s\n", region, n)
	}
	if err := add("upload.txt", []byte(note.String())); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
