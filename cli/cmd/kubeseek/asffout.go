package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ASFF output is what AWS Security Hub takes as it is. A document holds
// only {"Findings": [...]}, the request of BatchImportFindings, so
//
//	aws securityhub batch-import-findings --cli-input-json file://FILE --region REGION
//
// imports it; what the export counts goes to stderr (asffSummary).
// BatchImportFindings takes at most 100 findings a call: written to a file
// (-o FILE), more are split into FILE, FILE-2, FILE-3 … (the number before
// the extension), 100 each, and each file's import command is printed. To
// stdout they stay one document, with a warning: the dashboard server reads
// stdout and gives the file as it is.

const asffBatch = 100

func init() {
	for k, v := range asffOutMessages {
		messages[k] = v
	}
}

var asffOutMessages = map[string][2]string{
	"asff_sum_paths": {"ASFF: %d findings (one per path that holds), %d of them suppressed; evaluation %s, cluster %s",
		"ASFF: 항목 %d건(성립 경로 하나에 한 건), 그중 억제 %d건 · 평가 %s · 클러스터 %s"},
	"asff_sum_checks": {"ASFF: %d findings (one per check and object), %d of them suppressed; evaluation %s, cluster %s",
		"ASFF: 항목 %d건(점검×객체 하나에 한 건), 그중 억제 %d건 · 평가 %s · 클러스터 %s"},
	"asff_sum_excluded":   {"  Paths that are no findings: FALSE %d, UNKNOWN %d", "  항목으로 내보내지 않은 경로: 성립 안 함(F) %d개, 판단 불가(U) %d개"},
	"asff_sum_results":    {"  Results exported: %s", "  내보낸 결과: %s"},
	"asff_sum_infra":      {"  Node infrastructure objects left out: %d", "  뺀 노드 인프라 객체: %d개"},
	"asff_sum_cut":        {"  Findings whose related requirements were cut to ASFF's 32: %d", "  관련 요구사항이 ASFF 한도 32개로 잘린 항목: %d건"},
	"asff_sum_checks_sha": {"  checks.json sha256 %s", "  checks.json sha256 %s"},
	"asff_sum_exc_sha":    {"  Exceptions file sha256 %s", "  예외 파일 sha256 %s"},
	"asff_files": {"Wrote %d files of at most 100 findings (BatchImportFindings takes 100 a call):",
		"BatchImportFindings는 한 번에 100건까지 받으므로 파일 %d개에 100건씩 나눠 썼습니다:"},
	"asff_file":     {"  %s: %d findings", "  %s: %d건"},
	"asff_upload":   {"To import into Security Hub (AWS CLI):", "Security Hub에 올리려면(AWS CLI):"},
	"asff_upload_n": {"To import into Security Hub (AWS CLI), one command per file:", "Security Hub에 올리려면(AWS CLI) 파일마다 한 번씩:"},
	"asff_none":     {"No findings: nothing to import into Security Hub.", "항목이 없어 Security Hub에 올릴 것이 없습니다."},
	"w_asff_stdout_many": {"%d findings in one document, but BatchImportFindings takes at most 100 a call: write them with -o FILE to get files of 100 and their import commands",
		"항목 %d건을 한 문서로 썼지만 BatchImportFindings는 한 번에 100건까지 받습니다. -o 파일로 쓰면 100건씩 나눠 쓰고 올리는 명령도 알려 줍니다"},
	"w_asff_stale": {"%s is left from an earlier export and is not part of this one: delete it before importing",
		"%s는 이전 내보내기에서 남은 파일이라 이번 결과가 아닙니다. 올리기 전에 지우세요"},
}

// orDash is s, or "-" when it is empty.
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// asffDoc is a document of ASFF findings, BOM-less UTF-8 JSON.
func asffDoc[T any](fs []T) ([]byte, error) {
	if fs == nil {
		fs = []T{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(struct {
		Findings []T `json:"Findings"`
	}{fs})
	return b.Bytes(), err
}

// asffPart is the name of part i (from 1) of output: output itself, then
// output with -i before its extension.
func asffPart(output string, i int) string {
	if i == 1 {
		return output
	}
	ext := filepath.Ext(output)
	return strings.TrimSuffix(output, ext) + fmt.Sprintf("-%d", i) + ext
}

// asffImport is the AWS CLI command that imports file.
func asffImport(file, region string) string {
	return commandLine([]string{"aws", "securityhub", "batch-import-findings", "--cli-input-json", "file://" + file, "--region", region})
}

// readASFF is the findings of an ASFF document.
func readASFF(doc []byte) ([]json.RawMessage, error) {
	var d struct {
		Findings []json.RawMessage `json:"Findings"`
	}
	err := json.Unmarshal(doc, &d)
	return d.Findings, err
}

// asffStdout writes an ASFF document to stdout, warning when it holds
// more than one BatchImportFindings call takes.
func (a *app) asffStdout(doc []byte) error {
	if _, err := a.stdout.Write(doc); err != nil {
		return err
	}
	if fs, err := readASFF(doc); err == nil && len(fs) > asffBatch {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_asff_stdout_many", len(fs)))
	}
	return nil
}

// asffFiles writes an ASFF document to output, split into files of
// asffBatch findings when it holds more, and prints the files and the
// command that imports each into region.
func (a *app) asffFiles(output string, doc []byte, region string) error {
	fs, err := readASFF(doc)
	if err != nil {
		return err
	}
	var parts [][]byte
	if len(fs) <= asffBatch {
		parts = [][]byte{doc}
	} else {
		for i := 0; i < len(fs); i += asffBatch {
			part, err := asffDoc(fs[i:min(i+asffBatch, len(fs))])
			if err != nil {
				return err
			}
			parts = append(parts, part)
		}
	}
	names := make([]string, len(parts))
	for i, part := range parts {
		names[i] = asffPart(output, i+1)
		if err := writeAtomic(names[i], part); err != nil {
			return err
		}
	}
	// parts an earlier, larger export left: not this export's
	for i := len(parts) + 1; ; i++ {
		stale := asffPart(output, i)
		if _, err := os.Stat(stale); err != nil {
			break
		}
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_asff_stale", stale))
	}
	if len(fs) == 0 {
		fmt.Fprintln(a.stderr, a.t("asff_none"))
		return nil
	}
	if len(parts) > 1 {
		fmt.Fprintln(a.stderr, a.tf("asff_files", len(parts)))
		for i, name := range names {
			fmt.Fprintln(a.stderr, a.tf("asff_file", name, min(asffBatch, len(fs)-i*asffBatch)))
		}
		fmt.Fprintln(a.stderr, a.t("asff_upload_n"))
	} else {
		fmt.Fprintln(a.stderr, a.t("asff_upload"))
	}
	for _, name := range names {
		fmt.Fprintln(a.stderr, "  "+asffImport(name, region))
	}
	return nil
}

// asffOut writes an ASFF document where -o says: stdout without one.
func (a *app) asffOut(output string, doc []byte, region string) error {
	if output == "" || output == "-" {
		return a.asffStdout(doc)
	}
	return a.asffFiles(output, doc, region)
}
