package report

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Encode returns the stored bytes of a report: canonical JSON plus newline.
func Encode(doc map[string]any) ([]byte, error) {
	b, err := wire.Canonical(doc)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteAtomic writes data to path through a temporary file in the same
// directory: write, Sync, Close, Rename.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".kubeseek-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Publish writes the report JSON and then `<out>.summary.txt`. A summary
// failure is returned even though the JSON may already exist.
//
// The bundle budget (MaxReportBytes) covers the final JSON, the summary,
// the progress log already written and the temporary file that exists
// while the JSON is being written; a previous report at the same path is
// replaced, so it is counted too until the rename.
func Publish(path string, doc map[string]any, in SummaryInputs) error {
	data, err := Encode(doc)
	if err != nil {
		return err
	}
	in.FileSHA = wire.SHA256Hex(data)
	summary := []byte(Summary(doc, in))
	size := func(p string) int64 {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return st.Size()
		}
		return 0
	}
	progressBytes, oldReport, oldSummary := size(path+".progress.jsonl"), size(path), size(path+".summary.txt")
	// peak while the JSON temp file exists, then while the summary temp exists
	peakJSON := int64(len(data)) + oldReport + oldSummary + progressBytes
	peakSummary := int64(len(data)+len(summary)) + oldSummary + progressBytes
	total := peakJSON
	if peakSummary > total {
		total = peakSummary
	}
	if total > MaxReportBytes {
		return fmt.Errorf("report_bundle_too_large: %d bytes exceeds %d", total, MaxReportBytes)
	}
	if err := WriteAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("report_write_failed: %w", err)
	}
	if err := WriteAtomic(path+".summary.txt", summary, 0o644); err != nil {
		return fmt.Errorf("summary_write_failed: %w", err)
	}
	return nil
}

// WriteStdout writes the final JSON to w (the `--out -` mode).
func WriteStdout(w io.Writer, doc map[string]any) error {
	data, err := Encode(doc)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
