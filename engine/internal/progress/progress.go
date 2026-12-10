// Package progress writes the JSONL progress log and the stderr event
// stream of a run.
package progress

import (
	"bytes"
	"io"
	"os"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Writer fans events out to an optional progress file and stderr.
type Writer struct {
	mu     sync.Mutex
	file   *os.File
	stderr io.Writer
	err    error
}

// Open creates the writer. path may be "" (no progress file, e.g. --out -).
func Open(path string, stderr io.Writer, header map[string]any) (*Writer, error) {
	w := &Writer{stderr: stderr}
	if path == "" {
		return w, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		// separate a previous run's log with a newline before the new header
		buf := make([]byte, 1)
		if _, err := f.ReadAt(buf, st.Size()-1); err == nil && buf[0] != '\n' {
			_, _ = f.Write([]byte("\n"))
		}
	}
	w.file = f
	h := map[string]any{"final_report": false, "format": "kubeseek.scenario-partial.v1", "phase": "header",
		"started_at": time.Now().UTC().Format(time.RFC3339Nano)}
	for k, v := range header {
		h[k] = v
	}
	if err := w.writeFile(h); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

func (w *Writer) writeFile(ev map[string]any) error {
	b, err := wire.Canonical(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := w.file.Write(b); err != nil {
		return err
	}
	return w.file.Sync()
}

// Event writes one event. The `path` body goes to the file only.
func (w *Writer) Event(ev map[string]any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil && w.err == nil {
		w.err = w.writeFile(ev)
	}
	if w.stderr != nil {
		short := make(map[string]any, len(ev))
		for k, v := range ev {
			if k != "path" {
				short[k] = v
			}
		}
		if b, err := wire.Canonical(short); err == nil {
			_, _ = w.stderr.Write(append(b, '\n'))
		}
	}
}

// StderrOnly writes an event to stderr only (terminal performance events).
func (w *Writer) StderrOnly(ev map[string]any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stderr == nil {
		return
	}
	var b bytes.Buffer
	if c, err := wire.Canonical(ev); err == nil {
		b.Write(c)
		b.WriteByte('\n')
		_, _ = w.stderr.Write(b.Bytes())
	}
}

// Err returns the first file write error.
func (w *Writer) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// Close closes the progress file.
func (w *Writer) Close() error {
	if w.file == nil {
		return nil
	}
	return w.file.Close()
}
