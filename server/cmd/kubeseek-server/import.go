package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/api"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/launch"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// runImport is `kubeseek-server import`: it stores an existing
// scenario-engine report as a finished evaluation, so the dashboard can show
// it without evaluating again. It goes the way of an ordinary evaluation:
// the input is sealed into the data directory and a runner uploads the
// result through the internal API, which checks it as usual.
// The runner takes the given report instead of running the engine and still
// runs check (unless --checks gives its result), digest, connections, html
// and action-recommendation (unless --recommendations, or the
// action-recommendations.json next to the report, was made from it).
func runImport(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("kubeseek-server import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "data directory of the server; required")
	snapshot := fs.String("snapshot", "", "the snapshot the report was computed from; required")
	supplement := fs.String("supplement", "", "the supplement the report was computed with")
	report := fs.String("report", "", "scenario-engine report (report.json); required")
	checksFile := fs.String("checks", "", "posture check results (checks.json) of the same input and report; without it scenario-engine check runs")
	recFile := fs.String("recommendations", "", "action recommendation (action-recommendations.json) made from the report; default: the one next to the report, if any; without one action-recommendation runs with its default criteria")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *data == "" || *snapshot == "" || *report == "" {
		return errors.New("--data, --snapshot and --report are required")
	}
	abs := func(p string) (string, error) {
		if p == "" {
			return "", nil
		}
		a, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(a); err != nil {
			return "", err
		}
		return a, nil
	}
	snap, err := abs(*snapshot)
	if err != nil {
		return err
	}
	sup, err := abs(*supplement)
	if err != nil {
		return err
	}
	rep, err := abs(*report)
	if err != nil {
		return err
	}
	chk, err := abs(*checksFile)
	if err != nil {
		return err
	}
	rec, err := abs(*recFile)
	if err != nil {
		return err
	}
	runnerArgs := []string{"--report", rep}
	if chk != "" {
		runnerArgs = append(runnerArgs, "--checks", chk)
	}
	if rec != "" {
		runnerArgs = append(runnerArgs, "--recommendations", rec)
	}

	st, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	// eval.New would mark a server's running evaluation as failed
	left, err := st.Unfinished()
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("evaluation %s in %s has not finished: wait for it or stop the server first", left[0].ID, *data)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	lg := log.New(stderr, "", log.LstdFlags)
	m, err := eval.New(eval.Config{Store: st, Source: source.Files{Snapshot: snap, Supplement: sup},
		ServerURL: "http://" + ln.Addr().String(), Log: lg,
		Launcher: launch.Local{Args: runnerArgs}})
	if err != nil {
		ln.Close()
		return err
	}
	h := api.New(api.Config{Version: Version, Store: st, Manager: m, Source: "files", Tools: tools.Finder{}, Log: lg})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	defer m.Close()

	e, err := m.Start(store.Import)
	if err != nil {
		return err
	}
	detail, _ := json.Marshal(map[string]string{"report": filepath.Base(rep)})
	if err := st.Audit(store.AuditRecord{At: time.Now(), Action: "evaluation.import", Target: e.ID, Source: "local", Detail: string(detail)}); err != nil {
		return err
	}
	for m.Busy() != "" {
		time.Sleep(200 * time.Millisecond)
	}
	e, err = st.Get(e.ID)
	if err != nil {
		return err
	}
	if e.State != store.Succeeded {
		return fmt.Errorf("evaluation %s: %s: %s", e.ID, e.State, e.Error)
	}
	fmt.Fprintf(stdout, "imported %s as evaluation %s\n", filepath.Base(rep), e.ID)
	return nil
}
