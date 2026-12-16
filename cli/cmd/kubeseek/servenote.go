package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// While kubeseek serve runs, it leaves a note in the config directory
// (serve/<port>.json): the dashboard's address and the API server of the
// cluster it scans. kubeseek mcp serve reads the notes to find the
// dashboard on this computer of the cluster it is asked about, so an AI
// client reads the same as from a server in the cluster (mcp.go).

type serveNote struct {
	URL    string `json:"url"`
	Server string `json:"server"` // "": a saved collection (--snapshot)
	Data   string `json:"data"`
	PID    int    `json:"pid"`
}

// serveTarget is the API server of the kubeconfig's context (file and
// context "": the usual ones), read from the files.
func (a *app) serveTarget(kubeconfig, context string) string {
	kc := a.kubeConfFiles(kubeconfig)
	if context == "" {
		context = kc.Current
	}
	return kc.server(context)
}

// serveNotes is the folder of the notes.
func (a *app) serveNotes() (string, error) {
	dir, err := configDir(a.getenv)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "serve"), nil
}

// noteServe leaves the note of a dashboard at addr; the function it
// returns takes it away (the folder too when nothing else is in it).
func (a *app) noteServe(addr, server, data string) func() {
	none := func() {}
	dir, err := a.serveNotes()
	if err != nil {
		return none
	}
	u, err := url.Parse(addr)
	if err != nil || u.Port() == "" || os.MkdirAll(dir, 0o700) != nil {
		return none
	}
	p := filepath.Join(dir, u.Port()+".json")
	if abs, err := filepath.Abs(data); err == nil {
		data = abs
	}
	b, _ := json.MarshalIndent(serveNote{URL: addr, Server: server, Data: data, PID: os.Getpid()}, "", "  ")
	if os.WriteFile(p, append(b, '\n'), 0o600) != nil {
		return none
	}
	return func() {
		os.Remove(p)
		os.Remove(dir)
	}
}

// localDashboard is the address of a dashboard on this computer that
// scans the cluster of the kubeconfig's context and answers, the newest
// note first.
func (a *app) localDashboard(kubeconfig, context string) (string, bool) {
	want := a.serveTarget(kubeconfig, context)
	dir, err := a.serveNotes()
	if want == "" || err != nil {
		return "", false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	type found struct {
		url string
		at  time.Time
	}
	var all []found
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var n serveNote
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err != nil || json.Unmarshal(b, &n) != nil {
			continue
		}
		if n.Server == want && n.URL != "" {
			all = append(all, found{n.URL, info.ModTime()})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.After(all[j].at) })
	for _, f := range all {
		if serverAnswers(f.url) {
			return f.url, true
		}
	}
	return "", false
}
