// Package fixtures holds labelled Kubernetes audit events per engine action:
// positives must match the action's rule, negatives must not.
package fixtures

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed data/*.jsonl
var data embed.FS

// Case is one labelled event.
type Case struct {
	Name   string         `json:"name"`
	Expect bool           `json:"expect"`
	Event  map[string]any `json:"event"`
}

// For returns the fixtures for an engine action (nil if none).
func For(action string) ([]Case, error) {
	if strings.ContainsAny(action, "/\\.") {
		return nil, fmt.Errorf("bad action name")
	}
	b, err := data.ReadFile("data/" + action + ".jsonl")
	if err != nil {
		return nil, nil
	}
	var out []Case
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.UseNumber()
		var c Case
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("fixture %s: %w", action, err)
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

// Actions lists actions that have fixtures.
func Actions() []string {
	ents, _ := data.ReadDir("data")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".jsonl"))
	}
	sort.Strings(out)
	return out
}
