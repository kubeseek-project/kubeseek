package deploy

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// TestSplunkStanzaIsOneLine: whatever the title holds, the stanza header
// stays one line, so the title cannot add settings to savedsearches.conf.
func TestSplunkStanzaIsOneLine(t *testing.T) {
	r := &sigma.Rule{ID: "94930cfd-8c37-51bc-9b44-27b3f24fe225", Title: "x]\r\naction.script = 1 [y", Description: "d", Level: "high"}
	f := splunk([]Item{{Rule: r, Query: &compile.Query{Target: "splunk", Language: "spl", Query: "index=kube_audit"}}}, 600)
	for _, l := range strings.Split(f.Content, "\n") {
		if strings.HasPrefix(l, "action.script") {
			t.Fatalf("title injected a setting:\n%s", f.Content)
		}
	}
	if !strings.Contains(f.Content, "[KubeSeek - x)  action.script = 1 (y]\n") {
		t.Fatalf("stanza header:\n%s", f.Content)
	}
}
