package config

import (
	"os"
	"strings"
	"testing"
)

// The example in README.md must stay valid.
func TestReadmeExample(t *testing.T) {
	b, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Skip(err)
	}
	s := string(b)
	i := strings.Index(s, "format: kubeseek.siem-config.v1")
	j := strings.Index(s[i:], "```")
	c, err := Parse([]byte(s[i : i+j]))
	if err != nil {
		t.Fatal(err)
	}
	if c.Interval != "10m" || len(c.Filters) != 1 || c.Sources["splunk"]["sourcetype"] != "kube:apiserver:audit" {
		t.Fatalf("%+v", c)
	}
}
