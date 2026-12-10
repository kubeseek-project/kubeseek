package sigma

import (
	"testing"
)

func TestRuleIDMatchesSpec(t *testing.T) {
	got := RuleID("detection", "builtin:scenario-022", "p001", []string{"sig-02-read_secret"})
	if got != "9d362249-ef91-50d3-bc12-0afe7f395653" {
		t.Fatalf("rule id = %s", got)
	}
	if ns := UUIDv5("6ba7b811-9dad-11d1-80b4-00c04fd430c8", "urn:kubeseek:sigma:v1"); ns != NamespaceKubeSeek {
		t.Fatalf("namespace = %s", ns)
	}
}

func TestParseEmitRoundTrip(t *testing.T) {
	src := `title: T
id: 9d362249-ef91-50d3-bc12-0afe7f395653
status: experimental
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  sel:
    verb:
      - get
      - list
    objectRef.resource: secrets
    responseStatus.code: 200
  filter_x:
    user.username|startswith: 'system:serviceaccount:kube-system:'
  condition: sel and not 1 of filter_*
level: high
`
	r, issues := Parse([]byte(src))
	if len(issues) > 0 {
		t.Fatalf("issues: %+v", issues)
	}
	out := Emit(r)
	r2, issues := Parse([]byte(out))
	if len(issues) > 0 {
		t.Fatalf("issues after emit: %+v\n%s", issues, out)
	}
	if Emit(r2) != out {
		t.Fatalf("emit not stable:\n%s\n---\n%s", out, Emit(r2))
	}
	e, err := ParseCondition(r.Detection.Condition)
	if err != nil {
		t.Fatal(err)
	}
	x, err := Expand(e, r.Detection.Names())
	if err != nil {
		t.Fatal(err)
	}
	if neg := NegatedRefs(x); !neg["filter_x"] || neg["sel"] {
		t.Fatalf("negated refs wrong: %v", neg)
	}
}

func TestConditionErrors(t *testing.T) {
	for _, c := range []string{"sel |count() > 5", "sel and", "(sel", "1 of", "sel or or x"} {
		if _, err := ParseCondition(c); err == nil {
			t.Errorf("%q: expected error", c)
		}
	}
}
