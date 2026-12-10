package yamlx

import (
	"strings"
	"testing"
)

func TestParseSigmaLike(t *testing.T) {
	src := `
title: Test rule # comment
id: 9d362249-ef91-50d3-bc12-0afe7f395653
description: >-
  first line
  second line
tags:
  - attack.credential-access
logsource:
  product: kubernetes
detection:
  sel:
    verb:
      - get
      - 'list'
    objectRef.resource: secrets
    responseStatus.code: 200
  filter:
    user.username|startswith: 'system:serviceaccount:kube-system:'
  condition: sel and not filter
fields: [user.username, "sourceIPs"]
list_of_maps:
  - a: 1
    b: two
  - c: "x # not comment"
`
	n, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Get("title").Str(); got != "Test rule" {
		t.Fatalf("title=%q", got)
	}
	if got := n.Get("description").Str(); got != "first line second line" {
		t.Fatalf("description=%q", got)
	}
	verbs, _ := n.Get("detection").Get("sel").Get("verb").Strings()
	if strings.Join(verbs, ",") != "get,list" {
		t.Fatalf("verbs=%v", verbs)
	}
	if v, ok := n.Get("detection").Get("sel").Get("responseStatus.code").Int(); !ok || v != 200 {
		t.Fatalf("code=%v", v)
	}
	if got := n.Get("detection").Get("filter").Get("user.username|startswith").Str(); got != "system:serviceaccount:kube-system:" {
		t.Fatalf("filter=%q", got)
	}
	f, _ := n.Get("fields").Strings()
	if len(f) != 2 || f[1] != "sourceIPs" {
		t.Fatalf("fields=%v", f)
	}
	lm := n.Get("list_of_maps")
	if len(lm.Seq) != 2 || lm.Seq[0].Get("b").Str() != "two" || lm.Seq[1].Get("c").Str() != "x # not comment" {
		t.Fatalf("list_of_maps parsed wrong: %+v", lm.Seq)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"alias":     "a: &x 1\nb: *x\n",
		"aliasval":  "a: *admin*\n",
		"tag":       "a: !!python/object x\n",
		"flowmap":   "a: {b: c}\n",
		"dupkey":    "a: 1\na: 2\n",
		"multidoc":  "a: 1\n---\nb: 2\n",
		"badindent": "a:\n  b: 1\n c: 2\n",
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestQuoteRoundTrip(t *testing.T) {
	values := []string{"system:serviceaccount:kube-system:", "*admin*", "true", "200", "a: b", "x #y", "plain", "it's", "line\nbreak", "- dash", ""}
	for _, v := range values {
		var w Writer
		w.Scalar(0, "k", v)
		n, err := Parse([]byte(w.String()))
		if err != nil {
			t.Fatalf("%q: %v (%s)", v, err, w.String())
		}
		if got := n.Get("k"); got.Kind != ScalarNode || got.Value != v {
			t.Fatalf("round trip %q -> %q (%s)", v, got.Value, w.String())
		}
	}
}

func TestNestedInlineSequences(t *testing.T) {
	src := `references:
  oss_sources:
  - - file: a.py
      line: 65
    - file: b.go
      line: 32
  - - file: c.go
  - - - deep
      - deeper
    - flat
`
	n, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	s := n.Get("references").Get("oss_sources")
	if len(s.Seq) != 3 {
		t.Fatalf("want 3 outer items, got %d", len(s.Seq))
	}
	if len(s.Seq[0].Seq) != 2 || s.Seq[0].Seq[1].Get("file").Str() != "b.go" || s.Seq[0].Seq[0].Get("line").Str() != "65" {
		t.Fatalf("first group parsed wrong: %+v", s.Seq[0])
	}
	if len(s.Seq[1].Seq) != 1 || s.Seq[1].Seq[0].Get("file").Str() != "c.go" {
		t.Fatalf("second group parsed wrong: %+v", s.Seq[1])
	}
	third := s.Seq[2]
	if len(third.Seq) != 2 || len(third.Seq[0].Seq) != 2 || third.Seq[0].Seq[1].Str() != "deeper" || third.Seq[1].Str() != "flat" {
		t.Fatalf("third group parsed wrong: %+v", third)
	}
	deep := strings.Repeat("- ", 200) + "x\n"
	if _, err := Parse([]byte(deep)); err == nil {
		t.Fatal("expected nesting-depth error")
	}
}
