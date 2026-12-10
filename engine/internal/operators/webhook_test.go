package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func TestWebhookMatches(t *testing.T) {
	ix := nsIndex(t, map[string]any{"team": "a"})
	pod := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab",
		"body": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}}}
	rule := func(ops, groups, versions, resources []any, scope string) map[string]any {
		return map[string]any{"operations": ops, "apiGroups": groups, "apiVersions": versions, "resources": resources, "scope": scope}
	}
	podRule := rule([]any{"CREATE"}, []any{""}, []any{"v1"}, []any{"pods"}, "*")
	hook := func(rules []any, extra map[string]any) map[string]any {
		h := map[string]any{"name": "h", "rules": rules}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	cases := []struct {
		name string
		hook map[string]any
		st   facts.State
		want string
	}{
		{"pod rule", hook([]any{podRule}, nil), facts.State{}, "T:webhook_matches"},
		{"wildcards", hook([]any{rule([]any{"*"}, []any{"*"}, []any{"*"}, []any{"*/*"}, "")}, nil), facts.State{}, "T:webhook_matches"},
		{"update only", hook([]any{rule([]any{"UPDATE"}, []any{""}, []any{"v1"}, []any{"pods"}, "*")}, nil), facts.State{}, "F:no_rule_matches"},
		{"subresource only", hook([]any{rule([]any{"*"}, []any{""}, []any{"v1"}, []any{"pods/status"}, "*")}, nil), facts.State{}, "F:no_rule_matches"},
		{"cluster scope", hook([]any{rule([]any{"CREATE"}, []any{""}, []any{"v1"}, []any{"pods"}, "Cluster")}, nil), facts.State{}, "F:no_rule_matches"},
		{"other version", hook([]any{rule([]any{"CREATE"}, []any{""}, []any{"v2"}, []any{"pods"}, "*")}, nil), facts.State{}, "U:rule_version_undecided"},
		{"namespace selector mismatch", hook([]any{podRule}, map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "b"}}}), facts.State{}, "F:namespace_selector_mismatch"},
		{"namespace selector match", hook([]any{podRule}, map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "a"}}}), facts.State{}, "T:webhook_matches"},
		{"namespace relabelled in state", hook([]any{podRule}, map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "a"}}}),
			facts.State{Applied: []map[string]any{{"resource": "namespaces", "name": "lab", "verb": "patch"}}}, "U:namespace_labels_changed_in_state"},
		{"object selector mismatch", hook([]any{podRule}, map[string]any{"objectSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}}}), facts.State{}, "F:object_selector_mismatch"},
		{"match conditions", hook([]any{podRule}, map[string]any{"matchConditions": []any{map[string]any{"name": "c", "expression": "true"}}}), facts.State{}, "U:match_conditions_not_evaluated"},
		// unobserved parts decide nothing
		{"rules not observed", map[string]any{"name": "h", "rules": map[string]any{"$kubeseek_unknown": true}}, facts.State{}, "U:webhook_rules_not_observed"},
		{"one rule not observed", hook([]any{map[string]any{"$kubeseek_partial": true}, podRule}, nil), facts.State{}, "U:webhook_rule_not_observed"},
		{"selector not observed", hook([]any{podRule}, map[string]any{"namespaceSelector": map[string]any{"$kubeseek_unknown": true}}), facts.State{}, "U:webhook_namespaceSelector_not_observed"},
		// pods/* covers the pods resource itself
		{"pods/* covers pods", hook([]any{rule([]any{"CREATE"}, []any{""}, []any{"v1"}, []any{"pods/*"}, "*")}, nil), facts.State{}, "T:webhook_matches"},
	}
	for _, c := range cases {
		v, why := webhookMatches(ix, c.st, c.hook, pod)
		if got := v.Letter() + ":" + why; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// KubeSeek-002/014: a request without api_version. Pods are served in v1
	// only, so a v1 rule matches; a selector that does not match decides
	// even when the rule version stays undecided
	noVersion := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "lab",
		"body": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}}}
	if v, why := webhookMatches(ix, facts.State{}, hook([]any{podRule}, nil), noVersion); v != evaluate.True {
		t.Errorf("pods without api_version against a v1 rule: %s %s", v.Letter(), why)
	}
	other := map[string]any{"verb": "create", "api_group": "example.com", "resource": "widgets", "namespace": "lab"}
	widgetRule := rule([]any{"CREATE"}, []any{"example.com"}, []any{"v1"}, []any{"widgets"}, "*")
	if v, why := webhookMatches(ix, facts.State{}, hook([]any{widgetRule}, nil), other); v.Letter()+":"+why != "U:rule_version_undecided" {
		t.Errorf("unknown served version stays undecided: %s %s", v.Letter(), why)
	}
	mismatch := hook([]any{widgetRule}, map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "b"}}})
	if v, why := webhookMatches(ix, facts.State{}, mismatch, other); v.Letter()+":"+why != "F:namespace_selector_mismatch" {
		t.Errorf("selector mismatch decides over an undecided version: %s %s", v.Letter(), why)
	}
}

func TestWebhookMutationNeedsMutatingWebhook(t *testing.T) {
	oc := testContext(t)
	ctl := map[string]any{"operation": opControlBackend, "name": "cfg", "body": map[string]any{"webhook": "h"}}
	r := webhookMutationApplied(testEnv{oc}, map[string]any{"webhook": map[string]any{"name": "h", "mutating": false},
		"request": map[string]any{}, "control_request": ctl})
	if r.Value != evaluate.False || r.Reason != "webhook_not_mutating" {
		t.Fatalf("got %s %s", r.Value.Letter(), r.Reason)
	}
	r = webhookControlled(testEnv{oc}, map[string]any{"target": map[string]any{"name": "other"}, "request": ctl})
	if r.Value != evaluate.False || r.Reason != "request_targets_other_webhook" {
		t.Fatalf("got %s %s", r.Value.Letter(), r.Reason)
	}
}
