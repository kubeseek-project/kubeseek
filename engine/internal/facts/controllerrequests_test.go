package facts

import (
	"sort"
	"testing"
)

// Collected inventories keep a workload's Pod template at top
// level (no spec). The controller Pod requests and the owner template are
// read through WorkloadSpec; without an observed replica count or Job status
// only a controller owning an observed Pod is known to replace one.
func TestControllerRequestsFromProjection(t *testing.T) {
	ref := func(kind, name string) map[string]any {
		return map[string]any{"kind": kind, "name": name, "uid": "uid-" + name, "controller": true}
	}
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
		"spec": map[string]any{"serviceAccountName": "web", "containers": []any{map[string]any{"name": "c", "image": "web:1"}}}}
	workload := func(kind, name string, props map[string]any) map[string]any {
		o := obj(kind, "app", name, props)
		o["api_version"] = "apps/v1"
		return o
	}
	live := workload("ReplicaSet", "web-2", map[string]any{"template": tmpl}) // owns a Pod
	old := workload("ReplicaSet", "web-1", map[string]any{"template": tmpl})  // scaled to zero, not observed
	zero := workload("ReplicaSet", "api-1", map[string]any{"spec": map[string]any{"replicas": float64(0), "template": tmpl}})
	full := workload("ReplicaSet", "api-2", map[string]any{"spec": map[string]any{"template": tmpl}}) // replicas defaults to 1
	pod := obj("Pod", "app", "web-2-x", map[string]any{"spec": map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "c"}}},
		"status": running()})
	pod["owner_references"] = []any{ref("ReplicaSet", "web-2")}
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), live, old, zero, full, pod)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	res := controllerPodRequests(env)
	var got []string
	for _, r := range res.Rows {
		got = append(got, strOf(r["target"].(map[string]any)["name"]))
		if get(r, "body", "spec", "serviceAccountName") != "web" {
			t.Fatalf("request body without the template: %+v", r)
		}
	}
	sort.Strings(got)
	if len(got) != 2 || got[0] != "api-2" || got[1] != "web-2" || res.Complete {
		t.Fatalf("controller requests %v (complete %v)", got, res.Complete)
	}
	if s := OwnerTemplate(env, "app", "ReplicaSet", "web-2"); s == nil || s["serviceAccountName"] != "web" {
		t.Fatalf("owner template from the projection: %v", s)
	}
}

// An unobserved part of the template removes the controller's request
// only when a modelled decision may read it (admission, scheduling,
// identity); the request is sent whatever a container's command or
// termination message path is.
func TestControllerRequestUnobservedTemplateParts(t *testing.T) {
	unknown := map[string]any{"$kubeseek_unknown": true}
	cases := []struct {
		name string
		tmpl map[string]any
		want bool
	}{
		{"termination message path", map[string]any{"spec": map[string]any{"serviceAccountName": "web",
			"containers": []any{map[string]any{"name": "c", "command": unknown, "terminationMessagePath": unknown,
				"env": []any{map[string]any{"name": "K", "value": unknown}}}}, "terminationGracePeriodSeconds": unknown}}, true},
		{"deprecated alias with the name observed", map[string]any{"spec": map[string]any{"serviceAccountName": "web", "serviceAccount": unknown,
			"containers": []any{map[string]any{"name": "c"}}}}, true},
		{"deprecated alias only", map[string]any{"spec": map[string]any{"serviceAccount": unknown,
			"containers": []any{map[string]any{"name": "c"}}}}, false},
		{"annotations", map[string]any{"metadata": map[string]any{"annotations": unknown},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}, false},
		{"security context", map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": unknown}}}}, false},
		{"probe", map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "livenessProbe": unknown}}}}, false},
	}
	for _, c := range cases {
		rs := obj("ReplicaSet", "app", "web-1", map[string]any{"spec": map[string]any{"replicas": float64(1), "template": c.tmpl}})
		rs["api_version"] = "apps/v1"
		oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), rs)
		res := controllerPodRequests(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)})
		if got := len(res.Rows) == 1; got != c.want {
			t.Errorf("%s: request kept %v, want %v", c.name, got, c.want)
		}
	}
}

// The controller Pod requests are the controller child requests of the
// observed controller: the StatefulSet's ordinal name and pod-name label, the
// Job's job-name labels, and an owner reference with the controller's UID.
func TestControllerRequestsAreChildRequests(t *testing.T) {
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "db"}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "db:1"}}}}
	sts := obj("StatefulSet", "app", "db", map[string]any{"spec": map[string]any{"replicas": float64(1), "template": tmpl}})
	sts["api_version"] = "apps/v1"
	job := obj("Job", "app", "once", map[string]any{"spec": map[string]any{"template": tmpl}, "status": map[string]any{}})
	job["api_version"] = "batch/v1"
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), sts, job)
	res := controllerPodRequests(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)})
	byOwner := map[string]map[string]any{}
	for _, r := range res.Rows {
		byOwner[strOf(r["target"].(map[string]any)["kind"])] = r
	}
	s, j := byOwner["StatefulSet"], byOwner["Job"]
	if s == nil || j == nil {
		t.Fatalf("controller requests: %v", res.Rows)
	}
	if s["name"] != "db-0" || get(s, "body", "metadata", "labels", "statefulset.kubernetes.io/pod-name") != "db-0" {
		t.Errorf("StatefulSet Pod: %v", get(s, "body", "metadata"))
	}
	if get(j, "body", "metadata", "labels", "job-name") != "once" || get(j, "body", "metadata", "generateName") != "once-" {
		t.Errorf("Job Pod: %v", get(j, "body", "metadata"))
	}
	for kind, r := range byOwner {
		owners := asAnyList(get(r, "body", "metadata", "ownerReferences"))
		if len(owners) != 1 || strOf(owners[0].(map[string]any)["uid"]) == "" ||
			owners[0].(map[string]any)["uid"] != r["target"].(map[string]any)["uid"] {
			t.Errorf("%s Pod owner: %v", kind, owners)
		}
	}
}
