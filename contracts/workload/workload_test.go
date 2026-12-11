package workload

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func TestHostAccess(t *testing.T) {
	ctr := func(sc map[string]any) map[string]any {
		return map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": sc}}}
	}
	caps := func(add ...any) map[string]any {
		return ctr(map[string]any{"capabilities": map[string]any{"add": add}})
	}
	cases := []struct {
		name string
		spec map[string]any
		want []string
	}{
		{"none", map[string]any{"containers": []any{map[string]any{"name": "c"}}}, []string{}},
		{"nil", nil, nil},
		{"host namespaces", map[string]any{"hostPID": true, "hostIPC": true, "hostNetwork": true, "hostUsers": false},
			[]string{"hostIPC", "hostNetwork", "hostPID"}},
		{"false is not set", map[string]any{"hostPID": false}, []string{}},
		{"privileged ephemeral container", map[string]any{"ephemeralContainers": []any{map[string]any{"securityContext": map[string]any{"privileged": true}}}},
			[]string{"privileged"}},
		{"hostPath", map[string]any{"volumes": []any{map[string]any{"name": "r", "hostPath": map[string]any{"path": "/"}}}}, []string{"hostPath /"}},
		{"host capabilities", caps("SYS_ADMIN", "cap_net_admin", "NET_RAW"), []string{"capabilities.add NET_ADMIN", "capabilities.add SYS_ADMIN"}},
		{"other capabilities only", caps("NET_BIND_SERVICE", "CHOWN"), []string{}},
		{"hostProcess container", ctr(map[string]any{"windowsOptions": map[string]any{"hostProcess": true}}), []string{"hostProcess"}},
	}
	for _, c := range cases {
		if got := HostAccess(c.spec); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

type obj struct {
	kind, ns, name, uid string
	labels, props       map[string]any
	owner               *Ref
}

func snapshot(objs ...obj) (*observation.Snapshot, map[string]*observation.Resource) {
	s := &observation.Snapshot{ByUID: map[string]*observation.Resource{}}
	by := map[string]*observation.Resource{}
	for _, o := range objs {
		r := &observation.Resource{Labels: o.labels, Properties: o.props, Row: map[string]any{}}
		r.Ref.Kind, r.Ref.Namespace, r.Ref.Name, r.Ref.UID = o.kind, o.ns, o.name, o.uid
		if o.owner != nil {
			r.Row["owner_references"] = []any{
				map[string]any{"kind": "Other", "name": "not-the-controller", "uid": "x"},
				map[string]any{"apiVersion": o.owner.APIVersion, "kind": o.owner.Kind, "name": o.owner.Name, "uid": o.owner.UID, "controller": true},
			}
		}
		s.Resources = append(s.Resources, r)
		s.ByUID[o.uid] = r
		by[o.uid] = r
	}
	return s, by
}

func TestOwnerChainAndInfrastructure(t *testing.T) {
	host := map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "cni"}}}
	plain := map[string]any{"containers": []any{map[string]any{"name": "app"}}}
	snap, by := snapshot(
		obj{kind: "Deployment", ns: "app", name: "web", uid: "d"},
		obj{kind: "ReplicaSet", ns: "app", name: "web-1", uid: "rs", owner: &Ref{Kind: "Deployment", Name: "web", UID: "d"}},
		obj{kind: "Pod", ns: "app", name: "web-1-a", uid: "p", props: map[string]any{"spec": plain}, owner: &Ref{Kind: "ReplicaSet", Name: "web-1", UID: "rs"}},
		// the owner is not in the snapshot: the chain ends at its reference
		obj{kind: "Pod", ns: "app", name: "job-a", uid: "pj", owner: &Ref{Kind: "Job", Name: "job", UID: "missing"}},
		obj{kind: "DaemonSet", ns: "net", name: "cni", uid: "ds", props: map[string]any{"spec": map[string]any{"template": map[string]any{"spec": host}}}},
		obj{kind: "Pod", ns: "net", name: "cni-a", uid: "pc", props: map[string]any{"spec": host}, owner: &Ref{Kind: "DaemonSet", Name: "cni", UID: "ds"}},
		obj{kind: "DaemonSet", ns: "obs", name: "log", uid: "dl", props: map[string]any{"spec": map[string]any{"template": map[string]any{"spec": plain}}}},
		obj{kind: "Pod", ns: "obs", name: "log-a", uid: "pl", props: map[string]any{"spec": plain}, owner: &Ref{Kind: "DaemonSet", Name: "log", UID: "dl"}},
		obj{kind: "Pod", ns: "kube-system", name: "etcd-cp", uid: "pe", labels: map[string]any{"component": "etcd"},
			owner: &Ref{Kind: "Node", Name: "cp", UID: "n"}},
		// a privileged Pod that no DaemonSet owns is an ordinary workload
		obj{kind: "Pod", ns: "app", name: "bare", uid: "pb", props: map[string]any{"spec": host}},
	)
	kinds := func(chain []Ref) []string {
		var out []string
		for _, r := range chain {
			out = append(out, r.Kind+"/"+r.Name)
		}
		return out
	}
	if got := kinds(OwnerChain(snap, by["p"])); !reflect.DeepEqual(got, []string{"Pod/web-1-a", "ReplicaSet/web-1", "Deployment/web"}) {
		t.Fatalf("chain = %v", got)
	}
	if got := kinds(OwnerChain(snap, by["pj"])); !reflect.DeepEqual(got, []string{"Pod/job-a", "Job/job"}) {
		t.Fatalf("chain with a missing owner = %v", got)
	}
	cases := []struct {
		uid, kind, owner string
	}{
		{"pc", InfraDaemonSet, "cni"}, {"pl", "", ""}, {"pe", InfraControlPlane, ""}, {"pb", "", ""}, {"p", "", ""},
	}
	for _, c := range cases {
		kind, owner, _ := NodeInfrastructure(snap, by[c.uid])
		name := ""
		if owner != nil {
			name = owner.Name
		}
		if kind != c.kind || name != c.owner {
			t.Errorf("%s: %q owner %q, want %q %q", c.uid, kind, name, c.kind, c.owner)
		}
	}
	if WorkloadNodeInfrastructure(by["ds"]) != InfraDaemonSet || WorkloadNodeInfrastructure(by["dl"]) != "" ||
		WorkloadNodeInfrastructure(by["pe"]) != InfraControlPlane || WorkloadNodeInfrastructure(by["d"]) != "" {
		t.Fatal("workload node infrastructure")
	}
}
