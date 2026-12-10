package replay

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// KindBaseline labels events from an organisation's own audit log export.
// They are assumed benign; a match is reported as a candidate false positive.
const KindBaseline = "baseline"

// rng is a small deterministic generator (xorshift64*).
type rng struct{ s uint64 }

func (r *rng) next() uint64 {
	r.s ^= r.s >> 12
	r.s ^= r.s << 25
	r.s ^= r.s >> 27
	return r.s * 2685821657736338717
}
func (r *rng) intn(n int) int { return int(r.next() % uint64(n)) }
func (r *rng) pick(xs []string) string {
	return xs[r.intn(len(xs))]
}

type tmpl struct {
	name   string
	kind   string
	perDay int
	gen    func(r *rng) variantEvent
}

type variantEvent struct {
	user, verb, group, res, sub, ns, name, agent string
	code                                         int
	body                                         map[string]any
}

var (
	nodes      = []string{"system:node:ip-10-0-1-11", "system:node:ip-10-0-2-12", "system:node:ip-10-0-3-13"}
	appNS      = []string{"prod-app", "payments", "dev", "monitoring", "kube-system"}
	saNames    = []string{"default", "payments-api", "frontend", "worker", "prometheus"}
	podNames   = []string{"payments-7d9f", "frontend-5c8b", "worker-0", "worker-1", "api-6f4d"}
	secretName = []string{"payments-db", "tls-frontend", "registry-pull", "worker-token", "api-keys"}
)

const (
	agentKCM     = "kube-controller-manager/v1.31.2 (linux/amd64) kubernetes/5864a46/system:serviceaccount:kube-system:"
	agentKubelet = "kubelet/v1.31.2 (linux/amd64) kubernetes/5864a46"
	agentOp      = "controller-runtime/v0.19.0"
)

func podBody(sa string, extra map[string]any) map[string]any {
	spec := map[string]any{"serviceAccountName": sa, "containers": []any{map[string]any{"name": "app", "image": "registry.example.com/app:1.4.2"}}}
	for k, v := range extra {
		spec[k] = v
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"generateName": "app-"}, "spec": spec}
}

// The baseline models one day of a mid-size cluster: kubelets, controllers,
// operators, GitOps, monitoring, CI and a few humans. Lookalikes are
// legitimate uses of attacker techniques (an engineer's kubectl exec, a node
// debug pod) that any behaviour rule will also fire on.
var templates = []tmpl{
	{"kubelet projected token", KindNoise, 240, func(r *rng) variantEvent {
		return variantEvent{user: r.pick(nodes), verb: "create", res: "serviceaccounts", sub: "token", ns: r.pick(appNS), name: r.pick(saNames), code: 201, agent: agentKubelet}
	}},
	{"kubelet secret volume", KindNoise, 200, func(r *rng) variantEvent {
		return variantEvent{user: r.pick(nodes), verb: "get", res: "secrets", ns: r.pick(appNS), name: r.pick(secretName), agent: agentKubelet}
	}},
	{"kubelet configmap volume", KindNoise, 150, func(r *rng) variantEvent {
		return variantEvent{user: r.pick(nodes), verb: "get", res: "configmaps", ns: r.pick(appNS), name: "kube-root-ca.crt", agent: agentKubelet}
	}},
	{"kubelet pod status", KindNoise, 120, func(r *rng) variantEvent {
		return variantEvent{user: r.pick(nodes), verb: "patch", res: "pods", sub: "status", ns: r.pick(appNS), name: r.pick(podNames), agent: agentKubelet}
	}},
	{"leader election", KindNoise, 300, func(r *rng) variantEvent {
		u := r.pick([]string{"system:kube-controller-manager", "system:kube-scheduler"})
		return variantEvent{user: u, verb: "update", group: "coordination.k8s.io", res: "leases", ns: "kube-system", name: u[7:], agent: agentKCM + "leader-election"}
	}},
	{"replicaset controller creates pods", KindNoise, 60, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:kube-system:replicaset-controller", verb: "create", res: "pods", ns: r.pick(appNS[:3]), code: 201, agent: agentKCM + "replicaset-controller", body: podBody(r.pick(saNames), nil)}
	}},
	{"deployment controller", KindNoise, 30, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:kube-system:deployment-controller", verb: r.pick([]string{"create", "update"}), group: "apps", res: "replicasets", ns: r.pick(appNS[:3]), name: "app-6f4d", agent: agentKCM + "deployment-controller"}
	}},
	{"job and cronjob controllers", KindNoise, 40, func(r *rng) variantEvent {
		if r.intn(2) == 0 {
			return variantEvent{user: "system:serviceaccount:kube-system:job-controller", verb: "create", res: "pods", ns: "payments", code: 201, agent: agentKCM + "job-controller", body: podBody("worker", nil)}
		}
		return variantEvent{user: "system:serviceaccount:kube-system:cronjob-controller", verb: "create", group: "batch", res: "jobs", ns: "payments", code: 201, agent: agentKCM + "cronjob-controller"}
	}},
	{"scheduler binds pods", KindNoise, 80, func(r *rng) variantEvent {
		return variantEvent{user: "system:kube-scheduler", verb: "create", res: "pods", sub: "binding", ns: r.pick(appNS), name: r.pick(podNames), code: 201, agent: "kube-scheduler/v1.31.2"}
	}},
	{"endpointslice controller", KindNoise, 100, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:kube-system:endpointslice-controller", verb: "update", group: "discovery.k8s.io", res: "endpointslices", ns: r.pick(appNS), name: "app-xk2p9", agent: agentKCM + "endpointslice-controller"}
	}},
	{"cert-manager secrets", KindNoise, 60, func(r *rng) variantEvent {
		v := r.pick([]string{"get", "get", "list", "watch", "update"})
		e := variantEvent{user: "system:serviceaccount:cert-manager:cert-manager", verb: v, res: "secrets", ns: r.pick(appNS[:3]), name: "tls-frontend", agent: agentOp}
		if v == "list" || v == "watch" {
			e.name = ""
		}
		return e
	}},
	{"external-secrets sync", KindNoise, 20, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:external-secrets:external-secrets", verb: r.pick([]string{"create", "update"}), res: "secrets", ns: r.pick(appNS[:3]), name: "api-keys", agent: agentOp}
	}},
	{"argo cd sync", KindNoise, 46, func(r *rng) variantEvent {
		u := "system:serviceaccount:argocd:argocd-application-controller"
		switch r.intn(6) {
		case 0:
			return variantEvent{user: u, verb: "patch", group: "rbac.authorization.k8s.io", res: "rolebindings", ns: r.pick(appNS[:3]), name: "app-readers", agent: "argocd-controller/v2.13"}
		case 1:
			return variantEvent{user: u, verb: "patch", res: "configmaps", ns: r.pick(appNS[:3]), name: "app-config", agent: "argocd-controller/v2.13"}
		}
		return variantEvent{user: u, verb: "patch", group: "apps", res: "deployments", ns: r.pick(appNS[:3]), name: "payments", agent: "argocd-controller/v2.13"}
	}},
	{"prometheus discovery", KindNoise, 60, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:monitoring:prometheus", verb: r.pick([]string{"list", "watch"}), res: r.pick([]string{"pods", "services", "endpoints"}), agent: "prometheus/2.54"}
	}},
	{"prometheus kubelet metrics via proxy", KindNoise, 120, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:monitoring:prometheus", verb: "get", res: "nodes", sub: "proxy", name: r.pick(nodes)[12:], agent: "prometheus/2.54"}
	}},
	{"kube-state-metrics", KindNoise, 40, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:monitoring:kube-state-metrics", verb: r.pick([]string{"list", "watch"}), res: r.pick([]string{"pods", "deployments", "secrets", "nodes", "jobs"}), agent: "kube-state-metrics/v2.13"}
	}},
	{"CNI agent", KindNoise, 50, func(r *rng) variantEvent {
		return variantEvent{user: "system:serviceaccount:kube-system:calico-node", verb: r.pick([]string{"get", "patch"}), res: "nodes", name: r.pick(nodes)[12:], agent: "calico-node"}
	}},
	{"CI deployer", KindNoise, 35, func(r *rng) variantEvent {
		u := "system:serviceaccount:ci:deployer"
		switch r.intn(4) {
		case 0:
			return variantEvent{user: u, verb: "create", res: "configmaps", ns: "payments", name: "release-notes", code: 201, agent: kubectl}
		case 1:
			return variantEvent{user: u, verb: "create", group: "batch", res: "jobs", ns: "payments", name: "db-migrate", code: 201, agent: kubectl}
		}
		return variantEvent{user: u, verb: "patch", group: "apps", res: "deployments", ns: "payments", name: "payments", agent: kubectl}
	}},
	{"engineers reading", KindNoise, 65, func(r *rng) variantEvent {
		u := r.pick([]string{"alice@example.com", "bob@example.com"})
		switch r.intn(3) {
		case 0:
			return variantEvent{user: u, verb: "get", res: "pods", sub: "log", ns: "dev", name: r.pick(podNames), agent: kubectl}
		case 1:
			return variantEvent{user: u, verb: "get", group: "apps", res: "deployments", ns: "dev", name: "frontend", agent: kubectl}
		}
		return variantEvent{user: u, verb: "list", res: "pods", ns: "dev", agent: kubectl}
	}},
	{"anonymous internet scan (denied)", KindNoise, 10, func(r *rng) variantEvent {
		return variantEvent{user: "system:anonymous", verb: r.pick([]string{"get", "list"}), res: r.pick([]string{"pods", "secrets", "namespaces"}), code: 403, agent: "Go-http-client/1.1"}
	}},
	// Lookalikes: legitimate use of attacker techniques.
	{"engineer exec into a dev pod", KindLookalike, 4, func(r *rng) variantEvent {
		return variantEvent{user: "alice@example.com", verb: "get", res: "pods", sub: "exec", ns: "dev", name: r.pick(podNames), code: 101, agent: kubectl}
	}},
	{"engineer port-forward", KindLookalike, 3, func(r *rng) variantEvent {
		return variantEvent{user: "bob@example.com", verb: "get", res: "pods", sub: "portforward", ns: "dev", name: r.pick(podNames), code: 101, agent: kubectl}
	}},
	{"SRE node debug pod", KindLookalike, 1, func(r *rng) variantEvent {
		return variantEvent{user: "sre@example.com", verb: "create", res: "pods", ns: "default", name: "node-debugger-ip-10-0-1-11", code: 201, agent: kubectl,
			body: podBody("default", map[string]any{"hostPID": true, "hostNetwork": true, "volumes": []any{map[string]any{"name": "host-root", "hostPath": map[string]any{"path": "/"}}}})}
	}},
	{"platform admin grants a team role", KindLookalike, 2, func(r *rng) variantEvent {
		return variantEvent{user: "platform-admin@example.com", verb: "create", group: "rbac.authorization.k8s.io", res: "rolebindings", ns: "dev", name: "team-edit", code: 201, agent: kubectl}
	}},
	{"admin reads a secret", KindLookalike, 2, func(r *rng) variantEvent {
		return variantEvent{user: "platform-admin@example.com", verb: "get", res: "secrets", ns: "payments", name: "payments-db", agent: kubectl}
	}},
}

// BenignOptions sizes the synthetic baseline.
type BenignOptions struct {
	Scale int // multiplies per-day counts; default 1
	// Day selects an independent draw of the same cluster (0 = the tuning
	// day, 1 = the held-out day scores are reported on).
	Day int
}

// Benign returns one synthetic day of benign cluster activity.
func Benign(opt BenignOptions) []*Labelled {
	if opt.Scale <= 0 {
		opt.Scale = 1
	}
	r := &rng{s: 0x9e3779b97f4a7c15 ^ uint64(opt.Day+1)*0xbf58476d1ce4e5b9}
	var out []*Labelled
	for ti, t := range templates {
		n := t.perDay * opt.Scale
		for i := 0; i < n; i++ {
			ve := t.gen(r)
			at := Base.Add(time.Duration(r.intn(86400)) * time.Second).Add(time.Duration(r.intn(1000)) * time.Millisecond)
			v := variant{name: t.name, verb: ve.verb, group: ve.group, resource: ve.res, sub: ve.sub, code: ve.code, agent: ve.agent, body: ve.body}
			if v.code == 0 {
				v.code = 200
			}
			if v.sub == "" {
				v.sub = "-"
			}
			req := &Request{Namespace: ve.ns, Name: ve.name}
			ev := buildEvent(v, req, ve.user, "", at, fmt.Sprintf("benign-d%d", opt.Day), fmt.Sprint(ti), fmt.Sprint(i), t.name)
			if ve.ns == "" {
				obj := ev["objectRef"].(map[string]any)
				delete(obj, "namespace")
			}
			ev["sourceIPs"] = []any{fmt.Sprintf("10.0.%d.%d", 1+ti%3, 10+r.intn(200))}
			out = append(out, &Labelled{ID: ev["auditID"].(string), Kind: t.kind, Variant: t.name, Actor: ve.user, Event: normalize(ev)})
		}
	}
	SortEvents(out)
	return out
}

// ReadBaseline reads an NDJSON audit log export (one audit event per line,
// max 200k events, 64 KiB per line). Events keep their own auditID; a missing
// one is replaced by a stable id.
func ReadBaseline(rd io.Reader) ([]*Labelled, error) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	var out []*Labelled
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		if len(out) >= 200000 {
			return nil, fmt.Errorf("baseline has more than 200000 events")
		}
		ev, err := eval.DecodeEvent(b)
		if err != nil {
			return nil, fmt.Errorf("baseline line %d: %w", line, err)
		}
		// Elastic and other shippers nest the audit event; accept the common shapes.
		if k, ok := ev["kubernetes"].(map[string]any); ok {
			if a, ok := k["audit"].(map[string]any); ok {
				ev = a
			}
		}
		id, _ := ev["auditID"].(string)
		if id == "" {
			id = sigma.UUIDv5(sigma.NamespaceKubeSeek, fmt.Sprintf("baseline|%d|%s", line, b))
			ev["auditID"] = id
		}
		u := ""
		if um, ok := ev["user"].(map[string]any); ok {
			u, _ = um["username"].(string)
		}
		out = append(out, &Labelled{ID: id, Kind: KindBaseline, Variant: "baseline", Actor: u, Event: ev})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	return out, nil
}

// SplitBaseline splits baseline events into a tuning half and a held-out half
// (alternating, so both halves cover the whole export period).
func SplitBaseline(evs []*Labelled) (tune, holdout []*Labelled) {
	for i, e := range evs {
		if i%2 == 0 {
			tune = append(tune, e)
		} else {
			holdout = append(holdout, e)
		}
	}
	return tune, holdout
}
