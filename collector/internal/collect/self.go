package collect

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Self is the identity KubeSeek itself runs as inside the cluster: the
// namespace and ServiceAccount of its own Pod, as the Pod's environment
// gives them (downward API). It is never guessed from object names.
//
// Its objects are real cluster objects and by default stay in the
// snapshot. The snapshot names them (collector.self) so a report can show
// the connections that start from KubeSeek's own identity apart from the
// rest; the verdicts do not change.
//
// With Exclude they leave the snapshot instead, together with the
// bindings that grant the identity alone. The collections that held them
// stay COMPLETE although they no longer are, and paths through KubeSeek's
// own permissions disappear from the report; collector.self counts what
// left so the snapshot still says so.
type Self struct {
	Namespace, ServiceAccount string
	Exclude                   bool
}

// podServiceAccount is the ServiceAccount a Pod spec runs as ("default"
// when the spec names none).
func podServiceAccount(spec any) string {
	if sa := str(get(spec, "serviceAccountName")); sa != "" {
		return sa
	}
	if sa := str(get(spec, "serviceAccount")); sa != "" {
		return sa
	}
	return "default"
}

// runsAsSelf: obj is one of the objects that carry the self identity: the
// ServiceAccount itself, or a Pod, Job, CronJob, Deployment or ReplicaSet
// in the self namespace whose Pod spec runs as it (the scan runs as a
// CronJob, the in-cluster dashboard server as a Deployment).
func (s *Self) runsAsSelf(group, kind string, obj map[string]any) bool {
	if str(get(obj, "metadata", "namespace")) != s.Namespace {
		return false
	}
	switch {
	case group == "" && kind == "ServiceAccount":
		return str(get(obj, "metadata", "name")) == s.ServiceAccount
	case group == "" && kind == "Pod":
		return podServiceAccount(get(obj, "spec")) == s.ServiceAccount
	case group == "batch" && kind == "Job", group == "apps" && (kind == "Deployment" || kind == "ReplicaSet"):
		return podServiceAccount(get(obj, "spec", "template", "spec")) == s.ServiceAccount
	case group == "batch" && kind == "CronJob":
		return podServiceAccount(get(obj, "spec", "jobTemplate", "spec", "template", "spec")) == s.ServiceAccount
	}
	return false
}

// grantsSelfOnly: obj is a RoleBinding or ClusterRoleBinding whose every
// subject is the self ServiceAccount. A binding that also grants someone
// else stays whole: dropping or editing it would misstate their access.
func (s *Self) grantsSelfOnly(group, kind string, obj map[string]any) bool {
	if group != "rbac.authorization.k8s.io" || (kind != "RoleBinding" && kind != "ClusterRoleBinding") {
		return false
	}
	subjects := asList(obj["subjects"])
	for _, raw := range subjects {
		if str(get(raw, "kind")) != "ServiceAccount" || str(get(raw, "name")) != s.ServiceAccount ||
			str(get(raw, "namespace")) != s.Namespace {
			return false
		}
	}
	return len(subjects) > 0
}

// excludeSelf removes the self objects and self-only bindings from the
// collected lists, before anything is built from them, and returns the
// count per kind.
func excludeSelf(s *Self, cols []*collected) map[string]any {
	out := map[string]any{}
	for _, c := range cols {
		if !c.lr.Complete {
			continue
		}
		kept := c.lr.Items[:0:0]
		n := 0
		for _, obj := range c.lr.Items {
			if s.runsAsSelf(c.t.Group, c.t.Kind, obj) || s.grantsSelfOnly(c.t.Group, c.t.Kind, obj) {
				n++
				continue
			}
			kept = append(kept, obj)
		}
		if n > 0 {
			c.lr.Items = kept
			out[c.t.Kind] = wire.NewInt(int64(n))
		}
	}
	return out
}

// selfRecord is the snapshot's collector.self: the identity and the uids of
// the collected objects that carry it.
func selfRecord(s *Self, cols []*collected) map[string]any {
	principals := []any{}
	var uids []string
	for _, c := range cols {
		if !c.lr.Complete {
			continue
		}
		for _, obj := range c.lr.Items {
			if s.runsAsSelf(c.t.Group, c.t.Kind, obj) {
				uids = append(uids, str(get(obj, "metadata", "uid")))
			}
		}
	}
	sort.Strings(uids)
	for _, u := range uids {
		principals = append(principals, u)
	}
	return map[string]any{"namespace": s.Namespace, "service_account": s.ServiceAccount,
		"handling": "marked", "principals": wire.Clone(principals)}
}
