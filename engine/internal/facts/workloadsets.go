package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() { Register("facts.workload_sets", workloadSets) }

// workloadSets implements facts.workload_sets: the observed normal
// workloads whose running pods share nodes with an attacker's executions.
// One row per top-level owner (the controller reached through controller
// owner references: a Deployment through its ReplicaSet, a CronJob through
// its Job) and one per pod without a controller. A row lists the running
// member pods and the nodes they run on; members whose run state is
// unresolved are counted, never dropped silently.
func workloadSets(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	type set struct {
		owner      *observation.Resource
		members    []any
		nodes      map[string]map[string]any
		unresolved int
	}
	sets := map[string]*set{}
	var order []string
	for _, pod := range env.Index.Kind("Pod") {
		if PodTerminating(pod) {
			continue
		}
		running, live := podRunSummary(pod)
		if !live {
			continue
		}
		owner := topOwner(env, pod)
		key := owner.Ref.Kind + "/" + owner.Ref.Namespace + "/" + owner.Ref.Name + "/" + owner.Ref.UID
		s := sets[key]
		if s == nil {
			s = &set{owner: owner, nodes: map[string]map[string]any{}}
			sets[key] = s
			order = append(order, key)
		}
		if !running {
			s.unresolved++
			continue
		}
		s.members = append(s.members, pod.Ref.Wire())
		if n := env.Index.Find("Node", "", strOf(get(PodSpec(pod), "nodeName"))); n != nil {
			s.nodes[n.Ref.UID] = n.Ref.Wire()
		} else {
			s.unresolved++
		}
	}
	sort.Strings(order)
	var rows []map[string]any
	for _, key := range order {
		s := sets[key]
		var nodes []any
		var uids []string
		for u := range s.nodes {
			uids = append(uids, u)
		}
		sort.Strings(uids)
		for _, u := range uids {
			nodes = append(nodes, s.nodes[u])
		}
		o := s.owner.Ref
		rows = append(rows, map[string]any{
			"kind": "WorkloadSet",
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "WorkloadSet",
				"namespace": o.Namespace, "name": o.Kind + "/" + o.Name, "uid": "workloadset:" + o.UID},
			"workload_ref": o.Wire(), "namespace": o.Namespace,
			"members": nonNil(s.members), "node_refs": nonNil(nodes), "members_unresolved": int64(s.unresolved),
		})
	}
	for _, k := range []string{"Pod", "Node", "ReplicaSet", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}

// topOwner follows controller owner references to the top-level observed
// owner; an owner that is not observed ends the walk at the last observed
// object.
func topOwner(env *Env, r *observation.Resource) *observation.Resource {
	cur := r
	for i := 0; i < 8; i++ {
		refs, _ := cur.Row["owner_references"].([]any)
		var next *observation.Resource
		for _, x := range refs {
			om, _ := x.(map[string]any)
			if om["controller"] != true {
				continue
			}
			if o := env.Ctx.Snapshot.ByUID[strOf(om["uid"])]; o != nil {
				next = o
			}
		}
		if next == nil {
			return cur
		}
		cur = next
	}
	return cur
}
