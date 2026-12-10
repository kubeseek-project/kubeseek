package chain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Start is when replayed chains begin: after the benign days, so chain
// instances never share a time window with the corpus they are mixed into.
var Start = replay.Base.Add(72 * time.Hour)

// Slot is the time each replayed instance gets (longer than any timespan the
// generator uses by default, so instances never overlap).
const Slot = 40 * time.Minute

// StepGap separates the steps of one instance.
const StepGap = 90 * time.Second

// Instance is one replay of a chain inside one workload.
type Instance struct {
	ID        string `json:"instance"`
	RuleID    string `json:"rule_id"`
	Kind      string `json:"kind"` // chain | decoy
	Variant   string `json:"variant"`
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Pod       string `json:"pod"`
	// DecoyPod is where a decoy runs every step after the first.
	DecoyPod string `json:"decoy_pod,omitempty"`
	Start    string `json:"start"`
	// Variants names the steps that use a non-primary client or runtime variant.
	Variants []string `json:"step_variants,omitempty"`
}

// Kinds of replayed events.
const (
	KindChain = "chain"
	KindDecoy = "decoy"
)

// Synthesize replays one chain plan. Each audit replay chain of the path
// (primary and client variants) becomes one instance in its own namespace;
// one decoy instance runs the first step in one workload and every other
// step in a second workload of the same namespace, which must not fire.
// slot is the first free time slot; it returns the next one.
func Synthesize(p Plan, ruleID string, at *replay.Attack, c *rt.Catalog, slot int) ([]Instance, []*Event, int) {
	byChain := map[string]map[string]*replay.Labelled{}
	var chains []string
	for _, e := range at.Events {
		if e.Chain == "" || e.Chain == "standalone" || !replay.IsAttack(e.Kind) {
			continue
		}
		if byChain[e.Chain] == nil {
			byChain[e.Chain] = map[string]*replay.Labelled{}
			chains = append(chains, e.Chain)
		}
		byChain[e.Chain][e.Step] = e
	}
	sort.Slice(chains, func(i, j int) bool { return chainOrder(chains[i]) < chainOrder(chains[j]) })
	if len(chains) == 0 {
		chains = []string{"primary"}
	}
	primary := byChain["primary"]
	// Only chains that differ on a step of this plan add a new instance.
	var use []string
	seen := map[string]bool{}
	for _, ch := range chains {
		var sig []string
		for _, s := range p.Steps {
			if s.Telemetry != rt.CoveredAudit {
				continue
			}
			if e := byChain[ch][s.StepID]; e != nil {
				sig = append(sig, e.Variant)
			}
		}
		k := strings.Join(sig, "|")
		if !seen[k] {
			seen[k] = true
			use = append(use, ch)
		}
	}
	var insts []Instance
	var evs []*Event
	mk := func(kind, ch string, vi int) {
		ns := fmt.Sprintf("ks-chain-%s", strings.ToLower(fmt.Sprintf("%x", slot)))
		in := Instance{ID: ruleID + "/" + kind + "/" + ch, RuleID: ruleID, Kind: kind, Variant: ch, Namespace: ns,
			Start: Start.Add(time.Duration(slot) * Slot).Format(time.RFC3339)}
		t := Start.Add(time.Duration(slot) * Slot)
		slot++
		res := "deployments"
		var anchorName string
		for _, s := range p.Steps {
			if s.Key == fields.EntityObjectRef {
				if e := pick(byChain[ch], primary, s.StepID); e != nil {
					res = str(e.Event, "objectRef", "resource")
					anchorName = str(e.Event, "objectRef", "name")
				}
				break
			}
		}
		in.Workload = anchorName
		if in.Workload == "" {
			in.Workload = "ks-chain-app"
		}
		in.Pod = podFor(res, in.Workload, in.ID)
		if kind == KindDecoy {
			in.DecoyPod = podFor("deployments", "ks-decoy-sidecar", in.ID)
		}
		for i, s := range p.Steps {
			pod := in.Pod
			if kind == KindDecoy && i > 0 {
				pod = in.DecoyPod
			}
			id := sigma.UUIDv5(sigma.NamespaceKubeSeek, "chain|"+in.ID+"|"+s.StepID)
			ev := &Event{ID: id, Time: t, Kind: kind, Instance: in.ID}
			switch s.Telemetry {
			case rt.CoveredRuntime:
				f, vname, ok := c.ChainFields(s.RuleKey, vi, ns, pod)
				if !ok {
					continue
				}
				if e := c.Actions[s.RuleKey]; e != nil && len(e.Attack) > 0 && vname != e.Attack[0].Name && kind == KindChain {
					in.Variants = append(in.Variants, s.StepID+" "+vname)
				}
				ev.Telemetry, ev.Data = fields.Runtime, rt.NestFields(f)
			default:
				src := pick(byChain[ch], primary, s.StepID)
				if src == nil {
					continue
				}
				if src.Kind != replay.KindPrimary && kind == KindChain {
					in.Variants = append(in.Variants, s.StepID+" "+src.Variant)
				}
				a := clone(src.Event)
				a["auditID"] = id
				a["requestReceivedTimestamp"] = t.UTC().Format("2006-01-02T15:04:05.000000Z")
				a["stageTimestamp"] = t.Add(40 * time.Millisecond).UTC().Format("2006-01-02T15:04:05.000000Z")
				switch s.Key {
				case fields.EntityObjectRef:
					obj, _ := a["objectRef"].(map[string]any)
					if obj == nil {
						obj = map[string]any{}
						a["objectRef"] = obj
					}
					obj["namespace"] = ns
					if obj["resource"] == "pods" {
						obj["name"] = pod
					} else {
						obj["name"] = in.Workload
					}
				case fields.EntityToken:
					sa := "ks-replay-stolen"
					if u := str(a, "user", "username"); strings.HasPrefix(u, "system:serviceaccount:") {
						if parts := strings.Split(u, ":"); len(parts) == 4 && parts[3] != "" {
							sa = parts[3]
						}
					}
					a["user"] = map[string]any{
						"username": "system:serviceaccount:" + ns + ":" + sa,
						"uid":      sigma.UUIDv5(sigma.NamespaceKubeSeek, "sa|"+ns+"|"+sa),
						"groups":   []any{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"},
						"extra": map[string]any{
							fields.PodNameExtra:                      []any{pod},
							"authentication.kubernetes.io/pod-uid":   []any{sigma.UUIDv5(sigma.NamespaceKubeSeek, "pod|"+ns+"|"+pod)},
							"authentication.kubernetes.io/node-name": []any{"ks-replay-node"},
						},
					}
				}
				ev.Telemetry, ev.Data = fields.Audit, a
			}
			evs = append(evs, ev)
			t = t.Add(StepGap)
		}
		insts = append(insts, in)
	}
	for i, ch := range use {
		mk(KindChain, ch, i)
	}
	mk(KindDecoy, "primary", 0)
	return insts, evs, slot
}

func chainOrder(name string) int {
	if name == "primary" {
		return 0
	}
	var n int
	fmt.Sscanf(name, "variant-%d", &n)
	return n
}

func pick(ch, primary map[string]*replay.Labelled, step string) *replay.Labelled {
	if e := ch[step]; e != nil {
		return e
	}
	return primary[step]
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	out, _ := eval.DecodeEvent(b)
	return out
}

// suffix returns n deterministic characters of the generated-name alphabet.
func suffix(seed string, n int) string {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(seed); i++ {
		h ^= uint64(seed[i])
		h *= 1099511628211
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = fields.SafeAlphabet[h%uint64(len(fields.SafeAlphabet))]
		h = h/uint64(len(fields.SafeAlphabet)) + uint64(i)*7919 + 1
	}
	return string(b)
}

// podFor names the pod a workload's controller would create.
func podFor(resource, workload, seed string) string {
	switch resource {
	case "pods":
		return workload
	case "statefulsets":
		return workload + "-0"
	case "jobs", "daemonsets":
		return workload + "-" + suffix(seed+"p", 5)
	case "cronjobs":
		return workload + "-29481120-" + suffix(seed+"p", 5)
	}
	return workload + "-" + suffix(seed+"h", 9) + "-" + suffix(seed+"p", 5)
}

// Score is the replay result of one chain rule.
type Score struct {
	Instances     int      `json:"instances"`
	Detected      int      `json:"detected"`
	Recall        float64  `json:"recall"`
	Missed        []string `json:"missed_variants,omitempty"`
	Decoys        int      `json:"decoys"`
	DecoysFired   int      `json:"decoys_fired"`
	OtherAlerts   int      `json:"alerts_outside_replayed_chains"`
	OtherEntities []string `json:"other_entities,omitempty"`
}

// ScoreRule evaluates a chain rule on the mixed corpus and labels its alerts.
func ScoreRule(r *sigma.Rule, insts []Instance, matches []eval.SeqMatch) *Score {
	s := &Score{}
	fired := map[string]bool{}
	for _, m := range matches {
		fired[m.Key] = true
	}
	known := map[string]bool{}
	for _, in := range insts {
		if in.RuleID != r.ID {
			continue
		}
		hit := false
		for k := range fired {
			if strings.HasPrefix(k, in.Namespace+"/") {
				hit = true
			}
		}
		if in.Kind == KindDecoy {
			s.Decoys++
			if hit {
				s.DecoysFired++
			}
		} else {
			s.Instances++
			if hit {
				s.Detected++
			} else {
				m := in.Variant
				if len(in.Variants) > 0 {
					m += " (" + strings.Join(in.Variants, "; ") + ")"
				}
				s.Missed = append(s.Missed, m)
			}
		}
	}
	for k := range fired {
		if strings.HasPrefix(k, "ks-chain-") {
			known[k] = true
		}
	}
	for k := range fired {
		if !known[k] {
			s.OtherAlerts++
			s.OtherEntities = append(s.OtherEntities, k)
		}
	}
	sort.Strings(s.OtherEntities)
	if len(s.OtherEntities) > 10 {
		s.OtherEntities = s.OtherEntities[:10]
	}
	if s.Instances > 0 {
		s.Recall = float64(s.Detected) / float64(s.Instances)
	}
	return s
}
