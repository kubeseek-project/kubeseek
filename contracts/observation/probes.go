package observation

import (
	"fmt"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// AdmissionProbesFormat identifies an admission probe result document: the
// outcome of server-side dry-run Pod creates (dryRun=All) sent to the
// cluster's API server by `scenario-engine probe-admission`. A dry run runs
// the whole admission chain without persisting anything, so each probe
// observes whether Pod Security exempts the probed (namespace, RuntimeClass,
// user) combination — the AdmissionConfiguration itself cannot be collected
// on managed control planes.
const AdmissionProbesFormat = "kubeseek.admission-probes.v1"

// Probe results.
const (
	ProbeAllowed       = "ALLOWED"       // the violating Pod was admitted
	ProbeDenied        = "DENIED"        // admission rejected it
	ProbeIndeterminate = "INDETERMINATE" // the probe could not decide (errors, dry-run unsupported)
)

// AdmissionProbe is one dry-run Pod create.
type AdmissionProbe struct {
	Namespace    string
	RuntimeClass string // "" for none
	User         string // the username the request was sent as (impersonated or the prober's own)
	EnforceLabel string // the namespace's pod-security.kubernetes.io/enforce label when probed ("" unset)
	Profile      string // the probe Pod's violation profile ("privileged")
	Result       string
	DeniedBy     string // "PodSecurity" when the Pod Security admission denied it
	Message      string
}

// AdmissionProbes is a loaded probe document.
type AdmissionProbes struct {
	SHA256    string
	ClusterID string
	Probes    []AdmissionProbe
}

// LoadAdmissionProbes reads a probe document for the snapshot's cluster.
func LoadAdmissionProbes(path string, snap *Snapshot) (*AdmissionProbes, error) {
	v, raw, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		return nil, inputErr("admission_probes_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("admission_probes_invalid: document is not an object")
	}
	p, err := ParseAdmissionProbes(doc)
	if err != nil {
		return nil, err
	}
	if snap != nil && p.ClusterID != snap.ClusterID {
		return nil, inputErr("admission_probes_cluster_mismatch: probes for %q, snapshot of %q", p.ClusterID, snap.ClusterID)
	}
	p.SHA256 = wire.SHA256Hex(raw)
	return p, nil
}

// ParseAdmissionProbes validates a probe document.
func ParseAdmissionProbes(doc map[string]any) (*AdmissionProbes, error) {
	if doc["format"] != AdmissionProbesFormat {
		return nil, inputErr("admission_probes_invalid: format must be %s", AdmissionProbesFormat)
	}
	cid, _ := doc["cluster_id"].(string)
	if cid == "" {
		return nil, inputErr("admission_probes_invalid: cluster_id missing")
	}
	list, ok := doc["probes"].([]any)
	if !ok {
		return nil, inputErr("admission_probes_invalid: probes must be a list")
	}
	out := &AdmissionProbes{ClusterID: cid}
	for i, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, inputErr("admission_probes_invalid: probe %d is not an object", i)
		}
		s := func(k string) string { x, _ := m[k].(string); return x }
		p := AdmissionProbe{Namespace: s("namespace"), RuntimeClass: s("runtime_class"), User: s("user"),
			EnforceLabel: s("enforce_label"), Profile: s("profile"), Result: s("result"), DeniedBy: s("denied_by"), Message: s("message")}
		switch {
		case p.Namespace == "" || p.User == "":
			return nil, inputErr("admission_probes_invalid: probe %d needs namespace and user", i)
		case p.Profile != "privileged":
			return nil, inputErr("admission_probes_invalid: probe %d has unsupported profile %q", i, p.Profile)
		}
		switch p.Result {
		case ProbeAllowed, ProbeDenied, ProbeIndeterminate:
		default:
			return nil, inputErr("admission_probes_invalid: probe %d has unsupported result %q", i, p.Result)
		}
		out.Probes = append(out.Probes, p)
	}
	return out, nil
}

// AttachAdmissionProbes binds probe results to the context; they become part
// of the context digest.
func (c *Context) AttachAdmissionProbes(p *AdmissionProbes) {
	c.AdmissionProbes = p
	c.ContextSHA = wire.MustDigest(map[string]any{"context": c.ContextSHA, "admission_probes": p.SHA256})
}

// FindAdmissionProbe returns the probe of a (namespace, RuntimeClass, user)
// combination.
func (c *Context) FindAdmissionProbe(namespace, runtimeClass, user string) (AdmissionProbe, bool) {
	if c == nil || c.AdmissionProbes == nil {
		return AdmissionProbe{}, false
	}
	for _, p := range c.AdmissionProbes.Probes {
		if p.Namespace == namespace && p.RuntimeClass == runtimeClass && p.User == user {
			return p, true
		}
	}
	return AdmissionProbe{}, false
}

func (p AdmissionProbe) String() string {
	return fmt.Sprintf("%s/%s/%s=%s", p.Namespace, p.RuntimeClass, p.User, p.Result)
}
