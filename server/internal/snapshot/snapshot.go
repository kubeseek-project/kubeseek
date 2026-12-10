// Package snapshot reads the parts of a sealed kubeseek.snapshot.v1 that
// the server shows: the objects' identities, labels, owners and a few
// placement fields, and the completeness of each kind. It does not
// interpret the objects for security; that is the engine's job.
package snapshot

import (
	"encoding/json"
	"io"
	"os"
	"sort"
	"strings"
)

// Ref is an owner reference.
type Ref struct {
	APIVersion string `json:"api_version,omitempty"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller,omitempty"`
}

// Asset is one object of the snapshot, without its settings.
type Asset struct {
	UID            string            `json:"uid"`
	Type           string            `json:"type"`
	Kind           string            `json:"kind"`
	APIVersion     string            `json:"api_version"`
	Namespace      string            `json:"namespace,omitempty"`
	Name           string            `json:"name"`
	Labels         map[string]string `json:"labels"`
	Owners         []Ref             `json:"owners"`
	Selector       map[string]string `json:"selector,omitempty"`        // Service spec.selector
	Node           string            `json:"node,omitempty"`            // Pod spec.nodeName
	ServiceAccount string            `json:"service_account,omitempty"` // Pod spec.serviceAccountName
	Version        string            `json:"version,omitempty"`         // Node status.nodeInfo.kubeletVersion

	properties json.RawMessage
}

// Properties are the object's projected settings as the collector kept
// them (Secret values and other excluded fields were never collected).
func (a *Asset) Properties() json.RawMessage { return a.properties }

// Kind is one collected kind and its completeness.
type Kind struct {
	Type       string `json:"type"`
	Kind       string `json:"kind"`
	APIVersion string `json:"api_version,omitempty"`
	Namespaced bool   `json:"namespaced"`
	Count      int    `json:"count"`
	Status     string `json:"status"`
	// Reason is the collector's word for a kind it could not read whole
	// (api_not_served, kind_not_served, forbidden, ...), as it wrote it.
	Reason string `json:"reason,omitempty"`
	// Listed is false for kinds whose objects are not in Assets (Events,
	// which the server keeps out of change tracking too).
	Listed bool `json:"listed"`
}

// Snapshot is the read part of a snapshot.
type Snapshot struct {
	ClusterID   string
	CollectedAt string
	Kinds       []Kind
	Assets      []*Asset
	// ExternalEndpoints is the collector's network.external_endpoints
	// dataset as it is (nil when the snapshot has none).
	ExternalEndpoints json.RawMessage
}

type rawResource struct {
	UID        string            `json:"uid"`
	Type       string            `json:"type"`
	Kind       string            `json:"kind"`
	APIVersion string            `json:"api_version"`
	Namespace  *string           `json:"namespace"`
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels"`
	Owners     []struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		UID        string `json:"uid"`
		Controller bool   `json:"controller"`
	} `json:"owner_references"`
	Properties json.RawMessage `json:"properties"`
}

type rawSnapshot struct {
	Format      string `json:"format"`
	ClusterID   string `json:"cluster_id"`
	CollectedAt string `json:"collected_at"`
	Inventory   struct {
		Collections map[string]struct {
			Count    int    `json:"count"`
			Status   string `json:"status"`
			Reason   string `json:"reason"`
			Selected *struct {
				APIVersion string `json:"api_version"`
				Namespaced bool   `json:"namespaced"`
			} `json:"selected"`
		} `json:"collections"`
		Resources []rawResource `json:"resources"`
	} `json:"inventory"`
	Datasets map[string]json.RawMessage `json:"datasets"`
}

// Unlisted reports whether objects of the type stay out of Assets.
func Unlisted(typ string) bool {
	return typ == "K8S::core::Event" || typ == "K8S::events.k8s.io::Event"
}

// Read reads a snapshot file of at most max bytes.
func Read(path string, max int64) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var raw rawSnapshot
	if err := json.NewDecoder(io.LimitReader(f, max)).Decode(&raw); err != nil {
		return nil, err
	}
	s := &Snapshot{ClusterID: raw.ClusterID, CollectedAt: raw.CollectedAt, ExternalEndpoints: raw.Datasets["network.external_endpoints"]}
	for typ, c := range raw.Inventory.Collections {
		k := Kind{Type: typ, Kind: kindOf(typ), Count: c.Count, Status: c.Status, Reason: c.Reason, Listed: !Unlisted(typ)}
		if c.Selected != nil {
			k.APIVersion, k.Namespaced = c.Selected.APIVersion, c.Selected.Namespaced
		}
		s.Kinds = append(s.Kinds, k)
	}
	sort.Slice(s.Kinds, func(i, j int) bool { return s.Kinds[i].Type < s.Kinds[j].Type })
	for _, r := range raw.Inventory.Resources {
		if Unlisted(r.Type) {
			continue
		}
		a := &Asset{UID: r.UID, Type: r.Type, Kind: r.Kind, APIVersion: r.APIVersion, Name: r.Name, Labels: r.Labels,
			Owners: []Ref{}, properties: r.Properties}
		if r.Namespace != nil {
			a.Namespace = *r.Namespace
		}
		if a.Labels == nil {
			a.Labels = map[string]string{}
		}
		for _, o := range r.Owners {
			a.Owners = append(a.Owners, Ref{APIVersion: o.APIVersion, Kind: o.Kind, Name: o.Name, UID: o.UID, Controller: o.Controller})
		}
		placement(a, r.Properties)
		s.Assets = append(s.Assets, a)
	}
	return s, nil
}

// placement fills the few fields the asset views need to place an object.
func placement(a *Asset, props json.RawMessage) {
	if len(props) == 0 {
		return
	}
	var p struct {
		Spec struct {
			Selector           json.RawMessage `json:"selector"`
			NodeName           string          `json:"nodeName"`
			ServiceAccountName string          `json:"serviceAccountName"`
		} `json:"spec"`
		Status struct {
			NodeInfo struct {
				KubeletVersion string `json:"kubeletVersion"`
			} `json:"nodeInfo"`
		} `json:"status"`
	}
	if json.Unmarshal(props, &p) != nil {
		return
	}
	switch a.Kind {
	case "Service":
		var sel map[string]string
		if json.Unmarshal(p.Spec.Selector, &sel) == nil && len(sel) > 0 {
			a.Selector = sel
		}
	case "Pod":
		a.Node, a.ServiceAccount = p.Spec.NodeName, p.Spec.ServiceAccountName
	case "Node":
		a.Version = p.Status.NodeInfo.KubeletVersion
	}
}

// kindOf is the last part of a type "K8S::group::Kind".
func kindOf(typ string) string {
	if i := strings.LastIndex(typ, "::"); i >= 0 {
		return typ[i+2:]
	}
	return typ
}

// Count is the number of listed objects.
func (s *Snapshot) Count() int { return len(s.Assets) }
