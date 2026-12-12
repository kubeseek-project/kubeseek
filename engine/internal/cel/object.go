package cel

import "github.com/kubeseek-project/kubeseek/contracts/observation"

// ResourceObject builds the CEL `object` map for an inventory resource,
// combining its identity metadata (kind, apiVersion, name, namespace, labels)
// with its projected properties. Following Kubernetes JSON/CEL conventions,
// metadata.labels is set only when labels are present (or withheld).
func ResourceObject(r *observation.Resource) map[string]any {
	obj := make(map[string]any, len(r.Properties)+3)
	for k, v := range r.Properties {
		if k == "metadata" {
			continue
		}
		obj[k] = v
	}
	obj["kind"] = r.Ref.Kind
	obj["apiVersion"] = r.Ref.APIVersion
	md := map[string]any{}
	if propMD, ok := r.Properties["metadata"].(map[string]any); ok {
		for k, v := range propMD {
			md[k] = v
		}
	}
	md["name"] = r.Ref.Name
	if r.Ref.Namespace != "" {
		md["namespace"] = r.Ref.Namespace
	}
	if len(r.Labels) > 0 {
		labels := make(map[string]any, len(r.Labels))
		for k, v := range r.Labels {
			labels[k] = v
		}
		md["labels"] = labels
	}
	obj["metadata"] = md
	return obj
}

// PodObject builds the CEL `object` map for a Pod or a workload's Pod
// template. For a real Pod it keeps the Pod's full ResourceObject. For a
// template unit (a workload with no running Pods) it builds a Pod-shaped
// object using the Pod template's metadata.labels (never the owning
// workload's own labels or status).
func PodObject(r *observation.Resource, spec map[string]any) map[string]any {
	if r.Ref.Kind == "Pod" {
		obj := ResourceObject(r)
		obj["spec"] = spec
		return obj
	}
	md := map[string]any{
		"name": r.Ref.Name,
	}
	if r.Ref.Namespace != "" {
		md["namespace"] = r.Ref.Namespace
	}
	if labels, ok := templateLabels(r); ok {
		md["labels"] = labels
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   md,
		"spec":       spec,
	}
}

// templateLabels extracts the Pod template's metadata.labels from a workload
// resource (spec.jobTemplate.spec.template.metadata.labels for CronJob,
// spec.template.metadata.labels for other built-in workloads). Withheld
// markers are returned verbatim so CEL propagates Unknown.
func templateLabels(r *observation.Resource) (any, bool) {
	var path []string
	if r.Ref.Kind == "CronJob" {
		path = []string{"spec", "jobTemplate", "spec", "template", "metadata", "labels"}
	} else {
		path = []string{"spec", "template", "metadata", "labels"}
	}
	var cur any = r.Properties
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true {
			return m, true
		}
		v, exists := m[k]
		if !exists {
			return nil, false
		}
		cur = v
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return nil, false
	}
	if m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true {
		return m, true
	}
	if len(m) == 0 {
		return nil, false
	}
	labels := make(map[string]any, len(m))
	for k, v := range m {
		labels[k] = v
	}
	return labels, true
}
