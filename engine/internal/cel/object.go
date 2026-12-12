package cel

import "github.com/kubeseek-project/kubeseek/contracts/observation"

// ResourceObject builds the CEL `object` map for an inventory resource,
// combining its identity metadata (kind, apiVersion, name, namespace, labels)
// with its projected properties.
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
	labels := map[string]any{}
	for k, v := range r.Labels {
		labels[k] = v
	}
	md["labels"] = labels
	obj["metadata"] = md
	return obj
}

// PodObject builds the CEL `object` map for a Pod or a workload's Pod template.
func PodObject(r *observation.Resource, spec map[string]any) map[string]any {
	obj := ResourceObject(r)
	obj["kind"] = "Pod"
	obj["spec"] = spec
	return obj
}
