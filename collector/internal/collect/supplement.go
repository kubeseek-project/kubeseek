package collect

import (
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/collector/pkg/ingest"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Supplement fields: values derived from API objects that the inventory
// projection does not carry as such.

// controlPlaneComponents are the components whose static Pod command line
// is captured (allow-listed flags only, pkg/ingest.ComponentOptions).
var controlPlaneComponents = map[string]bool{
	ingest.APIServer: true, ingest.ControllerManager: true, ingest.Scheduler: true,
}

// componentOptionsField returns the scenarioCapturedComponentOptions field
// of a control plane mirror Pod, or nil. Only the flags pkg/ingest
// allow-lists are kept; the rest of the command line is reduced to the
// fact that other arguments exist.
func componentOptionsField(pod map[string]any) map[string]any {
	md, _ := pod["metadata"].(map[string]any)
	if str(md["namespace"]) != "kube-system" || !isMirror(pod) {
		return nil
	}
	component := str(get(md, "labels", "component"))
	if !controlPlaneComponents[component] {
		return nil
	}
	containers := asList(get(pod, "spec", "containers"))
	var c map[string]any
	for _, raw := range containers {
		if cm, _ := raw.(map[string]any); str(cm["name"]) == component {
			c = cm
		}
	}
	if c == nil && len(containers) == 1 {
		c, _ = containers[0].(map[string]any)
	}
	if c == nil {
		return nil
	}
	var args []string
	for i, a := range append(asList(c["command"]), asList(c["args"])...) {
		s, ok := a.(string)
		if !ok {
			return nil
		}
		if i == 0 && !strings.HasPrefix(s, "-") {
			continue // the executable
		}
		args = append(args, s)
	}
	return ingest.ComponentOptionsField(ingest.ComponentOptions(component, str(c["name"]), args, "MIRROR_POD_SPEC"))
}

// isMirror: the Pod is the API mirror of a static Pod.
func isMirror(pod map[string]any) bool {
	if _, ok := get(pod, "metadata", "annotations", "kubernetes.io/config.mirror").(string); ok {
		return true
	}
	for _, o := range asList(get(pod, "metadata", "ownerReferences")) {
		if str(get(o, "kind")) == "Node" {
			return true
		}
	}
	return false
}

// quotaChargeField returns the scenarioQuotaComputeCharge field of a Pod:
// the inputs of its resource quota charge (container resources, overhead,
// phase, allocated resources of in-place resized containers).
func quotaChargeField(pod map[string]any) map[string]any {
	spec, _ := pod["spec"].(map[string]any)
	status, _ := pod["status"].(map[string]any)
	fields := map[string]any{}
	complete := []any{}
	set := func(key string, v any, present bool) {
		fields[key] = v
		if present {
			complete = append(complete, key)
		}
	}
	// the API returns the whole spec: an absent list or field is known
	// to be absent
	containers := func(key string) {
		var out []any
		for _, raw := range asList(spec[key]) {
			cm, _ := raw.(map[string]any)
			row := map[string]any{"name": cm["name"]}
			for _, k := range []string{"resources", "restartPolicy"} {
				if x, ok := cm[k]; ok {
					row[k] = wire.Clone(x)
				}
			}
			out = append(out, row)
		}
		if out == nil {
			out = []any{}
		}
		set("spec."+key, out, true)
	}
	containers("containers")
	containers("initContainers")
	for _, k := range []string{"overhead", "resources"} {
		set("spec."+k, wire.Clone(spec[k]), true)
	}
	statuses := func(key string) {
		v, present := status[key]
		out := []any{}
		for _, raw := range asList(v) {
			sm, _ := raw.(map[string]any)
			row := map[string]any{"name": sm["name"]}
			for _, k := range []string{"allocatedResources", "resources"} {
				if x, ok := sm[k]; ok {
					row[k] = wire.Clone(x)
				}
			}
			out = append(out, row)
		}
		set("status."+key, out, present)
	}
	statuses("containerStatuses")
	statuses("initContainerStatuses")
	phase, hasPhase := status["phase"]
	set("status.phase", phase, hasPhase)
	qos, hasQoS := status["qosClass"]
	set("status.qosClass", qos, hasQoS)
	dt, _ := get(pod, "metadata", "deletionTimestamp").(string)
	if dt != "" {
		set("metadata.deletionTimestamp", dt, true)
	} else {
		set("metadata.deletionTimestamp", nil, true)
	}
	set("status.resizeInfeasible", resizeInfeasible(status), true)
	return map[string]any{"state": "PRESENT", "value": map[string]any{
		"profile": "kubernetes-pod-quota-charge/v1", "fields": fields, "complete_fields": complete,
		"defaults_inferred": false,
	}}
}

// resizeInfeasible: an in-place resize of the Pod was found infeasible
// (status.resize before 1.33, the PodResizePending condition after).
func resizeInfeasible(status map[string]any) bool {
	if str(status["resize"]) == "Infeasible" {
		return true
	}
	for _, c := range asList(status["conditions"]) {
		if str(get(c, "type")) == "PodResizePending" && str(get(c, "status")) == "True" && str(get(c, "reason")) == "Infeasible" {
			return true
		}
	}
	return false
}

// awsAuthField parses only the mapRoles and mapUsers keys of the
// kube-system/aws-auth ConfigMap, keeping solely rolearn/userarn, username,
// and groups. Other keys and extra fields are discarded; on any parse error
// the content is discarded and reported as a collection gap (NOT_COLLECTED).
func awsAuthField(cm map[string]any) map[string]any {
	if bin, _ := cm["binaryData"].(map[string]any); bin != nil {
		if _, hasRoles := bin["mapRoles"]; hasRoles {
			return map[string]any{"state": "NOT_COLLECTED", "reason": "aws_auth_parse_failed"}
		}
		if _, hasUsers := bin["mapUsers"]; hasUsers {
			return map[string]any{"state": "NOT_COLLECTED", "reason": "aws_auth_parse_failed"}
		}
	}
	data, _ := cm["data"].(map[string]any)
	roles, ok := parseAwsAuthEntries(data, "mapRoles", "rolearn")
	if !ok {
		return map[string]any{"state": "NOT_COLLECTED", "reason": "aws_auth_parse_failed"}
	}
	users, ok := parseAwsAuthEntries(data, "mapUsers", "userarn")
	if !ok {
		return map[string]any{"state": "NOT_COLLECTED", "reason": "aws_auth_parse_failed"}
	}
	return map[string]any{
		"state": "PRESENT",
		"value": map[string]any{
			"profile":   "eks-aws-auth/v1",
			"map_roles": roles,
			"map_users": users,
		},
	}
}

func parseAwsAuthEntries(data map[string]any, dataKey, arnKey string) ([]any, bool) {
	if data == nil {
		return []any{}, true
	}
	raw, exists := data[dataKey]
	if !exists || raw == nil {
		return []any{}, true
	}
	text, ok := raw.(string)
	if !ok {
		return nil, false
	}
	if strings.TrimSpace(text) == "" {
		return []any{}, true
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, false
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return []any{}, true
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, false
	}
	seq := doc.Content[0]
	if seq.Kind == yaml.ScalarNode && seq.Tag == "!!null" {
		return []any{}, true
	}
	if seq.Kind != yaml.SequenceNode {
		return nil, false
	}
	out := make([]any, 0, len(seq.Content))
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode || len(item.Content)%2 != 0 {
			return nil, false
		}
		var arn, username string
		var groups []any
		seen := map[string]bool{}
		for i := 0; i < len(item.Content); i += 2 {
			k, v := item.Content[i], item.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				continue
			}
			switch k.Value {
			case arnKey:
				if seen[arnKey] || v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
					return nil, false
				}
				seen[arnKey] = true
				arn = strings.TrimSpace(v.Value)
			case "username":
				if seen["username"] {
					return nil, false
				}
				seen["username"] = true
				if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
					continue
				}
				if v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
					return nil, false
				}
				username = v.Value
			case "groups":
				if seen["groups"] {
					return nil, false
				}
				seen["groups"] = true
				if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
					continue
				}
				if v.Kind != yaml.SequenceNode {
					return nil, false
				}
				for _, g := range v.Content {
					if g.Kind != yaml.ScalarNode || g.Tag != "!!str" {
						return nil, false
					}
					groups = append(groups, g.Value)
				}
			}
		}
		if arn == "" {
			return nil, false
		}
		if groups == nil {
			groups = []any{}
		}
		out = append(out, map[string]any{
			arnKey:     arn,
			"username": username,
			"groups":   groups,
		})
	}
	return out, true
}
