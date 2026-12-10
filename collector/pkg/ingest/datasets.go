package ingest

import (
	"fmt"
	"strings"
)

// Dataset is a snapshot dataset in the common shape (engine/docs/required-data.md).
type Dataset map[string]any

func dataset(clusterID string, sourceRefs []string, items []any) Dataset {
	if items == nil {
		items = []any{}
	}
	return Dataset{"collection": map[string]any{"status": "complete", "coverage": "complete", "scope": "cluster",
		"cluster_id": clusterID, "fields_complete": true, "source_refs": anyList(sourceRefs)}, "items": items}
}

func anyList(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func sourced(state string, value any, source string) map[string]any {
	m := map[string]any{"state": state, "source": source}
	if state == "PRESENT" {
		m["value"] = value
	}
	return m
}

// ExternalEndpoints builds network.external_endpoints (engine/docs/required-data.md)
// from Node and Service API objects with their status.
func ExternalEndpoints(clusterID string, nodeObjs, services []map[string]any) Dataset {
	var items []any
	for _, n := range nodeObjs {
		uid := str(get(n, "metadata", "uid"))
		for i, a := range list(get(n, "status", "addresses")) {
			am, _ := a.(map[string]any)
			typ := str(am["type"])
			item := map[string]any{
				"metadata":      map[string]any{"name": fmt.Sprintf("node:%s:%d", uid, i), "uid": fmt.Sprintf("node:%s:%d", uid, i)},
				"endpoint_kind": "NODE_ADDRESS", "address_type": typ, "node_uid": uid,
				"resolution": map[string]any{"status": "resolved"}, "source_refs": []any{"api:v1/nodes"},
			}
			if typ == "Hostname" || strings.HasSuffix(typ, "DNS") {
				item["hostname"] = sourced("PRESENT", am["address"], SourceAPIObject)
				item["address"] = sourced("NOT_OBSERVED", nil, SourceAPIObject)
			} else {
				item["address"] = sourced("PRESENT", am["address"], SourceAPIObject)
			}
			items = append(items, item)
		}
	}
	for _, s := range services {
		uid := str(get(s, "metadata", "uid"))
		spec, _ := s["spec"].(map[string]any)
		typ := str(spec["type"])
		ref := map[string]any{"apiVersion": "v1", "kind": "Service", "namespace": str(get(s, "metadata", "namespace")),
			"name": str(get(s, "metadata", "name")), "uid": uid}
		etp := str(spec["externalTrafficPolicy"])
		var ports []any
		for _, p := range list(spec["ports"]) {
			pm, _ := p.(map[string]any)
			row := map[string]any{"port": pm["port"], "protocol": pm["protocol"]}
			if np, ok := pm["nodePort"]; ok && (typ == "NodePort" || typ == "LoadBalancer") {
				row["node_port"] = np
			}
			ports = append(ports, row)
		}
		base := func(kind string, i int) map[string]any {
			id := fmt.Sprintf("%s:%s:%d", strings.ToLower(kind), uid, i)
			return map[string]any{"metadata": map[string]any{"name": id, "uid": id}, "endpoint_kind": kind,
				"service_ref": ref, "ports": ports, "external_traffic_policy": etp, "node_uid": nil,
				"resolution": map[string]any{"status": "resolved"}, "source_refs": []any{"api:v1/services"}}
		}
		if typ == "NodePort" || typ == "LoadBalancer" {
			items = append(items, base("NODE_PORT", 0))
		}
		for i, in := range list(get(s, "status", "loadBalancer", "ingress")) {
			im, _ := in.(map[string]any)
			item := base("LOAD_BALANCER_INGRESS", i)
			item["address_type"] = "LoadBalancerIP"
			item["source_ranges"] = spec["loadBalancerSourceRanges"]
			if ip := str(im["ip"]); ip != "" {
				item["address"] = sourced("PRESENT", ip, SourceAPIObject)
			} else {
				item["address"] = sourced("NOT_OBSERVED", nil, SourceAPIObject)
			}
			if h := str(im["hostname"]); h != "" {
				item["hostname"] = sourced("PRESENT", h, SourceAPIObject)
			} else {
				item["hostname"] = sourced("ABSENT", nil, SourceAPIObject)
			}
			item["ip_mode"] = im["ipMode"]
			items = append(items, item)
		}
		for i, ip := range list(spec["externalIPs"]) {
			item := base("SERVICE_EXTERNAL_IP", i)
			item["address"] = sourced("PRESENT", ip, SourceAPIObject)
			items = append(items, item)
		}
	}
	return dataset(clusterID, []string{"api:v1/nodes", "api:v1/services"}, items)
}
