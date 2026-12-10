package ingest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestParseFlags(t *testing.T) {
	_, args := SplitCmdline("/usr/local/bin/kube-apiserver --authorization-mode=Node,RBAC --allow-privileged --secure-port 6443 -v=2 --enable-admission-plugins=NodeRestriction --enable-admission-plugins=PodSecurity")
	f, other := ParseFlags(args, boolFlags)
	if !other {
		t.Fatal("short flag -v must count as another argument")
	}
	if got := f["secure-port"].Values; !reflect.DeepEqual(got, []string{"6443"}) {
		t.Fatalf("separate value: %v", got)
	}
	if got := f["allow-privileged"].Values; !reflect.DeepEqual(got, []string{"true"}) {
		t.Fatalf("bare bool: %v", got)
	}
	v, _ := normalize(kList, f["enable-admission-plugins"])
	if !reflect.DeepEqual(v, []any{"NodeRestriction", "PodSecurity"}) {
		t.Fatalf("repeated list appends: %v", v)
	}
	g, ok := normalize(kMap, &Flag{Values: []string{"A=true,B=false", "B=true"}})
	if !ok || !reflect.DeepEqual(g, map[string]any{"A": true, "B": true}) {
		t.Fatalf("feature gates merge: %v", g)
	}
}

func TestComponentOptions(t *testing.T) {
	v := ComponentOptions(APIServer, "kube-apiserver", strings.Fields(
		"--advertise-address=10.0.0.10 --allow-privileged=true --authorization-mode=Node,RBAC --enable-admission-plugins=NodeRestriction --secure-port=6443 --service-account-issuer=https://kubernetes.default.svc.cluster.local --feature-gates=Foo=true"),
		SourceMirrorPodSpec)
	opts, states := v["options"].(map[string]any), v["option_states"].(map[string]any)
	if !reflect.DeepEqual(opts["authorization-mode"], []any{"Node", "RBAC"}) || opts["secure-port"] != int64(6443) || opts["allow-privileged"] != true ||
		opts["service-account-issuer"] != "https://kubernetes.default.svc.cluster.local" || !reflect.DeepEqual(opts["feature-gates"], map[string]any{"Foo": true}) {
		t.Fatalf("options: %v", opts)
	}
	if states["anonymous-auth"] != "ABSENT_IN_API" || states["authorization-mode"] != "PRESENT" {
		t.Fatalf("states: %v", states)
	}
	if v["other_arguments_present"] != true || v["authentication_config_reference_state"] != "ABSENT_IN_API" {
		t.Fatalf("flags: %v", v)
	}
	bad := ComponentOptions(APIServer, "kube-apiserver", []string{"--secure-port=x"}, SourceMirrorPodSpec)
	if bad["option_states"].(map[string]any)["secure-port"] != "NOT_OBSERVED" {
		t.Fatal("an unparseable value must not be PRESENT")
	}
}

func TestExternalEndpoints(t *testing.T) {
	node := map[string]any{"metadata": map[string]any{"uid": "u1"}, "status": map[string]any{"addresses": []any{
		map[string]any{"type": "InternalIP", "address": "10.0.0.11"}, map[string]any{"type": "Hostname", "address": "w1"}}}}
	lb := map[string]any{"metadata": map[string]any{"uid": "s1", "namespace": "shop", "name": "web"},
		"spec": map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": 443, "protocol": "TCP", "nodePort": 31443}},
			"externalTrafficPolicy": "Cluster", "externalIPs": []any{"198.51.100.7"}},
		"status": map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"ip": "203.0.113.10", "ipMode": "VIP"}}}}}
	kinds := map[string]int{}
	for _, it := range ExternalEndpoints("c", []map[string]any{node}, []map[string]any{lb})["items"].([]any) {
		kinds[str(get(it, "endpoint_kind"))]++
		if get(it, "endpoint_kind") == "LOAD_BALANCER_INGRESS" && get(it, "address", "value") != "203.0.113.10" {
			t.Fatalf("lb ingress: %v", it)
		}
	}
	if !reflect.DeepEqual(kinds, map[string]int{"NODE_ADDRESS": 2, "NODE_PORT": 1, "LOAD_BALANCER_INGRESS": 1, "SERVICE_EXTERNAL_IP": 1}) {
		t.Fatalf("rows: %v", kinds)
	}
}

// Parity with the current collector (B, "두 경로 대조"): the captured
// component options of the given inputs (KUBESEEK_PARITY_INPUTS: input
// directories separated by the path list separator) are rendered back to
// an argument vector and captured again; on the options the collector
// tracks, states and normalized values must be the same.
func TestComponentOptionsParityWithCollector(t *testing.T) {
	dirs := filepath.SplitList(os.Getenv("KUBESEEK_PARITY_INPUTS"))
	fields := legacySample()
	for _, d := range dirs {
		if d == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(d, "supplement.json"))
		if err != nil {
			t.Fatal(err)
		}
		var sup map[string]any
		if err := json.Unmarshal(raw, &sup); err != nil {
			t.Fatal(err)
		}
		for _, it := range list(sup["items"]) {
			f, _ := get(it, "fields", "scenarioCapturedComponentOptions").(map[string]any)
			if str(f["state"]) == "PRESENT" {
				fields = append(fields, f["value"].(map[string]any))
			}
		}
	}
	for _, legacy := range fields {
		comp := str(legacy["component"])
		args := renderArgs(legacy)
		got := ComponentOptions(comp, str(legacy["container"]), args, SourceMirrorPodSpec)
		gs, go_ := got["option_states"].(map[string]any), got["options"].(map[string]any)
		ls, lo := legacy["option_states"].(map[string]any), legacy["options"].(map[string]any)
		for _, k := range sortedKeys(ls) {
			if _, tracked := publicOptions[comp][k]; !tracked {
				t.Errorf("%s: collector tracks %s, the common package does not", comp, k)
				continue
			}
			if gs[k] != ls[k] {
				t.Errorf("%s %s: state %v, collector %v", comp, k, gs[k], ls[k])
			}
			if ls[k] == "PRESENT" && !sameJSON(go_[k], lo[k]) {
				t.Errorf("%s %s: value %v, collector %v", comp, k, go_[k], lo[k])
			}
		}
		for _, k := range []string{"authentication_config_reference_state", "authorization_config_reference_state", "configuration_file_reference_present"} {
			if lv, ok := legacy[k]; ok && lv != nil && !sameJSON(got[k], lv) {
				t.Errorf("%s %s: %v, collector %v", comp, k, got[k], lv)
			}
		}
	}
	t.Logf("compared %d captured option fields", len(fields))
}

// renderArgs writes the collector's normalized options back as flags.
func renderArgs(v map[string]any) []string {
	var out []string
	opts, _ := v["options"].(map[string]any)
	for _, k := range sortedKeys(opts) {
		switch x := opts[k].(type) {
		case []any:
			var parts []string
			for _, p := range x {
				parts = append(parts, strings.TrimSpace(jsonText(p)))
			}
			out = append(out, "--"+k+"="+strings.Join(parts, ","))
		case map[string]any:
			var parts []string
			keys := sortedKeys(x)
			sort.Strings(keys)
			for _, g := range keys {
				parts = append(parts, g+"="+jsonText(x[g]))
			}
			out = append(out, "--"+k+"="+strings.Join(parts, ","))
		default:
			out = append(out, "--"+k+"="+jsonText(x))
		}
	}
	if v["authentication_config_reference_state"] == "PRESENT" {
		out = append(out, "--authentication-config=/etc/kubernetes/authn.yaml")
	}
	if v["authorization_config_reference_state"] == "PRESENT" {
		out = append(out, "--authorization-config=/etc/kubernetes/authz.yaml")
	}
	if v["configuration_file_reference_present"] == true {
		out = append(out, "--config=/etc/kubernetes/component.yaml")
	}
	return out
}

func jsonText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func sameJSON(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// legacySample is the shape an existing collector wrote for a real cluster's
// control plane (always compared, also without input directories).
func legacySample() []map[string]any {
	var out []map[string]any
	for _, s := range []string{
		`{"component":"kube-apiserver","container":"kube-apiserver","authentication_config_reference_state":"ABSENT_IN_API","authorization_config_reference_state":"ABSENT_IN_API","configuration_file_reference_present":false,
		  "options":{"allow-privileged":true,"authorization-mode":["Node","RBAC"],"enable-admission-plugins":["NodeRestriction"],"secure-port":6443,"service-account-issuer":"https://kubernetes.default.svc.cluster.local"},
		  "option_states":{"admission-control":"ABSENT_IN_API","admission-control-config-file":"ABSENT_IN_API","allow-privileged":"PRESENT","anonymous-auth":"ABSENT_IN_API","api-audiences":"ABSENT_IN_API","authorization-mode":"PRESENT","bind-address":"ABSENT_IN_API","default-not-ready-toleration-seconds":"ABSENT_IN_API","default-unreachable-toleration-seconds":"ABSENT_IN_API","disable-admission-plugins":"ABSENT_IN_API","enable-admission-plugins":"PRESENT","feature-gates":"ABSENT_IN_API","secure-port":"PRESENT","service-account-issuer":"PRESENT"}}`,
		`{"component":"kube-controller-manager","container":"kube-controller-manager","configuration_file_reference_present":false,
		  "options":{"controllers":["*","bootstrapsigner","tokencleaner"],"leader-elect":true,"use-service-account-credentials":true},
		  "option_states":{"controllers":"PRESENT","leader-elect":"PRESENT","use-service-account-credentials":"PRESENT"}}`,
	} {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			panic(err)
		}
		out = append(out, m)
	}
	return out
}
