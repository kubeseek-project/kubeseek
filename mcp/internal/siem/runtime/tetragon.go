package runtime

import (
	"sort"
	"strconv"
	"strings"
)

// Policy is one Tetragon TracingPolicy.
type Policy struct {
	Name  string   `json:"name"`
	Rules []string `json:"rule_keys"`
	YAML  string   `json:"yaml"`
}

// TracingPolicies merges the hooks of the given rules into a few Tetragon
// TracingPolicies. They make Tetragon emit the events the runtime rules need
// (process execution is always reported and needs no policy). Every policy
// only observes: selectors use the Post action, nothing is blocked.
func TracingPolicies(rules []*Rule) []Policy {
	type set struct {
		vals map[string]bool
		keys map[string]bool
	}
	add := func(s *set, key string, vs ...string) {
		for _, v := range vs {
			s.vals[v] = true
		}
		if len(vs) > 0 {
			s.keys[key] = true
		}
	}
	mk := func() *set { return &set{vals: map[string]bool{}, keys: map[string]bool{}} }
	read, write, suffix, ports, sys := mk(), mk(), mk(), mk(), mk()
	for _, r := range rules {
		if !r.Valid || r.Entry == nil {
			continue
		}
		t := r.Entry.Tetragon
		add(read, r.Key, t.FileRead...)
		add(write, r.Key, t.FileWrite...)
		add(suffix, r.Key, t.FileWriteSuffix...)
		for _, p := range t.ConnectPorts {
			add(ports, r.Key, strconv.FormatInt(p, 10))
		}
		add(sys, r.Key, t.Syscalls...)
	}
	var out []Policy
	if len(read.vals) > 0 {
		out = append(out, Policy{Name: "kubeseek-file-read", Rules: sorted(read.keys), YAML: filePolicy("kubeseek-file-read", "Prefix", sorted(read.vals), "4", "MAY_READ")})
	}
	if len(write.vals) > 0 {
		out = append(out, Policy{Name: "kubeseek-file-write", Rules: sorted(write.keys), YAML: filePolicy("kubeseek-file-write", "Prefix", sorted(write.vals), "2", "MAY_WRITE")})
	}
	if len(suffix.vals) > 0 {
		out = append(out, Policy{Name: "kubeseek-file-write-suffix", Rules: sorted(suffix.keys), YAML: filePolicy("kubeseek-file-write-suffix", "Postfix", sorted(suffix.vals), "2", "MAY_WRITE")})
	}
	if len(ports.vals) > 0 {
		ps := sorted(ports.vals)
		sort.Slice(ps, func(i, j int) bool { a, _ := strconv.Atoi(ps[i]); b, _ := strconv.Atoi(ps[j]); return a < b })
		out = append(out, Policy{Name: "kubeseek-connect", Rules: sorted(ports.keys), YAML: connectPolicy(ps)})
	}
	if len(sys.vals) > 0 {
		out = append(out, Policy{Name: "kubeseek-syscalls", Rules: sorted(sys.keys), YAML: syscallPolicy(sorted(sys.vals))})
	}
	return out
}

func sorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func header(name, what string) string {
	return "# KubeSeek runtime telemetry: " + what + ". Observe only (no enforcement).\n" +
		"apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: " + yq(name) + "\n  labels:\n    app.kubernetes.io/managed-by: kubeseek\nspec:\n  kprobes:\n"
}

func valueList(indent string, vs []string) string {
	var b strings.Builder
	for _, v := range vs {
		b.WriteString(indent + "- " + yq(v) + "\n")
	}
	return b.String()
}

func filePolicy(name, op string, vals []string, mask, maskName string) string {
	var b strings.Builder
	b.WriteString(header(name, "file access ("+maskName+") on the paths KubeSeek runtime rules watch"))
	b.WriteString("  - call: \"security_file_permission\"\n    syscall: false\n    return: true\n")
	b.WriteString("    args:\n    - index: 0\n      type: \"file\"\n    - index: 1\n      type: \"int\"\n")
	b.WriteString("    returnArg:\n      index: 0\n      type: \"int\"\n    returnArgAction: \"Post\"\n")
	b.WriteString("    selectors:\n    - matchArgs:\n      - index: 0\n        operator: " + yq(op) + "\n        values:\n")
	b.WriteString(valueList("        ", vals))
	b.WriteString("      - index: 1\n        operator: \"Mask\"\n        values:\n        - " + yq(mask) + " # " + maskName + "\n")
	return b.String()
}

func connectPolicy(ports []string) string {
	var b strings.Builder
	b.WriteString(header("kubeseek-connect", "outbound TCP connections to the ports KubeSeek runtime rules watch"))
	b.WriteString("  - call: \"tcp_connect\"\n    syscall: false\n    args:\n    - index: 0\n      type: \"sock\"\n")
	b.WriteString("    selectors:\n    - matchArgs:\n      - index: 0\n        operator: \"DPort\"\n        values:\n")
	b.WriteString(valueList("        ", ports))
	return b.String()
}

func syscallPolicy(calls []string) string {
	var b strings.Builder
	b.WriteString(header("kubeseek-syscalls", "privileged syscalls KubeSeek runtime rules watch"))
	for _, c := range calls {
		b.WriteString("  - call: " + yq(c) + "\n    syscall: true\n    args:\n    - index: 0\n      type: \"int\"\n")
	}
	return b.String()
}
