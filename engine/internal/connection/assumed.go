package connection

// assumedEnds are the connection ends whose existence an assumption
// supplies rather than the snapshot: the host file the catalog names on a
// Node (the collector does not list host files) and the receiver the
// attacker runs outside the cluster. A host process (PTRACE_HOST_TARGET) or
// an attacker backend (CONFIG_BRANCH_BACKEND_SUPPLY) is assumed too, but no
// connection end stands for it. Configuration assumptions
// (STATIC_POD_CONFIG, for example) make no object exist.
var assumedEnds = []struct {
	kind, role, assumption string
}{
	{"HostFile", "", "HOST_FILE_EXISTS"},
	{"Receiver", RoleExternalReceiver, "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"},
}

// AssumedBy names the assumption that supplies a connection end's
// existence, given the assumptions the connection's witnesses used ("" when
// the end was observed, or no used assumption supplies it).
func AssumedBy(end map[string]any, used []string) string {
	if end == nil {
		return ""
	}
	kind, _ := end["kind"].(string)
	role, _ := end["generation_role"].(string)
	for _, a := range assumedEnds {
		if a.kind != kind || (a.role != "" && a.role != role) {
			continue
		}
		for _, u := range used {
			if u == a.assumption {
				return a.assumption
			}
		}
	}
	return ""
}
