package connection

import "testing"

// Only the host file and the attacker's receiver are ends whose existence
// an assumption supplies, and only when the connection used it.
func TestAssumedBy(t *testing.T) {
	hostFile := map[string]any{"kind": "HostFile", "node_uid": "n1"}
	receiver := map[string]any{"kind": "Receiver", "generation_role": RoleExternalReceiver, "name": "attacker-receiver"}
	cases := []struct {
		end  map[string]any
		used []string
		want string
	}{
		{hostFile, []string{"HOST_FILE_ACCESS", "HOST_FILE_EXISTS"}, "HOST_FILE_EXISTS"},
		{hostFile, []string{"HOST_FILE_ACCESS"}, ""},
		{receiver, []string{"EXTERNAL_NETWORK_FILTER", "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"}, "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"},
		{map[string]any{"kind": "Receiver", "generation_role": "other"}, []string{"ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"}, ""},
		{map[string]any{"kind": "Secret", "uid": "s1"}, []string{"HOST_FILE_EXISTS"}, ""},
		{map[string]any{"kind": "Pod", "uid": "p1"}, []string{"STATIC_POD_CONFIG"}, ""},
		{nil, []string{"HOST_FILE_EXISTS"}, ""},
	}
	for i, c := range cases {
		if got := AssumedBy(c.end, c.used); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
}
