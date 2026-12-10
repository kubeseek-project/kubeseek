package selfmark

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestRead(t *testing.T) {
	if Read(map[string]any{"collector": map[string]any{"profile": "p"}}) != nil {
		t.Fatal("a snapshot without collector.self")
	}
	s := Read(map[string]any{"collector": map[string]any{"self": map[string]any{
		"namespace": "kubeseek", "service_account": "kubeseek", "handling": "marked",
		"principals": []any{"pod-self", "sa-self"}}}})
	if s == nil || s.Namespace != "kubeseek" || s.ServiceAccount != "kubeseek" || s.Handling != "marked" {
		t.Fatalf("%+v", s)
	}
	for _, c := range []struct {
		src  map[string]any
		via  []string
		want bool
	}{
		{map[string]any{"kind": "Pod", "uid": "pod-self"}, nil, true},
		{map[string]any{"kind": "PodContainer", "uid": "pod-self", "container": "c"}, nil, true},
		{map[string]any{"kind": "Pod", "uid": "pod-app"}, []string{"sa-self"}, true},
		{map[string]any{"kind": "GeneratedExecutionRole", "service_account": map[string]any{"uid": "sa-self"}}, nil, true},
		{map[string]any{"kind": "Pod", "uid": "pod-app"}, []string{"sa-app"}, false},
		{map[string]any{"kind": "Namespace", "uid": "ns-kubeseek"}, nil, false},
	} {
		if got := s.Starts(c.src, c.via); got != c.want {
			t.Errorf("Starts(%v, %v) = %v", c.src, c.via, got)
		}
	}

	x := Read(map[string]any{"collector": map[string]any{"self": map[string]any{
		"namespace": "kubeseek", "service_account": "kubeseek", "handling": "excluded",
		"excluded": map[string]any{"Pod": wire.NewInt(2), "ClusterRoleBinding": wire.NewInt(1)}}}})
	if x.Starts(map[string]any{"uid": "pod-self"}, nil) {
		t.Error("nothing is marked when the objects were excluded")
	}
	if got, want := x.ExcludedKinds(), []KindCount{{"ClusterRoleBinding", 1}, {"Pod", 2}}; !reflect.DeepEqual(got, want) {
		t.Errorf("ExcludedKinds %v", got)
	}
	var none *Self
	if none.Starts(map[string]any{"uid": "pod-self"}, nil) {
		t.Error("nil Self marks nothing")
	}
}
