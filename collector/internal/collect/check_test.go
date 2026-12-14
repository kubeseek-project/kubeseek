package collect

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect/fakeapi"
	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
)

// denying answers as g, but path prefixes in deny with err.
type denying struct {
	g    Getter
	deny []string
	err  error
}

func (d denying) Get(ctx context.Context, path, accept string) ([]byte, error) {
	for _, p := range d.deny {
		if strings.HasPrefix(path, p) {
			return nil, d.err
		}
	}
	return d.g.Get(ctx, path, accept)
}

// TestCheck: the version, then one object of each kind; a kind not
// served is no failure, a forbidden one is named; Secrets as metadata.
func TestCheck(t *testing.T) {
	api := fakeapi.Cluster()
	r := Check(context.Background(), denying{api, []string{"/api/v1/secrets", "/apis/apps/v1/deployments"}, &kubeapi.StatusError{Code: 403}})
	if r.Version == "" || r.VersionError != "" || len(r.Kinds) != len(targets) {
		t.Fatalf("check: %+v", r)
	}
	states := map[string]string{}
	for _, k := range r.Kinds {
		states[k.Group+"/"+k.Kind] = k.State
	}
	for k, want := range map[string]string{"/Pod": "readable", "/Secret": "forbidden", "apps/Deployment": "forbidden",
		"resource.k8s.io/DeviceClass": "not_served"} {
		if states[k] != want {
			t.Errorf("%s: %q, want %q", k, states[k], want)
		}
	}
	for _, q := range api.Requests() {
		if strings.Contains(q, "?") && !strings.Contains(q, "limit=1") {
			t.Errorf("a list of more than one: %s", q)
		}
	}

	// Secrets only as metadata
	api = fakeapi.Cluster()
	Check(context.Background(), api)
	asked := false
	for _, q := range api.Requests() {
		if strings.HasPrefix(q, "/api/v1/secrets?") {
			asked = true
			if !strings.Contains(q, "as=PartialObjectMetadataList") {
				t.Errorf("Secrets not as metadata: %s", q)
			}
		}
	}
	if !asked {
		t.Error("Secrets not checked")
	}

	// not signed in, or the server not reached: nothing more is asked
	for _, c := range []struct {
		err          error
		want, detail string
	}{
		{&kubeapi.StatusError{Code: 401}, "unauthorized", ""},
		{errors.New("request_failed: dial tcp 10.0.0.1:6443: connect: connection refused"), "request_failed", "dial tcp 10.0.0.1:6443: connect: connection refused"},
	} {
		api := fakeapi.Cluster()
		r := Check(context.Background(), denying{api, []string{"/"}, c.err})
		if r.VersionError != c.want || r.Detail != c.detail || r.Kinds != nil || len(api.Requests()) != 0 {
			t.Errorf("%v: %+v", c.err, r)
		}
	}
}
