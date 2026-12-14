package collect

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
)

// CheckResult is what a check found: whether the API server answers and,
// for each kind a collection lists, whether this identity may list it.
type CheckResult struct {
	Version string `json:"version,omitempty"` // gitVersion, when /version was read
	// VersionError: why /version was not read (failureReason); Detail is
	// the local cause of a failed request (a refused connection, a
	// certificate that does not name the server), never server text
	VersionError string      `json:"version_error,omitempty"`
	Detail       string      `json:"detail,omitempty"`
	Kinds        []KindCheck `json:"kinds,omitempty"`
}

// KindCheck is one kind: state readable, forbidden, not_served (the
// cluster does not serve it, nothing is missing) or failed.
type KindCheck struct {
	Group  string `json:"group"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// Check reads /version, then lists one object of each kind a collection
// reads (GET only, as Collect: Secrets as metadata), so a missing right is
// known before a scan. The objects read are dropped.
func Check(ctx context.Context, g Getter) CheckResult {
	var r CheckResult
	switch doc, err := getJSON(ctx, g, "/version", ""); {
	case err != nil:
		r.VersionError = failureReason(err)
		if r.VersionError == "request_failed" || r.VersionError == "timeout" {
			r.Detail = requestCause(err)
		}
	case str(doc["gitVersion"]) == "":
		r.VersionError = "version_response_invalid"
	default:
		r.Version = str(doc["gitVersion"])
	}
	if r.VersionError == "unauthorized" || r.VersionError == "request_failed" || r.VersionError == "timeout" {
		return r // nothing more can be read
	}
	disc := newDiscovery(ctx, g)
	type job struct {
		i   int
		res apiResource
	}
	r.Kinds = make([]KindCheck, len(targets))
	var jobs []job
	for i, t := range targets {
		r.Kinds[i] = KindCheck{Group: t.Group, Kind: t.Kind}
		res, why := disc.find(t.Group, t.Kind)
		switch why {
		case "":
			jobs = append(jobs, job{i, res})
		case "api_not_served", "kind_not_served", "not_listable":
			r.Kinds[i].State = "not_served"
		default:
			r.Kinds[i].State, r.Kinds[i].Reason = "failed", why
		}
	}
	work := make(chan job)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				t := targets[j.i]
				accept := ""
				if t.Kind == "Secret" && t.Group == "" {
					accept = metadataAccept
				}
				_, err := g.Get(ctx, j.res.path()+"?limit=1", accept)
				k := &r.Kinds[j.i]
				switch why := reasonOf(err); why {
				case "":
					k.State = "readable"
				case "forbidden":
					k.State = "forbidden"
				default:
					k.State, k.Reason = "failed", why
				}
			}
		}()
	}
	for _, j := range jobs {
		work <- j
	}
	close(work)
	wg.Wait()
	return r
}

func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	return failureReason(err)
}

// requestCause is the local cause of a failed request (kubeapi wraps it as
// "request_failed: <cause>").
func requestCause(err error) string {
	var se *kubeapi.StatusError
	if errors.As(err, &se) {
		return ""
	}
	msg, _ := strings.CutPrefix(err.Error(), "request_failed: ")
	return msg
}
