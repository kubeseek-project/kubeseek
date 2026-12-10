package facts

import (
	"regexp"
	"strings"
	"testing"
)

// A generated workload name must be one the API server accepts for its kind
// (for example, ServiceAccount legacy-service-account-token-cleaner makes a
// 53-character CronJob name, a 67-character label value of a
// ReplicationController and a 57-character StatefulSet name whose Pods'
// revision label exceeds 63 characters). Names within the limit are kept
// unchanged.
func TestWorkloadNameFitsKindLimits(t *testing.T) {
	dnsLabel := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	for _, kind := range []string{"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"} {
		short := "kubeseek-" + strings.ToLower(kind) + "-worker"
		if got := workloadName(kind, short); got != short {
			t.Errorf("%s: short name changed: %q", kind, got)
		}
		seen := map[string]bool{}
		for _, sa := range []string{"legacy-service-account-token-cleaner", "legacy-service-account-token-cleaner-2",
			strings.Repeat("a", 200), "metrics.reader"} {
			raw := "kubeseek-" + strings.ToLower(kind) + "-" + sa
			name := workloadName(kind, raw)
			if len(name) > workloadNameLimit(kind) {
				t.Errorf("%s: %q longer than %d", kind, name, workloadNameLimit(kind))
			}
			if kind == "StatefulSet" && (!dnsLabel.MatchString(name) || len(name+"-6d4b9c8f7d") > 63) {
				t.Errorf("StatefulSet name %q is not a DNS label with room for the revision hash", name)
			}
			if seen[name] {
				t.Errorf("%s: two service accounts map to %q", kind, name)
			}
			seen[name] = true
			variant := fitName(name, workloadNameLimit(kind)-len("-hostfs")) + "-hostfs"
			if len(variant) > workloadNameLimit(kind) || seen[variant] {
				t.Errorf("%s: host path variant %q", kind, variant)
			}
		}
	}
}
