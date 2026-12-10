package fields

import (
	"regexp"
	"strings"
)

// Entity keys are derived fields that name the workload an event belongs to,
// so one correlation can join Kubernetes audit events and runtime (Falco)
// events. A chain rule maps its group-by alias to one entity key per
// referenced rule (Sigma correlation "aliases").
//
// Every key has the form <namespace>/<workload>, where <workload> is a pod
// or controller name with the generated suffixes removed (see Workload):
//
//	kubeseek.workload.objectref  audit request on a pod or workload object:
//	                             objectRef.namespace / Workload(objectRef.name)
//	kubeseek.workload.token      audit request sent with a pod-bound service
//	                             account token (the kubelet's projected token):
//	                             <namespace of user.username> /
//	                             Workload(user.extra["authentication.kubernetes.io/pod-name"][0])
//	kubeseek.workload.runtime    runtime event inside a container:
//	                             k8s.ns.name / Workload(k8s.pod.name)
const (
	EntityObjectRef = "kubeseek.workload.objectref"
	EntityToken     = "kubeseek.workload.token"
	EntityRuntime   = "kubeseek.workload.runtime"
)

// EntityTelemetry is the telemetry each entity key is defined on.
var EntityTelemetry = map[string]string{EntityObjectRef: Audit, EntityToken: Audit, EntityRuntime: Runtime}

// PodNameExtra is the user.extra key the API server sets for requests made
// with a pod-bound service account token.
const PodNameExtra = "authentication.kubernetes.io/pod-name"

// SafeAlphabet is the alphabet Kubernetes uses for generated name suffixes
// (k8s.io/apimachinery rand.SafeEncodeString: no vowels, no 0/1/3).
const SafeAlphabet = "bcdfghjklmnpqrstvwxz2456789"

// Regular expressions the compilers use verbatim (RE2, PCRE and Java agree
// on them: no backreferences, anchored at the end).
var (
	// GeneratedSuffix removes a pod's random suffix and, before it, a
	// ReplicaSet's pod-template-hash: checkout-6c9f7d8b5-x2kq4 -> checkout.
	GeneratedSuffix = "(-[" + SafeAlphabet + "]{6,10})?-[" + SafeAlphabet + "]{5}$"
	// OrdinalSuffix removes a StatefulSet ordinal or a CronJob's scheduled
	// time: db-0 -> db, nightly-28934560 -> nightly.
	OrdinalSuffix = "-[0-9]+$"
	// SAPrefix and SATail cut the namespace out of a service account user
	// name: system:serviceaccount:<ns>:<name> -> <ns>.
	SAPrefix = "^system:serviceaccount:"
	SATail   = ":.*$"

	reGenerated = regexp.MustCompile(GeneratedSuffix)
	reOrdinal   = regexp.MustCompile(OrdinalSuffix)
	reSAPrefix  = regexp.MustCompile(SAPrefix)
	reSATail    = regexp.MustCompile(SATail)
)

// Workload strips generated suffixes from a pod or controller name, so a
// Deployment, its ReplicaSet's pods, a Job's pods, a CronJob's jobs and a
// StatefulSet's pods all map to the controller's name. Two different
// workloads whose names differ only by such a suffix map to the same value.
func Workload(name string) string {
	return reOrdinal.ReplaceAllString(reGenerated.ReplaceAllString(name, ""), "")
}

// SANamespace returns the namespace of a service account user name, or "".
func SANamespace(username string) string {
	if !reSAPrefix.MatchString(username) {
		return ""
	}
	return reSATail.ReplaceAllString(reSAPrefix.ReplaceAllString(username, ""), "")
}

// EntityValue joins a namespace and a raw pod or workload name into an
// entity value; it is "" when either part is missing.
func EntityValue(ns, name string) string {
	if ns == "" || name == "" {
		return ""
	}
	return strings.ToLower(ns + "/" + Workload(name))
}

// IsEntityKey reports whether name is one of the derived entity keys.
func IsEntityKey(name string) bool { _, ok := EntityTelemetry[name]; return ok }

// WorkloadResources are the audit resources whose objects run pods.
var WorkloadResources = map[string]bool{
	"pods": true, "deployments": true, "replicasets": true, "statefulsets": true,
	"daemonsets": true, "jobs": true, "cronjobs": true,
	"replicationcontrollers": true,
}
