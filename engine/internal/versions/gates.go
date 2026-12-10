package versions

// Feature-gate defaults. Sources: the lifecycle
// front matter of each gate's page in the official documentation
// (kubernetes/website content/en/docs/reference/command-line-tools-reference/
// feature-gates/<Gate>.md, the "Feature gates in Kubernetes v1.37" reference)
// and LockToDefault from pkg/features of k8s.io/kubernetes v1.33.0, v1.34.13,
// v1.35.10, v1.36.6 and v1.37.2. Each row is a lifecycle stage with its
// default and the inclusive minor range it applies to; until = 0 means
// "still in that stage at the newest documented release". A locked stage
// cannot be changed by --feature-gates (a removed gate behaves as its last
// locked default). Only gates an operation consults are listed; add a gate
// with every row the sources show.

type stage struct {
	since, until int // minor versions (1.<since> .. 1.<until>)
	enabled      bool
	name         string
	locked       bool // LockToDefault
}

// documentedThrough is the newest minor the table was read for. Defaults
// of a later release are not known until the table is re-read.
const documentedThrough = 37

var gates = map[string][]stage{
	// kube-apiserver NodeRestriction admission: a node may request service
	// account tokens only for audiences its Pod declares.
	"ServiceAccountNodeAudienceRestriction": {
		{32, 32, false, "Beta", false},
		{33, 0, true, "Beta", false},
	},
	// kube-apiserver Node authorizer: a node reads only its own Node and the
	// Pods bound to it, and lists Pods only with its spec.nodeName selector
	// (removed in 1.37, where the selector rules always apply)
	"AuthorizeNodeWithSelectors": {
		{31, 31, false, "Alpha", false},
		{32, 33, true, "Beta", false},
		{34, 0, true, "GA", true},
	},
	"MutatingAdmissionPolicy": {
		{30, 33, false, "Alpha", false},
		{34, 35, false, "Beta", false},
		{36, 0, true, "GA", false},
	},
	"KubeletFineGrainedAuthz": {
		{32, 32, false, "Alpha", false},
		{33, 35, true, "Beta", false},
		{36, 0, true, "GA", true},
	},
	"NodeDeclaredFeatures": {
		{35, 35, false, "Alpha", false},
		{36, 36, true, "Beta", false},
		{37, 0, true, "GA", true},
	},
	"KubeletEnsureSecretPulledImages": {
		{33, 34, false, "Alpha", false},
		{35, 0, true, "Beta", false},
	},
	"ImageVolume": {
		{31, 32, false, "Alpha", false},
		{33, 34, false, "Beta", false},
		{35, 35, true, "Beta", false},
		{36, 0, true, "GA", true},
	},
	"PodLevelResources": {
		{32, 33, false, "Alpha", false},
		{34, 0, true, "Beta", false},
	},
	"InPlacePodVerticalScaling": {
		{27, 32, false, "Alpha", false},
		{33, 34, true, "Beta", false},
		{35, 0, true, "GA", true},
	},
}

// GateDefault returns a gate's default for a 1.<minor> release. known is
// false when the gate is not in the table or the release is newer than the
// table; a release older than the gate's first stage has the feature off.
func GateDefault(gate string, minor int) (enabled, known bool) {
	rows, ok := gates[gate]
	if !ok || minor > documentedThrough {
		return false, false
	}
	if minor < rows[0].since {
		return false, true
	}
	for _, r := range rows {
		if minor >= r.since && (r.until == 0 || minor <= r.until) {
			return r.enabled, true
		}
	}
	return false, false
}

// GateSource names the evidence behind GateDefault for reports.
const GateSource = "kubernetes.io feature-gates reference v1.37 (gate front matter) and k8s.io/kubernetes pkg/features LockToDefault, read 2026-12-02"

// GateLocked reports whether a gate is locked to its default in a
// 1.<minor> release (an explicit --feature-gates value cannot change it).
func GateLocked(gate string, minor int) bool {
	if minor > documentedThrough {
		return false
	}
	for _, r := range gates[gate] {
		if minor >= r.since && (r.until == 0 || minor <= r.until) {
			return r.locked
		}
	}
	return false
}
