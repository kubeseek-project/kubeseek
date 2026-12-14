package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// EKSAdmissionPluginsDefault is the named assumption that an EKS API server
// whose admission plugin options are not observed runs exactly the
// admission controllers AWS documents for its Kubernetes minor version.
// Never applied in the deterministic (NONE) model.
const EKSAdmissionPluginsDefault = "EKS_ADMISSION_PLUGINS_DEFAULT"

// EKSAdmissionPluginsDocDate is the review date of the AWS "Amazon EKS
// platform versions" page (releases up to 2026-11-09) the list below copies.
const EKSAdmissionPluginsDocDate = "2026-12-14"

// eksAdmissionPluginsByMinor: "The following admission controllers are
// enabled for all 1.x platform versions", per Kubernetes minor version, as
// the page writes them. A minor version the page does not list has no entry.
var eksAdmissionPluginsByMinor = func() map[int][]string {
	base := []string{"NodeRestriction", "ExtendedResourceToleration", "NamespaceLifecycle", "LimitRanger",
		"ServiceAccount", "TaintNodesByCondition", "PodSecurity", "Priority", "DefaultTolerationSeconds",
		"DefaultStorageClass", "StorageObjectInUseProtection", "PersistentVolumeClaimResize", "RuntimeClass",
		"CertificateApproval", "CertificateSigning", "CertificateSubjectRestriction", "DefaultIngressClass",
		"MutatingAdmissionWebhook", "ValidatingAdmissionWebhook", "ValidatingAdmissionPolicy",
		"ResourceQuota", "ObjectCount", "DenyExemptAPF"}
	with := func(extra ...string) []string { return append(append([]string(nil), base...), extra...) }
	return map[int][]string{
		32: with(),
		33: with(),
		34: with(),
		35: with("PodTopologyLabels"),
		36: with("PodTopologyLabels", "MutatingAdmissionPolicy", "NodeDeclaredFeatureValidator", "PodResizeValidator"),
		37: with("PodTopologyLabels", "MutatingAdmissionPolicy", "NodeDeclaredFeatureValidator", "PodResizeValidator",
			"ClusterTrustBundleAttest"),
	}
}()

// pluginState is an admission plugin's state as a check reads it: whether
// it runs, whether that is known, and why not.
type pluginState struct {
	on, known bool
	why       string
}

// eksAdmissionPluginDefault: the documented state of plugin on an EKS
// cluster in an approved assumption model, when the API server version is
// observed and its minor version is documented; false otherwise.
func eksAdmissionPluginDefault(env Env, oc *observation.Context, plugin string) (on bool, minor int, ok bool) {
	if !modelActive(env) || !isEKSCluster(oc) {
		return false, 0, false
	}
	cv := facts.VersionOf(oc, facts.APIServer, "")
	if !cv.Observed || cv.Binary.Major != 1 {
		return false, 0, false
	}
	list, documented := eksAdmissionPluginsByMinor[cv.Binary.Minor]
	if !documented {
		return false, 0, false
	}
	return has(list, plugin), cv.Binary.Minor, true
}

// withAdmissionPlugin evaluates f on the observed state of an admission
// plugin. When that state is not observed and f stays undecided, an EKS
// cluster in an approved assumption model is evaluated again on the plugin
// state AWS documents for its version; a decided result then records
// EKS_ADMISSION_PLUGINS_DEFAULT. An observed state always wins.
func withAdmissionPlugin(env Env, oc *observation.Context, plugin string, defaultOn bool, f func(pluginState) *evaluate.Result) *evaluate.Result {
	on, known, why := facts.AdmissionPluginEnabled(oc, plugin, defaultOn)
	r := f(pluginState{on: on, known: known, why: why})
	if known || r.Value != evaluate.Unknown {
		return r
	}
	pOn, minor, ok := eksAdmissionPluginDefault(env, oc, plugin)
	if !ok {
		return r
	}
	pr := f(pluginState{on: pOn, known: true})
	if pr.Value == evaluate.Unknown {
		return pr
	}
	if pr.Details == nil {
		pr.Details = map[string]any{}
	}
	pr.Details["assumption_basis"] = "provider_documented_default"
	pr.Details["eks_admission_plugin"] = map[string]any{"name": plugin, "enabled": pOn,
		"kubernetes_minor": minor, "doc_date": EKSAdmissionPluginsDocDate}
	pr.Assumptions = appendUniqueStrings(pr.Assumptions, EKSAdmissionPluginsDefault)
	return pr
}
