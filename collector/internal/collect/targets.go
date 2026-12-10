package collect

import "strings"

// target is one built-in kind the collector lists. The set is the
// listable built-in kinds the snapshot schema allows as inventory types. Kinds the engine does not
// read are kept, projected to metadata only, so that a reference to such an
// object can still be resolved and its collection's completeness is known.
// Not listed: create-only review and Eviction kinds, the deprecated
// ComponentStatus, and "controller-public" custom resources (they need the controller-public snapshot profile the engine does not
// use for this collector).
type target struct {
	Group string
	Kind  string
}

var targets = func() []target {
	spec := []struct{ group, kinds string }{
		// Namespace first: the kube-system Namespace names the cluster
		{"", "Namespace Node Pod PodTemplate ReplicationController Service ServiceAccount ConfigMap Secret " +
			"PersistentVolume PersistentVolumeClaim ResourceQuota LimitRange Endpoints Event"},
		{"apps", "Deployment StatefulSet DaemonSet ReplicaSet ControllerRevision"},
		{"batch", "Job CronJob"},
		{"autoscaling", "HorizontalPodAutoscaler"},
		{"networking.k8s.io", "Ingress IngressClass NetworkPolicy IPAddress ServiceCIDR"},
		{"discovery.k8s.io", "EndpointSlice"},
		{"storage.k8s.io", "StorageClass CSIDriver CSINode CSIStorageCapacity VolumeAttachment VolumeAttributesClass"},
		{"rbac.authorization.k8s.io", "Role RoleBinding ClusterRole ClusterRoleBinding"},
		{"policy", "PodDisruptionBudget"},
		{"certificates.k8s.io", "CertificateSigningRequest ClusterTrustBundle PodCertificateRequest"},
		{"apiextensions.k8s.io", "CustomResourceDefinition"},
		{"apiregistration.k8s.io", "APIService"},
		{"scheduling.k8s.io", "PriorityClass PodGroup CompositePodGroup Workload"},
		{"node.k8s.io", "RuntimeClass"},
		{"coordination.k8s.io", "Lease LeaseCandidate"},
		{"events.k8s.io", "Event"},
		{"flowcontrol.apiserver.k8s.io", "FlowSchema PriorityLevelConfiguration"},
		{"resource.k8s.io", "DeviceClass DeviceTaintRule ResourceClaim ResourceClaimTemplate ResourcePoolStatusRequest ResourceSlice"},
		{"internal.apiserver.k8s.io", "StorageVersion"},
		{"storagemigration.k8s.io", "StorageVersionMigration"},
		{"lifecycle.k8s.io", "EvictionRequest"},
		{"admissionregistration.k8s.io", "ValidatingWebhookConfiguration MutatingWebhookConfiguration " +
			"ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding MutatingAdmissionPolicy MutatingAdmissionPolicyBinding"},
	}
	var out []target
	for _, s := range spec {
		for _, k := range strings.Fields(s.kinds) {
			out = append(out, target{Group: s.group, Kind: k})
		}
	}
	return out
}()

// canonical is the inventory type of a group/kind (K8S::core::Pod).
func canonical(group, kind string) string {
	if group == "" {
		group = "core"
	}
	return "K8S::" + group + "::" + kind
}

// trafficPolicyKind reports whether a served custom kind can add, deny or
// override Pod traffic rules (the engine's policy-plane rule,
// operators/netplane.go).
func trafficPolicyKind(group, kind string) bool {
	if group == "networking.k8s.io" || strings.HasPrefix(kind, "Staged") {
		return false
	}
	if strings.HasSuffix(kind, "NetworkPolicy") {
		return true
	}
	switch group + "/" + kind {
	// Calico 3.30+ serves its CRDs in projectcalico.org as well
	case "crd.projectcalico.org/HostEndpoint", "projectcalico.org/HostEndpoint", "k8s.ovn.org/EgressFirewall", "vpcresources.k8s.aws/SecurityGroupPolicy",
		"security.istio.io/AuthorizationPolicy", "policy.linkerd.io/AuthorizationPolicy", "policy.linkerd.io/Server":
		return true
	}
	return false
}
