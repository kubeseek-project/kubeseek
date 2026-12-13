package main

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// cloudEvidenceOf gives the provider labels the cloud path selection uses.
// An attached AWS supplement whose cluster section is complete is bound to
// this cluster_id and is AWS evidence by itself, even when the Node list or
// /version did not show one.
func cloudEvidenceOf(oc *observation.Context) (provider, cloudProvider string) {
	cp := facts.ControlPlaneProfileOf(oc)
	provider, cloudProvider = cp.Provider, cp.CloudProvider
	if provider == "" && cloudProvider == "" && oc.AWSSupplement != nil &&
		oc.AWSSupplement.HasCompleteSection(observation.AWSSectionCluster) {
		cloudProvider = "aws"
	}
	return provider, cloudProvider
}
