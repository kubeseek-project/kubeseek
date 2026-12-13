package main

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func TestCloudEvidenceFromAWSSupplement(t *testing.T) {
	oc := &observation.Context{Snapshot: &observation.Snapshot{ClusterID: "k8s:x"}}
	if p, c := cloudEvidenceOf(oc); p != "" || c != "" {
		t.Fatalf("no evidence: got %q/%q", p, c)
	}
	oc.AWSSupplement = &observation.AWSSupplement{ClusterID: "k8s:x", Collections: map[string]observation.AWSCollectionStatus{
		observation.AWSSectionCluster: {Status: observation.AWSStatusForbidden},
	}}
	if p, c := cloudEvidenceOf(oc); p != "" || c != "" {
		t.Fatalf("forbidden cluster section: got %q/%q", p, c)
	}
	oc.AWSSupplement.Collections[observation.AWSSectionCluster] = observation.AWSCollectionStatus{Status: observation.AWSStatusComplete}
	if _, c := cloudEvidenceOf(oc); c != "aws" {
		t.Fatalf("complete cluster section: got %q", c)
	}
}
