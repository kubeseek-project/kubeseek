package api

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestComparedDigestCloudIdentityConnections(t *testing.T) {
	mk := func(role string) *digestPath {
		raw := `{
			"scenario": "KubeSeek-072",
			"path": "p001",
			"value": "TRUE",
			"effect": "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
			"connections": [{
				"effect": "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
				"source": {"kind": "PodContainer", "uid": "pod-1", "container": "app"},
				"via": ["sa-1"],
				"target": {"kind": "CloudIdentity", "provider": "aws", "mechanism": "eks_irsa", "id": "` + role + `", "service_account_uid": "sa-1"}
			}]
		}`
		var p digestPath
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	ns := "app"
	d := &comparedDigest{
		names: map[string]objName{
			"pod-1": {Kind: "Pod", Namespace: &ns, Name: "web"},
			"sa-1":  {Kind: "ServiceAccount", Namespace: &ns, Name: "irsa-sa"},
		},
	}
	cA := d.connections(mk("arn:aws:iam::123456789012:role/a"))
	cB := d.connections(mk("arn:aws:iam::123456789012:role/b"))
	if reflect.DeepEqual(cA, cB) {
		t.Fatalf("expected different connection keys for different CloudIdentity roles, both got %v", cA)
	}
	uids := d.uids(mk("arn:aws:iam::123456789012:role/a"))
	foundSA := false
	for _, u := range uids {
		if u == "sa-1" {
			foundSA = true
		}
	}
	if !foundSA {
		t.Fatalf("uids(%v) missing service_account_uid sa-1", uids)
	}
}
