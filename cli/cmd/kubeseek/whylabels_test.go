package main

import "testing"

// TestWhyLabels: the reasons a limited scan gives have labels, a nested
// collection reason names its kind, and a reason the table does not have
// reads as the kind of gap its name says.
func TestWhyLabels(t *testing.T) {
	a := &app{lang: "ko"}
	for code, want := range map[string]string{
		"authorization_modes_not_observed":                                      "API 서버 인가 모드가 안 보임",
		"rbac_collection_incomplete:collection_incomplete:Role:FORBIDDEN":       "RBAC 역할·바인딩을 다 수집하지 못함 (Role)",
		"rbac_collection_incomplete:collection_not_observed:ClusterRoleBinding": "RBAC 역할·바인딩을 다 수집하지 못함 (ClusterRoleBinding)",
		"namespace_collection_incomplete":                                       "Namespace를 다 수집하지 못함",
		"eks_aws_auth_not_collected":                                            "aws-auth ConfigMap을 수집하지 않음",
		"apps_controller_rows_incomplete":                                       "판정에 필요한 정보를 다 수집하지 못함",
		"some_status_not_collected":                                             "판정에 필요한 정보를 수집하지 않음",
		"some_backend_not_observed":                                             "판정에 필요한 클러스터 상태 일부가 안 보임",
		"some_target_unresolved":                                                "판정에 필요한 대상이나 값을 확정하지 못함",
		"some_controller_not_modelled":                                          "KubeSeek이 아직 판정하지 않는 동작",
		"some_kind_unknown":                                                     "KubeSeek이 모르는 값이 있음",
		"some_field_missing":                                                    "판정에 필요한 값이 비어 있거나 없음",
		"something_else":                                                        "판정에 필요한 정보가 모자람",
	} {
		if got := a.whyLabel(code); got != want {
			t.Errorf("whyLabel(%q) = %q, want %q", code, got, want)
		}
	}
}

// TestObjTextUser: a user start is named by its username.
func TestObjTextUser(t *testing.T) {
	a := &app{lang: "ko"}
	d := &digestDoc{}
	if got := a.objText(d, map[string]any{"kind": "User", "username": "system:anonymous"}); got != "사용자 system:anonymous" {
		t.Fatalf("objText = %q", got)
	}
	if got := a.objText(d, map[string]any{"kind": "User"}); got != "User" {
		t.Fatalf("objText without a username = %q", got)
	}
}
