package main

import "testing"

// TestHostFileReasons: host file access reasons have labels, and an
// assumed host file access names the reason it assumes past.
func TestHostFileReasons(t *testing.T) {
	a := &app{lang: "ko"}
	for code, want := range map[string]string{
		"lsm_and_acl_not_observed":                                        "LSM·ACL 설정이 안 보임",
		"container_group_not_observed":                                    "컨테이너 실행 그룹이 안 보임",
		"host_file_access_assumed":                                        "호스트 파일 접근을 가정함",
		"host_file_access_assumed:image_supplemental_groups_not_observed": "호스트 파일 접근을 가정함 (이미지의 보조 그룹이 안 보임)",
	} {
		if got := a.whyLabel(code); got != want {
			t.Errorf("whyLabel(%q) = %q, want %q", code, got, want)
		}
	}
}
