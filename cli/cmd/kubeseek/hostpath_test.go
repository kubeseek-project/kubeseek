package main

import "testing"

// TestShortHostPath: a kubelet Pod volume file loses its Pod uid and volume
// plugin on screen; other paths and labels stay as they are.
func TestShortHostPath(t *testing.T) {
	for in, want := range map[string]string{
		"/var/lib/kubelet/pods/1b2c3d4e-0000-4a5b-8c9d-112233445566/volumes/kubernetes.io~projected/kube-api-access-x7k2p/token": "/var/lib/kubelet/pods/…/kube-api-access-x7k2p/token",
		"/var/lib/kubelet/pods/1b2c/volumes/kubernetes.io~secret/default-token-abcde/token":                                      "/var/lib/kubelet/pods/…/default-token-abcde/token",
		"/etc/kubernetes/admin.conf":   "/etc/kubernetes/admin.conf",
		"/var/lib/kubelet/config.yaml": "/var/lib/kubelet/config.yaml",
		"":                             "",
	} {
		if got := shortHostPath(in); got != want {
			t.Errorf("shortHostPath(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"HostFile node-1:/var/lib/kubelet/pods/u/volumes/kubernetes.io~projected/v/token": "HostFile node-1:/var/lib/kubelet/pods/…/v/token",
		"HostFile *:/etc/kubernetes/admin.conf":                                           "HostFile *:/etc/kubernetes/admin.conf",
		"Pod ns/web":                                                                      "Pod ns/web",
	} {
		if got := shortHostLabel(in); got != want {
			t.Errorf("shortHostLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTokenFileReasons: the token file reasons have labels, and an assumed
// host file access names the reason it assumes past.
func TestTokenFileReasons(t *testing.T) {
	a := &app{lang: "ko"}
	for code, want := range map[string]string{
		"no_host_mount_covers_token_file":                                 "토큰 파일을 덮는 호스트 마운트가 없음",
		"token_file_permissions_not_derived":                              "토큰 파일 권한을 알아낼 수 없음",
		"lsm_and_acl_not_observed":                                        "LSM·ACL 설정이 안 보임",
		"host_file_access_assumed:image_supplemental_groups_not_observed": "호스트 파일 접근을 가정함 (이미지의 보조 그룹이 안 보임)",
		"host_file_access_assumed":                                        "호스트 파일 접근을 가정함",
	} {
		if got := a.whyLabel(code); got != want {
			t.Errorf("whyLabel(%q) = %q, want %q", code, got, want)
		}
	}
}
