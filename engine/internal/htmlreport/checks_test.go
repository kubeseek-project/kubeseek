package htmlreport

import (
	"bytes"
	"strings"
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
)

func TestRate(t *testing.T) {
	for _, c := range []struct {
		n, d int
		want string
	}{{0, 0, "—"}, {2, 3, "66% (2/3)"}, {99, 100, "99% (99/100)"}, {199, 200, "99% (199/200)"}, {5, 5, "100% (5/5)"}} {
		if got := rate(c.n, c.d); got != c.want {
			t.Errorf("rate(%d,%d) = %s, want %s", c.n, c.d, got, c.want)
		}
	}
}

func checksResults(reportSHA *string) *ch.Results {
	ns, infra, reason := "shop", "daemonset_host_access", "NOT_COLLECTED"
	ctr := "app"
	return &ch.Results{Schema: ch.Format, SnapshotSHA256: "aa", ReportSHA256: reportSHA, SHA256: "cc",
		Labels: ch.Labels{Groups: map[string]ch.Text{"pod-security": {Ko: "Pod 보안"}},
			Reasons: map[string]ch.Text{"NOT_COLLECTED": {Ko: "수집하지 않음"}}},
		Summary: ch.Summary{Checks: ch.CheckTally{Pass: 1, Fail: 2, Unknown: 1}, Objects: ch.ObjectTally{Pass: 3, Fail: 3, Unknown: 1}},
		Checks: []ch.Check{
			{ID: "pod.b", Title: ch.Text{Ko: "나중"}, Group: "pod-security", Severity: "LOW", Result: ch.Fail,
				Objects: []ch.Object{{Kind: "Pod", Namespace: &ns, Name: "x", Result: ch.Fail}}},
			{ID: "pod.a", Title: ch.Text{Ko: "특권"}, Group: "pod-security", Severity: "HIGH", Result: ch.Fail,
				Objects: []ch.Object{
					{Kind: "DaemonSet", Namespace: &ns, Name: "agent", Result: ch.Fail, Infrastructure: &infra, Pods: &ch.Pods{Total: 2, Fail: 2}},
					{Kind: "Deployment", Namespace: &ns, Name: "web", Result: ch.Fail, Pods: &ch.Pods{Total: 3, Fail: 1},
						Evidence: []ch.Evidence{{Container: &ctr, Field: "securityContext.privileged", Observed: true, ValueState: ch.Observed}},
						Paths:    []string{"KubeSeek-015/p001", "KubeSeek-099/p001"}},
					{Kind: "Pod", Namespace: &ns, Name: "ok", Result: ch.Pass}}},
			{ID: "pod.c", Title: ch.Text{Ko: "판단 불가"}, Group: "pod-security", Severity: "HIGH", Result: ch.Unknown, Reason: &reason,
				Objects: []ch.Object{{Kind: "Pod", Namespace: &ns, Name: "y", Result: ch.Unknown, Reason: &reason}}},
			{ID: "pod.d", Title: ch.Text{Ko: "통과"}, Group: "pod-security", Severity: "HIGH", Result: ch.Pass,
				Objects: []ch.Object{{Kind: "Pod", Namespace: &ns, Name: "z", Result: ch.Pass}}},
		}}
}

func TestRenderChecks(t *testing.T) {
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "report_file_sha256": "ff", "paths": map[string]any{
		"KubeSeek-015/p001": map[string]any{"models": map[string]any{}}}}
	file := "ff"
	var buf bytes.Buffer
	if _, err := Render(&buf, Input{Projection: proj, Checks: checksResults(&file)}); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{
		`id="path-KubeSeek-015.p001"`,
		`<a href="#path-KubeSeek-015.p001">KubeSeek-015/p001</a>`,
		// a path the page does not show is named without a link
		`, KubeSeek-099/p001</div>`,
		"app  securityContext.privileged = true",
		"Pod 3개 중 1개",
		"[노드 인프라 (호스트 접근 DaemonSet)]",
		"점검 기준: 통과율 33% (1/3) · 판정 범위 75% (3/4)",
		"수집하지 않음 1개",
		"설정 점검 파일 SHA-256 <code>cc</code>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// failing checks with paths first, then by severity; unknown, then pass
	order := []string{`id="chk-pod.a"`, `id="chk-pod.b"`, `id="chk-pod.c"`, `id="chk-pod.d"`}
	last := -1
	for _, o := range order {
		i := strings.Index(page, o)
		if i < last {
			t.Errorf("%s is out of order", o)
		}
		last = i
	}
	// normal objects before node infrastructure
	if strings.Index(page, "Deployment shop/web") > strings.Index(page, "DaemonSet shop/agent") {
		t.Error("node infrastructure is listed before the normal object")
	}

	// linked to another report file: no paths
	other := "00"
	buf.Reset()
	if _, err := Render(&buf, Input{Projection: proj, Checks: checksResults(&other)}); err != nil {
		t.Fatal(err)
	}
	if page := buf.String(); strings.Contains(page, `href="#path-`) || !strings.Contains(page, "다른 보고서로 만든 것") {
		t.Error("paths of another report are shown")
	}

	// checks of another snapshot are refused
	r := checksResults(&file)
	r.SnapshotSHA256 = "zz"
	if _, err := Render(&bytes.Buffer{}, Input{Projection: proj, Checks: r}); err == nil {
		t.Error("checks of another snapshot must be refused")
	}
}
