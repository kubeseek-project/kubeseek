package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/cel"
)

const sampleCustomYAML = `format: kubeseek.custom-checks.v1
labels:
  groups:
    org: {ko: 사내 표준, en: Organization}
checks:
  - id: custom.require-team-label
    aliases: [org.team-label]
    group: org
    severity: MEDIUM
    target: [Pod]
    title: {ko: team 라벨 필수, en: Require team label}
    description: {ko: 모든 워크로드에 team 라벨이 있어야 한다., en: Every workload must carry a team label.}
    remediation: {ko: metadata.labels에 team을 추가한다., en: Add team to metadata.labels.}
    basis:
      - {source: custom, section: 사내 표준 1.1}
    rule:
      language: cel
      match: 'object.metadata.namespace != "kube-system"'
      expression: 'has(object.metadata.labels) && "team" in object.metadata.labels && object.metadata.labels["team"] != ""'
      field: metadata.labels.team

  - id: custom.internal-registry
    group: custom
    severity: HIGH
    target: [Pod]
    title: {ko: 사내 레지스트리 이미지 사용, en: Use internal image registry}
    description: {ko: 모든 컨테이너 이미지는 registry.internal/로 시작해야 한다., en: All container images must come from registry.internal/.}
    remediation: {ko: 승인된 사내 레지스트리 이미지로 바꾼다., en: Use an approved internal registry image.}
    basis:
      - {source: custom, section: 이미지 정책}
    rule:
      language: cel
      expression: 'object.spec.containers.all(c, c.image.startsWith("registry.internal/"))'
      field: spec.containers.image

  - id: custom.service-no-http-port
    group: custom
    severity: LOW
    target: [Service]
    title: {ko: 평문 HTTP 80 포트 금지, en: Disallow plain HTTP port 80}
    description: {ko: Service에 80 포트를 노출하지 않는다., en: Services must not expose port 80.}
    remediation: {ko: HTTPS(443)로 전환한다., en: Switch to HTTPS (443).}
    basis:
      - {source: custom, section: 네트워크 정책}
    rule:
      language: cel
      expression: 'object.spec.ports.all(p, p.port != 80)'
      field: spec.ports.port
`

func TestCustomChecksEvaluateAndEncode(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "org.yaml")
	if err := os.WriteFile(file, []byte(sampleCustomYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := cat.SHA256
	if err := cat.LoadCustom([]string{dir}); err != nil {
		t.Fatalf("LoadCustom: %v", err)
	}
	if cat.SHA256 == baseSHA {
		t.Error("catalog_sha256 did not change after loading custom checks")
	}
	if cat.Lookup("org.team-label") == nil || cat.Lookup("custom.require-team-label") == nil {
		t.Fatal("custom check or alias not indexed")
	}
	// Verify rebuildIndex kept every c.byID pointer pointing into the live c.Checks slice.
	for i := range cat.Checks {
		d := &cat.Checks[i]
		if cat.Lookup(d.ID) != d {
			t.Fatalf("c.byID[%s] does not point to live c.Checks[%d]", d.ID, i)
		}
	}

	podPass := &observation.Resource{
		Ref:    observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: "ok", UID: "pod-1"},
		Labels: map[string]any{"team": "payments"},
		Properties: map[string]any{
			"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "registry.internal/app:1"}}},
		},
	}
	podFail := &observation.Resource{
		Ref:    observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: "bad", UID: "pod-2"},
		Labels: map[string]any{},
		Properties: map[string]any{
			"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "docker.io/nginx:latest"}}},
		},
	}
	podKubeSystem := &observation.Resource{
		Ref:    observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "kube-system", Name: "dns", UID: "pod-3"},
		Labels: map[string]any{},
		Properties: map[string]any{
			"spec": map[string]any{"containers": []any{map[string]any{"name": "dns", "image": "registry.internal/dns:1"}}},
		},
	}
	podWithheld := &observation.Resource{
		Ref:    observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: "masked", UID: "pod-4"},
		Labels: map[string]any{"team": "sec"},
		Properties: map[string]any{
			"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": map[string]any{"$kubeseek_unknown": true}}}},
		},
	}
	svcFail := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "Service", Namespace: "shop", Name: "web", UID: "svc-1"},
		Properties: map[string]any{
			"spec": map[string]any{"ports": []any{map[string]any{"port": int64(80)}}},
		},
	}
	svcPass := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "Service", Namespace: "shop", Name: "api", UID: "svc-2"},
		Properties: map[string]any{
			"spec": map[string]any{"ports": []any{map[string]any{"port": int64(443)}}},
		},
	}

	cols := map[string]*observation.Collection{
		podCollection:     {Status: "COMPLETE"},
		serviceCollection: {Status: "COMPLETE"},
	}
	for _, k := range templateWorkloads {
		cols[k] = &observation.Collection{Status: "COMPLETE"}
	}
	snap := &observation.Snapshot{
		Doc:         map[string]any{"collector": map[string]any{"posture_fields": PostureFieldsMarker}},
		Collections: cols,
		Resources:   []*observation.Resource{podPass, podFail, podKubeSystem, podWithheld, svcFail, svcPass},
	}
	ctx := &observation.Context{
		Snapshot:    snap,
		SnapshotSHA: strings.Repeat("a", 64),
	}

	res, err := Evaluate(Input{
		Ctx:           ctx,
		Catalog:       cat,
		Only:          []string{"custom.require-team-label", "custom.internal-registry", "custom.service-no-http-port"},
		EngineVersion: "test-engine",
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	// Encode validates the full checks-results-v1.json schema and CheckReferences!
	if _, err := Encode(res); err != nil {
		t.Fatalf("Encode rejected custom checks output: %v", err)
	}

	byID := map[string]ch.Check{}
	for _, c := range res.Checks {
		byID[c.ID] = c
	}

	// require-team-label skips kube-system pod via rule.match -> 3 pods judged (2 pass, 1 fail)
	cTeam := byID["custom.require-team-label"]
	if cTeam.Result != ch.Fail || cTeam.Counts.Pass != 2 || cTeam.Counts.Fail != 1 || cTeam.Counts.Unknown != 0 {
		t.Errorf("custom.require-team-label = %s %+v, want FAIL (2 pass, 1 fail, 0 unknown)", cTeam.Result, cTeam.Counts)
	}

	// internal-registry: pod-1 & pod-3 pass, pod-2 fail, pod-4 withheld -> unknown
	cReg := byID["custom.internal-registry"]
	if cReg.Result != ch.Fail || cReg.Counts.Pass != 2 || cReg.Counts.Fail != 1 || cReg.Counts.Unknown != 1 {
		t.Errorf("custom.internal-registry = %s %+v, want FAIL (2 pass, 1 fail, 1 unknown)", cReg.Result, cReg.Counts)
	}
	for _, o := range cReg.Objects {
		if o.Name == "masked" && (o.Result != ch.Unknown || o.Reason == nil || *o.Reason != reasonWithheld) {
			t.Errorf("masked pod = %+v, want UNKNOWN(WITHHELD)", o)
		}
	}

	// service-no-http-port: svc-1 fail, svc-2 pass
	cSvc := byID["custom.service-no-http-port"]
	if cSvc.Result != ch.Fail || cSvc.Counts.Pass != 1 || cSvc.Counts.Fail != 1 {
		t.Errorf("custom.service-no-http-port = %s %+v, want FAIL (1 pass, 1 fail)", cSvc.Result, cSvc.Counts)
	}
}

func TestCustomChecksRejectsInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "collides with built-in id",
			yaml: strings.Replace(sampleCustomYAML, "custom.require-team-label", "pod.privileged", 1),
			want: "already defined",
		},
		{
			name: "invalid CEL expression",
			yaml: strings.Replace(sampleCustomYAML, `object.spec.ports.all(p, p.port != 80)`, `unknownFn(object)`, 1),
			want: "unsupported CEL function",
		},
		{
			name: "Pod combined with Service",
			yaml: strings.Replace(sampleCustomYAML, `target: [Pod]`, `target: [Pod, Service]`, 1),
			want: "cannot combine Pod",
		},
		{
			name: "unlabelled group",
			yaml: strings.Replace(sampleCustomYAML, `group: custom`, `group: missing-group`, 1),
			want: "has no label",
		},
		{
			name: "uncollected container env.value",
			yaml: strings.Replace(sampleCustomYAML, `object.spec.containers.all(c, c.image.startsWith("registry.internal/"))`, `object.spec.containers.all(c, !has(c.env) || c.env.all(e, !has(e.value)))`, 1),
			want: "spec.containers.env.value",
		},
		{
			name: "uncollected annotation key",
			yaml: strings.Replace(sampleCustomYAML, `object.spec.ports.all(p, p.port != 80)`, `"custom.io/foo" in object.metadata.annotations`, 1),
			want: "not collected",
		},
		{
			name: "ConfigMap target rejected by schema",
			yaml: strings.Replace(sampleCustomYAML, `target: [Service]`, `target: [ConfigMap]`, 1),
			want: "schema_validation_failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "bad.yaml")
			if err := os.WriteFile(f, []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			cat, err := LoadCatalog()
			if err != nil {
				t.Fatal(err)
			}
			err = cat.LoadCustom([]string{f})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("LoadCustom error = %v, want %q", err, tc.want)
			}
		})
	}
}

// On a snapshot without posture fields the match still runs first: objects it
// excludes are skipped, not counted unknown.
func TestCustomRuleMatchBeforePostureGate(t *testing.T) {
	match, err := cel.Parse(`object.metadata.namespace == "shop"`)
	if err != nil {
		t.Fatal(err)
	}
	expr, err := cel.Parse(`true`)
	if err != nil {
		t.Fatal(err)
	}
	rule := &CustomRule{Expr: expr, Match: match, Field: "rule", NeedsPosture: true}
	obj := func(ns string) map[string]any {
		return cel.ResourceObject(&observation.Resource{Ref: observation.ResourceRef{APIVersion: "v1", Kind: "Service", Namespace: ns, Name: "x"}})
	}
	if j := evalCustomRule(rule, obj("other"), false); !j.skip {
		t.Fatalf("excluded object: %+v, want skip", j)
	}
	if j := evalCustomRule(rule, obj("shop"), false); j.skip || j.result != ch.Unknown {
		t.Fatalf("matched object on legacy snapshot: %+v, want unknown", j)
	}
	if j := evalCustomRule(rule, obj("shop"), true); j.result != ch.Pass {
		t.Fatalf("matched object with posture fields: %+v, want pass", j)
	}
	rule.MatchPosture = true
	if j := evalCustomRule(rule, obj("other"), false); j.skip || j.result != ch.Unknown {
		t.Fatalf("posture match on legacy snapshot: %+v, want unknown", j)
	}
}
