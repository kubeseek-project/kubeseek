package exceptions

import (
	"strings"
	"testing"
	"time"
)

const sample = `format: kubeseek.exceptions.v1
exceptions:
  - id: ci-bot-db
    scenario: KubeSeek-022
    path: p001
    match:
      source: {kind: ServiceAccount, namespace: ci, name: ci-bot}
      target: {kind: Secret, namespace: prod}
    reason: CI reads the DB password at deploy time until Vault
    owner: platform
    expires: 2027-03-31
  - id: whole-016
    scenario: KubeSeek-016
    reason: lab cluster
    expires: "2027-01-01T00:00:00Z"
`

var now = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

func mustParse(t *testing.T, s string) *Set {
	t.Helper()
	set, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestParseYAMLAndJSON(t *testing.T) {
	set := mustParse(t, sample)
	if len(set.Exceptions) != 2 || set.SHA256 == "" {
		t.Fatalf("parsed %+v", set)
	}
	e := set.Exceptions[0]
	// a YAML date stays the text it was written as and lasts through that day
	if e.Expires != "2027-03-31" || !e.Expiry().Equal(time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expires %q -> %v", e.Expires, e.Expiry())
	}
	if e.Match == nil || e.Match.Source.Name != "ci-bot" || e.Match.Target.Namespace != "prod" || e.Match.Via != nil {
		t.Fatalf("match %+v", e.Match)
	}
	if got := set.Scenarios(); strings.Join(got, ",") != "KubeSeek-016,KubeSeek-022" {
		t.Fatalf("scenarios %v", got)
	}
	js := mustParse(t, `{"format":"kubeseek.exceptions.v1","exceptions":[{"id":"a","scenario":"KubeSeek-001","reason":"r","expires":"2027-01-01"}]}`)
	if js.Exceptions[0].Path != "" || js.Exceptions[0].Match != nil {
		t.Fatalf("json %+v", js.Exceptions[0])
	}
}

func TestParseRejects(t *testing.T) {
	head := "format: kubeseek.exceptions.v1\nexceptions:\n"
	for name, doc := range map[string]string{
		"format":        "format: other\nexceptions: []\n",
		"unknown field": head + "  - {id: a, scenario: S, reason: r, expires: 2027-01-01, approved_by: x}\n",
		"no expires":    head + "  - {id: a, scenario: S, reason: r}\n",
		"bad expires":   head + "  - {id: a, scenario: S, reason: r, expires: 2027-13-40}\n",
		"blank reason":  head + "  - {id: a, scenario: S, reason: '   ', expires: 2027-01-01}\n",
		"long reason":   head + "  - {id: a, scenario: S, reason: " + strings.Repeat("가", MaxReason+1) + ", expires: 2027-01-01}\n",
		"duplicate id":  head + "  - {id: a, scenario: S, reason: r, expires: 2027-01-01}\n  - {id: a, scenario: T, reason: r, expires: 2027-01-01}\n",
		"empty match":   head + "  - {id: a, scenario: S, reason: r, expires: 2027-01-01, match: {}}\n",
		"empty ref":     head + "  - {id: a, scenario: S, reason: r, expires: 2027-01-01, match: {source: {}}}\n",
		"bad path key":  head + "  - {id: a, scenario: S, path: 'p 1', reason: r, expires: 2027-01-01}\n",
		"alias":         head + "  - &x {id: a, scenario: S, reason: r, expires: 2027-01-01}\n  - *x\n",
		"duplicate key": head + "  - {id: a, id: b, scenario: S, reason: r, expires: 2027-01-01}\n",
		"empty":         "  \n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func boolp(b bool) *bool  { return &b }
func intp(n int64) *int64 { return &n }
func complete() *Retention {
	return &Retention{"COMPLETE", boolp(true), boolp(false), intp(0), intp(0)}
}

func sa(uid string) map[string]any  { return map[string]any{"kind": "ServiceAccount", "uid": uid} }
func obj(uid string) map[string]any { return map[string]any{"kind": "Secret", "uid": uid} }

func digest() *Digest {
	return &Digest{
		ClusterID: "k8s:a", ObjectNames: true,
		Names: map[string]Name{
			"sa-ci":   {"ServiceAccount", "ci", "ci-bot"},
			"sa-web":  {"ServiceAccount", "web", "web"},
			"sa-mid":  {"ServiceAccount", "ci", "builder"},
			"sec-db":  {"Secret", "prod", "db-cred"},
			"sec-api": {"Secret", "prod", "api-key"},
			"svc":     {"Service", "prod", "db"},
		},
		Paths: []DigestPath{
			{Scenario: "KubeSeek-022", Path: "p001", Value: "TRUE", Retention: complete(), Connections: []Connection{
				{Source: sa("sa-ci"), Target: obj("sec-db")},
				{Source: sa("sa-ci"), Target: obj("sec-api")},
			}},
			{Scenario: "KubeSeek-022", Path: "p002", Value: "TRUE", Retention: complete(), Connections: []Connection{
				{Source: sa("sa-ci"), Target: obj("sec-db")},
				{Source: sa("sa-web"), Target: obj("sec-db")},
			}},
			{Scenario: "KubeSeek-016", Path: "p001", Value: "TRUE"},
			{Scenario: "KubeSeek-019", Path: "p001", Value: "FALSE"},
		},
	}
}

func TestApply(t *testing.T) {
	res := Apply(mustParse(t, sample), digest(), now)
	want := map[string]struct {
		state   State
		matched int
		why     string
	}{
		// both connections start from ci/ci-bot and reach a prod Secret
		"KubeSeek-022/p001": {Accepted, 2, ""},
		// the exception names p001 only
		"KubeSeek-022/p002": {Open, 0, ""},
		// whole-path exception, connections or retention do not matter
		"KubeSeek-016/p001": {Accepted, 0, ""},
	}
	if len(res.Paths) != 3 || res.Accepted != 2 || res.Partial != 0 {
		t.Fatalf("result %+v", res)
	}
	for _, p := range res.Paths {
		w := want[p.Key()]
		if p.State != w.state || p.Matched != w.matched || p.Why != w.why {
			t.Errorf("%s: %+v, want %+v", p.Key(), p, w)
		}
	}
	if res.Path("KubeSeek-019", "p001") != nil {
		t.Fatal("a FALSE path got a state")
	}
	if len(res.Unused) != 0 || len(res.Expired) != 0 {
		t.Fatalf("unused %v expired %v", res.Unused, res.Expired)
	}
}

func scoped(match string) string {
	return "format: kubeseek.exceptions.v1\nexceptions:\n  - id: x\n    scenario: KubeSeek-022\n    reason: r\n    expires: 2027-01-01\n    match: " + match + "\n"
}

func TestApplyPartial(t *testing.T) {
	// covers ci/ci-bot only: p002 also holds from web/web
	res := Apply(mustParse(t, scoped("{source: {namespace: ci, name: ci-bot}}")), digest(), now)
	p := res.Path("KubeSeek-022", "p002")
	if p.State != PartiallyAccepted || p.Why != WhyConnectionsUnmatched || p.Matched != 1 || !p.Open() {
		t.Fatalf("p002 %+v", p)
	}
	if res.Path("KubeSeek-022", "p001").State != Accepted || res.Partial != 1 {
		t.Fatalf("result %+v", res)
	}

	// every retained connection matches but witnesses were not all retained
	for name, r := range map[string]*Retention{
		"partial":     {"PARTIAL", boolp(true), boolp(false), intp(0), intp(0)},
		"untraced":    {"COMPLETE", boolp(true), boolp(false), intp(3), intp(0)},
		"unprojected": {"COMPLETE", boolp(true), boolp(false), intp(0), intp(1)},
		"stopped":     {"COMPLETE", boolp(true), boolp(true), intp(0), intp(0)},
		"enumeration": {"COMPLETE", boolp(false), boolp(false), intp(0), intp(0)},
		"old digest":  {Status: "COMPLETE"},
		"none":        nil,
	} {
		d := digest()
		d.Paths[0].Retention = r
		p := Apply(mustParse(t, scoped("{target: {kind: Secret, namespace: prod}}")), d, now).Path("KubeSeek-022", "p001")
		if p.State != PartiallyAccepted || p.Why != WhyWitnessesIncomplete {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestApplyFailsSafe(t *testing.T) {
	// without object names no condition can be checked
	d := digest()
	d.ObjectNames = false
	res := Apply(mustParse(t, scoped("{source: {namespace: ci}}")), d, now)
	if p := res.Path("KubeSeek-022", "p001"); p.State != Open || len(res.Unused) != 1 {
		t.Fatalf("no names: %+v unused %v", p, res.Unused)
	}
	// a connection without a target meets no target condition
	d = digest()
	d.Paths[0].Connections[1].Target = nil
	if p := Apply(mustParse(t, scoped("{target: {namespace: prod}}")), d, now).Path("KubeSeek-022", "p001"); p.State != PartiallyAccepted {
		t.Fatalf("no target: %+v", p)
	}
}

func TestApplyVia(t *testing.T) {
	d := digest()
	d.Paths[0].Connections[0].Via = []string{"sa-mid"}
	d.Paths[0].Connections[1].Via = []string{"sa-web", "sa-mid"}
	if p := Apply(mustParse(t, scoped("{via: {namespace: ci, name: builder}}")), d, now).Path("KubeSeek-022", "p001"); p.State != Accepted {
		t.Fatalf("via: %+v", p)
	}
	if p := Apply(mustParse(t, scoped("{via: {namespace: web}}")), d, now).Path("KubeSeek-022", "p001"); p.State != PartiallyAccepted {
		t.Fatalf("via one: %+v", p)
	}
}

func TestApplyResolvesEnds(t *testing.T) {
	d := digest()
	d.Paths[0].Connections = []Connection{
		{Source: map[string]any{"kind": "PodContainer", "uid": "sa-ci", "container": "c"},
			Target: map[string]any{"kind": "ServiceEndpoint", "service_ref": map[string]any{"kind": "Service", "uid": "svc"}, "backend_ref": map[string]any{"uid": "x"}}},
		{Source: sa("sa-ci"), Target: map[string]any{"kind": "Receiver", "name": "attacker", "port": 443}},
		{Source: sa("sa-ci"), Target: map[string]any{"kind": "CloudIdentity", "provider": "aws", "mechanism": "eks_irsa", "id": "arn:aws:iam::123456789012:role/app"}},
		// EC2 IMDS targets also carry the node they are reached through.
		{Source: sa("sa-ci"), Target: map[string]any{"kind": "CloudIdentity", "provider": "aws", "mechanism": "ec2_imds", "id": "arn:aws:iam::123456789012:role/node", "node_uid": "sa-ci"}},
	}
	set := mustParse(t, "format: kubeseek.exceptions.v1\nexceptions:\n"+
		"  - {id: svc, scenario: KubeSeek-022, reason: r, expires: 2027-01-01, match: {target: {kind: Service, name: db}}}\n"+
		"  - {id: rcv, scenario: KubeSeek-022, reason: r, expires: 2027-01-01, match: {target: {kind: Receiver, name: attacker}}}\n"+
		"  - {id: ci, scenario: KubeSeek-022, reason: r, expires: 2027-01-01, match: {target: {kind: CloudIdentity, name: 'arn:aws:iam::123456789012:role/app'}}}\n"+
		"  - {id: imds, scenario: KubeSeek-022, reason: r, expires: 2027-01-01, match: {target: {kind: CloudIdentity, name: 'arn:aws:iam::123456789012:role/node'}}}\n")
	p := Apply(set, d, now).Path("KubeSeek-022", "p001")
	if p.State != Accepted || strings.Join(p.Exceptions, ",") != "ci,imds,rcv,svc" {
		t.Fatalf("ends: %+v", p)
	}
}

// The server keeps exceptions in its store: Make gives Apply the same
// exception a file would, and Check holds a match to the schema's rules.
func TestMakeAndCheck(t *testing.T) {
	m := &Match{Source: &Ref{Namespace: "ci", Name: "ci-bot"}}
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	set := &Set{Exceptions: []Exception{Make("x", "KubeSeek-022", "p001", m, "r", now.Add(time.Hour))}}
	if p := Apply(set, digest(), now).Path("KubeSeek-022", "p001"); p.State != Accepted {
		t.Fatalf("made: %+v", p)
	}
	if p := Apply(set, digest(), now.Add(time.Hour)).Path("KubeSeek-022", "p001"); p.State != Open {
		t.Fatalf("made, expired: %+v", p)
	}
	for _, bad := range []*Match{{}, {Via: &Ref{}}, {Target: &Ref{Name: strings.Repeat("x", 254)}}} {
		if bad.Check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (*Match)(nil).Check() != nil {
		t.Error("no match is the whole path")
	}
}

func TestApplyExpiryAndCluster(t *testing.T) {
	set := mustParse(t, "format: kubeseek.exceptions.v1\nexceptions:\n"+
		"  - {id: old, scenario: KubeSeek-016, reason: r, expires: 2026-12-08}\n"+
		"  - {id: today, scenario: KubeSeek-016, reason: r, expires: 2026-12-09}\n"+
		"  - {id: other, scenario: KubeSeek-016, reason: r, expires: 2027-01-01, cluster: 'k8s:b'}\n"+
		"  - {id: spare, scenario: KubeSeek-099, reason: r, expires: 2027-01-01}\n")
	res := Apply(set, digest(), now)
	if strings.Join(res.Expired, ",") != "old" || strings.Join(res.OtherCluster, ",") != "other" || strings.Join(res.Unused, ",") != "spare" {
		t.Fatalf("expired %v other %v unused %v", res.Expired, res.OtherCluster, res.Unused)
	}
	// a date lasts through that day (UTC)
	if p := res.Path("KubeSeek-016", "p001"); p.State != Accepted || strings.Join(p.Exceptions, ",") != "today" {
		t.Fatalf("today: %+v", p)
	}
	if p := Apply(set, digest(), now.Add(24*time.Hour)).Path("KubeSeek-016", "p001"); p.State != Open {
		t.Fatalf("after expiry: %+v", p)
	}
}
