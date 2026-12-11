package exceptions

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

func exampleChecks(t *testing.T) *checks.Results {
	t.Helper()
	raw, err := os.ReadFile("../examples/checks/checks.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := checks.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const checkSample = `format: kubeseek.exceptions.v1
exceptions:
  - id: calico-privileged
    check: pod.privileged
    match: {kind: DaemonSet, namespace: kube-system, name: calico-node}
    reason: the CNI sets up the node network
    expires: 2027-06-30
  - id: nonroot-all
    check: pod.run-as-nonroot
    reason: images are rebuilt next quarter
    expires: 2027-06-30
  - id: shop-netpol
    check: ns.no-network-policy
    match: {kind: Namespace, name: shop}
    reason: the shop namespace is behind a firewall
    expires: 2027-06-30
  - id: netpol-other-ns
    check: ns.no-network-policy
    match: {kind: Namespace, namespace: x, name: shop}
    reason: a namespace has no namespace, so this covers nothing
    expires: 2027-06-30
  - id: hostports-all
    check: pod.host-ports
    reason: unknown objects cannot be accepted
    expires: 2027-06-30
  - id: old-one
    check: pod.privileged
    reason: expired
    expires: 2026-01-01
  - id: other-cluster
    check: pod.privileged
    cluster: another
    reason: written for another cluster
    expires: 2027-06-30
  - id: no-such-check
    check: pod.nope
    reason: the check does not exist
    expires: 2027-06-30
  - id: a-path
    scenario: KubeSeek-016
    reason: a path exception next to the check ones
    expires: 2027-06-30
`

func TestParseCheckExceptions(t *testing.T) {
	set := mustParse(t, checkSample)
	e := set.Exceptions[0]
	if !e.IsCheck() || e.Scenario != "" || e.Match != nil || e.Object == nil ||
		*e.Object != (Ref{Kind: "DaemonSet", Namespace: "kube-system", Name: "calico-node"}) {
		t.Fatalf("check exception %+v", e)
	}
	if set.Exceptions[1].Object != nil {
		t.Fatalf("whole check %+v", set.Exceptions[1])
	}
	if got := strings.Join(set.Scenarios(), ","); got != "KubeSeek-016" {
		t.Fatalf("scenarios %s", got)
	}
	if got := strings.Join(set.Checks(), ","); got != "ns.no-network-policy,pod.host-ports,pod.nope,pod.privileged,pod.run-as-nonroot" {
		t.Fatalf("checks %s", got)
	}
	// written as JSON and read again, the set is the same
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	again := mustParse(t, string(b))
	for i := range set.Exceptions {
		a, z := set.Exceptions[i], again.Exceptions[i]
		a.expiry, z.expiry = z.expiry, a.expiry
		if !reflect.DeepEqual(a, z) {
			t.Fatalf("round trip %d: %+v != %+v", i, set.Exceptions[i], again.Exceptions[i])
		}
	}
	if !strings.Contains(string(b), `"check":"pod.privileged","match":{"kind":"DaemonSet"`) {
		t.Fatalf("written %s", b)
	}
}

func TestParseRejectsCheckExceptions(t *testing.T) {
	head := "format: kubeseek.exceptions.v1\nexceptions:\n"
	for name, doc := range map[string]string{
		"scenario and check": head + "  - {id: a, scenario: S, check: pod.privileged, reason: r, expires: 2027-01-01}\n",
		"neither":            head + "  - {id: a, reason: r, expires: 2027-01-01}\n",
		"check with path":    head + "  - {id: a, check: pod.privileged, path: p001, reason: r, expires: 2027-01-01}\n",
		"check, path match":  head + "  - {id: a, check: pod.privileged, match: {source: {kind: Pod}}, reason: r, expires: 2027-01-01}\n",
		"check, empty match": head + "  - {id: a, check: pod.privileged, match: {}, reason: r, expires: 2027-01-01}\n",
		"check, other key":   head + "  - {id: a, check: pod.privileged, match: {kind: Pod, uid: x}, reason: r, expires: 2027-01-01}\n",
		"scenario, flat":     head + "  - {id: a, scenario: S, match: {kind: Pod}, reason: r, expires: 2027-01-01}\n",
		"bad check key":      head + "  - {id: a, check: 'pod privileged', reason: r, expires: 2027-01-01}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the kind problems come back plainly, not as a schema report
	for doc, want := range map[string]string{
		head + "  - {id: a, scenario: S, check: pod.privileged, reason: r, expires: 2027-01-01}\n": KindBoth,
		head + "  - {id: b, reason: r, expires: 2027-01-01}\n":                                     KindNeither,
		head + "  - {id: c, check: pod.privileged, path: p001, reason: r, expires: 2027-01-01}\n":  KindCheckPath,
	} {
		_, err := Parse([]byte(doc))
		var k *KindError
		if !errors.As(err, &k) || k.Problem != want || k.Exception == "" {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestResolveChecks(t *testing.T) {
	f := exampleChecks(t)
	set := mustParse(t, checkSample)
	_, err := set.ResolveChecks(NamesOf(f))
	var unknown *UnknownCheckError
	if !errors.As(err, &unknown) || unknown.Exception != "no-such-check" || unknown.Check != "pod.nope" {
		t.Fatalf("unknown check: %v", err)
	}
	set.Exceptions = append(set.Exceptions[:7], set.Exceptions[8:]...)
	renamed, err := set.ResolveChecks(NamesOf(f))
	if err != nil {
		t.Fatal(err)
	}
	want := []Renamed{{Exception: "nonroot-all", Alias: "pod.run-as-nonroot", Check: "pod.run-as-non-root"}}
	if !reflect.DeepEqual(renamed, want) {
		t.Fatalf("renamed %+v", renamed)
	}
}

func TestApplyChecks(t *testing.T) {
	f := exampleChecks(t)
	set := mustParse(t, checkSample)
	r := ApplyChecks(set, f, "this-cluster", now)

	if r.SHA256 != set.SHA256 || r.Objects != 3 || r.Accepted != 2 || r.Partial != 1 {
		t.Fatalf("counts %+v", r)
	}
	lists := map[string][]string{"whole": r.WholeCheck, "expired": r.Expired, "other": r.OtherCluster, "unknown": r.Unknown, "unused": r.Unused}
	want := map[string][]string{
		"whole":   {"nonroot-all", "hostports-all"},
		"expired": {"old-one"},
		"other":   {"other-cluster"},
		"unknown": {"no-such-check"},
		// an unknown object is not accepted; a namespace condition on a
		// cluster-scoped object meets nothing
		"unused": {"netpol-other-ns", "hostports-all"},
	}
	if !reflect.DeepEqual(lists, want) {
		t.Fatalf("lists %v", lists)
	}

	// only checks with failing objects, in file order
	var ids []string
	for _, c := range r.Checks {
		ids = append(ids, string(c.State)+":"+c.Check)
	}
	if got := strings.Join(ids, ","); got != "partially_accepted:pod.privileged,accepted:pod.run-as-non-root,accepted:ns.no-network-policy" {
		t.Fatalf("checks %s", got)
	}
	p := r.Check("pod.privileged")
	if p.Fail != 3 || p.Accepted != 1 || !reflect.DeepEqual(p.Exceptions, []string{"calico-privileged"}) {
		t.Fatalf("privileged %+v", p)
	}
	if got := r.ObjectExceptions("pod.privileged", "00000000-0000-4000-8000-000000000003"); !reflect.DeepEqual(got, []string{"calico-privileged"}) {
		t.Fatalf("calico-node %v", got)
	}
	if got := r.ObjectExceptions("pod.privileged", "00000000-0000-4000-8000-000000000001"); got != nil {
		t.Fatalf("api is not accepted: %v", got)
	}
	// the alias covers the check under its new ID
	if got := r.ObjectExceptions("pod.run-as-non-root", "00000000-0000-4000-8000-000000000001"); !reflect.DeepEqual(got, []string{"nonroot-all"}) {
		t.Fatalf("run-as-non-root %v", got)
	}

	byCheck, byObject := Tallies(f, r)
	if byCheck != (Tally{Pass: 2, Fail: 1, Unknown: 1, Accepted: 2}) || byObject != (Tally{Pass: 6, Fail: 2, Unknown: 3, Accepted: 3}) {
		t.Fatalf("tallies %+v %+v", byCheck, byObject)
	}
	if n, d := byObject.PassRate(); n != 6 || d != 8 {
		t.Fatalf("pass rate %d/%d", n, d)
	}
	if n, d := byObject.Coverage(); n != 11 || d != 14 {
		t.Fatalf("coverage %d/%d", n, d)
	}

	// path exceptions do not see check exceptions, and the other way round
	pr := Apply(set, &Digest{ClusterID: "this-cluster"}, now)
	if !reflect.DeepEqual(pr.Unused, []string{"a-path"}) || pr.Expired != nil || pr.OtherCluster != nil {
		t.Fatalf("path apply %+v", pr)
	}
}

func TestApplyChecksNone(t *testing.T) {
	f := exampleChecks(t)
	r := ApplyChecks(nil, f, "", now)
	if r.Objects != 0 || r.Accepted != 0 || len(r.Checks) != 3 {
		t.Fatalf("no exceptions %+v", r)
	}
	// with no exceptions the tallies are the file's summary
	s := f.Summary
	want := [2]Tally{{Pass: s.Checks.Pass, Fail: s.Checks.Fail, Unknown: s.Checks.Unknown},
		{Pass: s.Objects.Pass, Fail: s.Objects.Fail, Unknown: s.Objects.Unknown}}
	for _, res := range []*ChecksResult{nil, r} {
		c, o := Tallies(f, res)
		if [2]Tally{c, o} != want {
			t.Fatalf("tallies %+v %+v", c, o)
		}
	}
}

func TestRefCheckAndMakeCheck(t *testing.T) {
	if err := (&Ref{}).Check(); err == nil {
		t.Fatal("empty ref accepted")
	}
	if err := (&Ref{Name: strings.Repeat("a", 254)}).Check(); err == nil {
		t.Fatal("long ref accepted")
	}
	f := exampleChecks(t)
	set := &Set{Exceptions: []Exception{MakeCheck("x1", "pod.privileged", &Ref{Kind: "CronJob"}, "r", now.AddDate(0, 1, 0))}}
	r := ApplyChecks(set, f, "", now)
	if got := r.ObjectExceptions("pod.privileged", "00000000-0000-4000-8000-000000000004"); !reflect.DeepEqual(got, []string{"x1"}) {
		t.Fatalf("made exception %v", got)
	}
	if r := ApplyChecks(set, f, "", now.AddDate(0, 2, 0)); !reflect.DeepEqual(r.Expired, []string{"x1"}) {
		t.Fatalf("expiry %+v", r)
	}
}
