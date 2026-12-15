package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect/fakeapi"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// collectWith is collectFake with options changed by set.
func collectWith(t *testing.T, f *fakeapi.API, set func(*Options)) (*Result, *observation.Snapshot) {
	t.Helper()
	o := fixedOptions()
	set(&o)
	r, err := Collect(context.Background(), f, o)
	if err != nil {
		t.Fatal(err)
	}
	snapDoc, _ := roundTrip(t, r.Snapshot)
	supDoc, _ := roundTrip(t, r.Supplement)
	snap, err := observation.ParseSnapshot(snapDoc)
	if err != nil {
		t.Fatalf("engine rejects the snapshot: %v", err)
	}
	sup, err := observation.ParseSupplement(supDoc)
	if err != nil {
		t.Fatalf("engine rejects the supplement: %v", err)
	}
	if err := observation.Bind(snap, sup); err != nil {
		t.Fatalf("engine cannot bind the supplement: %v", err)
	}
	return r, snap
}

// onlyIn refuses everything but the namespaces given (and, with
// namespaceList, the Namespace list): a Role-bound reader.
func onlyIn(namespaceList bool, namespaces ...string) func(string) bool {
	return func(p string) bool {
		if namespaceList && p == "/api/v1/namespaces" {
			return false
		}
		for _, ns := range namespaces {
			if strings.Contains(p, "/namespaces/"+ns+"/") {
				return false
			}
		}
		return true
	}
}

func nsRecord(t *testing.T, snap *observation.Snapshot, key string) map[string]any {
	t.Helper()
	c := snap.Collections[key]
	if c == nil {
		t.Fatalf("no collection %s", key)
	}
	m, _ := c.Row["namespaces"].(map[string]any)
	return m
}

func strList(v any) []string {
	var out []string
	for _, x := range asList(v) {
		out = append(out, str(x))
	}
	return out
}

func TestNamespaceListedReadsReadableNamespaces(t *testing.T) {
	f := fakeapi.Cluster()
	f.Forbid = onlyIn(true, "default")
	r, snap := collectWith(t, f, func(*Options) {})
	if r.ClusterID != "k8s:ns-ks" {
		t.Fatalf("cluster id %q", r.ClusterID)
	}
	pods := snap.Collections["K8S::core::Pod"]
	if pods.Status != "PARTIAL_SELECTOR" || pods.Reason != "cluster_list_forbidden" {
		t.Fatalf("pods %+v", pods)
	}
	rec := nsRecord(t, snap, "K8S::core::Pod")
	if rec["enumeration"] != "listed" || strings.Join(strList(rec["complete"]), ",") != "default" ||
		strings.Join(strList(rec["forbidden"]), ",") != "kube-system" {
		t.Fatalf("namespaces %v", rec)
	}
	// rows only from the namespaces read; the kube-system Pod is unknown
	if snap.ByUID["pod-app"] == nil || snap.ByUID["pod-apiserver"] != nil {
		t.Fatal("rows must come from default only")
	}
	if p := snap.ByUID["pod-app"]; p.Supplement == nil || p.Supplement.Fields["scenarioQuotaComputeCharge"] == nil {
		t.Fatal("quota charge of a Pod read in its namespace not bound")
	}
	// cluster-scoped kinds refused stay unknown, with no rows
	if n := snap.Collections["K8S::core::Node"]; n.Status != "UNKNOWN" || n.Row["namespaces"] != nil || snap.ByUID["node-1"] != nil {
		t.Fatalf("nodes %+v", n)
	}
	if ns := snap.Collections["K8S::core::Namespace"]; ns.Status != "COMPLETE" {
		t.Fatalf("namespaces %+v", ns)
	}
	if ok, why := pods.Decided(func() int { return 1 }); ok || why != "partial_selector:cluster_list_forbidden" {
		t.Fatalf("a partial collection must not be decided: %v %q", ok, why)
	}
	if r.Partial == 0 || r.Partial > r.Incomplete {
		t.Fatalf("partial %d incomplete %d", r.Partial, r.Incomplete)
	}
}

func TestNamespaceGivenAndContextDefault(t *testing.T) {
	ca := testCA(t)
	cases := []struct {
		name       string
		set        func(*Options)
		enumerated string
		complete   string
	}{
		{"given", func(o *Options) { o.Namespaces = []string{"default", "missing"}; o.ContextNamespace = "other" }, "given", "default,missing"},
		{"context", func(o *Options) { o.ContextNamespace = "default" }, "context_default", "default"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeapi.Cluster()
			addRootCA(f, "default", ca)
			f.Forbid = onlyIn(false, "default", "missing")
			r, snap := collectWith(t, f, tc.set)
			sum := sha256.Sum256(ca)
			if want := "k8s-ca:" + hex.EncodeToString(sum[:]); r.ClusterID != want {
				t.Fatalf("cluster id %q, want %q", r.ClusterID, want)
			}
			if b := str(get(r.Snapshot, "collector", "cluster_id_basis")); b != "root_ca_sha256" {
				t.Errorf("basis %q", b)
			}
			rec := nsRecord(t, snap, "K8S::core::Pod")
			if rec["enumeration"] != tc.enumerated || strings.Join(strList(rec["complete"]), ",") != tc.complete {
				t.Fatalf("namespaces %v", rec)
			}
			if ns := snap.Collections["K8S::core::Namespace"]; ns.Status != "UNKNOWN" {
				t.Fatalf("namespace list %+v", ns)
			}
			// the CA certificate is kept only as its hash
			if text := snapshotText(t, r); strings.Contains(text, "BEGIN CERTIFICATE") {
				t.Fatal("certificate in the output")
			}
		})
	}
}

func TestNamespaceNoneNamedFails(t *testing.T) {
	f := fakeapi.Cluster()
	f.Forbid = onlyIn(false, "default")
	_, err := Collect(context.Background(), f, fixedOptions())
	if err == nil || !strings.Contains(err.Error(), "namespaces_not_collected") {
		t.Fatalf("err %v", err)
	}
}

func TestKubeSystemGetNamesCluster(t *testing.T) {
	f := fakeapi.Cluster()
	f.Forbid = func(p string) bool { return p != "/api/v1/namespaces/kube-system" && onlyIn(false, "default")(p) }
	r, _ := collectWith(t, f, func(o *Options) { o.ContextNamespace = "default" })
	if r.ClusterID != "k8s:ns-ks" {
		t.Fatalf("cluster id %q", r.ClusterID)
	}
}

func snapshotText(t *testing.T, r *Result) string {
	_, a := roundTrip(t, r.Snapshot)
	_, b := roundTrip(t, r.Supplement)
	return a + b
}

func testCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func addRootCA(f *fakeapi.API, ns string, der []byte) {
	cm := map[string]any{"metadata": fakeapi.Meta("kube-root-ca.crt", ns, "cm-root-ca-"+ns),
		"data": map[string]any{"ca.crt": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}}
	for i := range f.Resources {
		if f.Resources[i].Group == "" && f.Resources[i].Name == "configmaps" {
			f.Resources[i].Objects = append(f.Resources[i].Objects, cm)
		}
	}
}
