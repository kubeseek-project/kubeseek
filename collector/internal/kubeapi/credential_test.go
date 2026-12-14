package kubeapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func fakeJWT(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(payload)) + "." + enc([]byte("sig"))
}

// TestCredential: what each kind of credential says of itself, and never
// its value.
func TestCredential(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "kubernetes-admin"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "kubernetes-admin"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	b64 := func(typ string, b []byte) string {
		return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}))
	}
	sa := fakeJWT(`{"sub":"system:serviceaccount:kubeseek:kubeseek-reader","exp":1797000000}`)
	for _, c := range []struct {
		name, user string
		want       Credential
	}{
		{"service account token", "    token: " + sa, Credential{Kind: "token", Identity: "kubeseek/kubeseek-reader", Expires: time.Unix(1797000000, 0).UTC().Format(time.RFC3339)}},
		{"opaque token", "    token: abc", Credential{Kind: "token"}},
		{"bad payload", "    token: a.!!.c", Credential{Kind: "token"}},
		{"user token", "    token: " + fakeJWT(`{"sub":"alice"}`), Credential{Kind: "token"}},
		{"client certificate", "    client-certificate-data: " + b64("CERTIFICATE", der) + "\n    client-key-data: " + b64("EC PRIVATE KEY", keyDER),
			Credential{Kind: "client-certificate", Identity: "kubernetes-admin", Expires: "2027-01-02T03:04:05Z"}},
		{"exec", "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: aws", Credential{Kind: "exec"}},
	} {
		c2, err := New(Options{Kubeconfig: writeKubeconfig(t, "https://10.0.0.1:6443", c.user, "")})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := c2.Credential()
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		if strings.Contains(got.Identity+got.Expires, "abc") || strings.Contains(got.Identity, sa) {
			t.Errorf("%s: the value leaks: %+v", c.name, got)
		}
	}
}
