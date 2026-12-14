package kubeapi

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"time"
)

// Credential describes the credential of the context without its value:
// what kind it is, whose it is and when it stops working, for warning the
// user before a scan fails. Nothing here is a secret.
type Credential struct {
	// Kind: token, token-file, client-certificate, exec or none
	Kind string `json:"kind"`
	// Identity: the service account of a token (namespace/name) or the
	// common name of a client certificate; "" unknown
	Identity string `json:"identity,omitempty"`
	// Expires: when the token or certificate expires (RFC 3339); "" when
	// it does not say (an exec plugin's credential is not run for this)
	Expires string `json:"expires,omitempty"`
}

// Credential is the credential of the client's context.
func (c *Client) Credential() Credential {
	if c == nil {
		return Credential{Kind: "none"}
	}
	return c.cred
}

// describeCredential reads what a credential says of itself. A token is
// read as a JWT without checking its signature: the server checks it, this
// only tells the user when it ends.
func describeCredential(r *resolved) Credential {
	switch {
	case r.user.Exec != nil:
		return Credential{Kind: "exec"}
	case r.token != "":
		cr := Credential{Kind: "token"}
		if r.tokenFile != "" {
			cr.Kind = "token-file"
		}
		cr.Identity, cr.Expires = jwtClaims(r.token)
		return cr
	case len(r.certPEM) > 0:
		cr := Credential{Kind: "client-certificate"}
		if b, _ := pem.Decode(r.certPEM); b != nil {
			if cert, err := x509.ParseCertificate(b.Bytes); err == nil {
				cr.Identity = cert.Subject.CommonName
				cr.Expires = cert.NotAfter.UTC().Format(time.RFC3339)
			}
		}
		return cr
	}
	return Credential{Kind: "none"}
}

// jwtClaims are the service account and the expiry a JWT names ("" when
// it is not a JWT or does not say).
func jwtClaims(token string) (identity, expires string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", ""
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", ""
	}
	var claims struct {
		Sub string   `json:"sub"`
		Exp *float64 `json:"exp"`
	}
	if json.Unmarshal(b, &claims) != nil {
		return "", ""
	}
	if ns, name, ok := strings.Cut(strings.TrimPrefix(claims.Sub, "system:serviceaccount:"), ":"); ok && strings.HasPrefix(claims.Sub, "system:serviceaccount:") {
		identity = ns + "/" + name
	}
	if claims.Exp != nil && *claims.Exp > 0 {
		expires = time.Unix(int64(*claims.Exp), 0).UTC().Format(time.RFC3339)
	}
	return identity, expires
}
