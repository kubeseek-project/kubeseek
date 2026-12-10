package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHTTPConfig(t *testing.T) {
	tok := "0123456789abcdef"
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte(tok+"\n"), 0o600)
	cases := []struct {
		name string
		c    httpConfig
		ok   bool
		want string
	}{
		{"loopback without token", httpConfig{Listen: "127.0.0.1:8765"}, false, ""},
		{"loopback short token", httpConfig{Listen: "127.0.0.1:8765", Token: "short"}, false, ""},
		{"loopback token", httpConfig{Listen: "127.0.0.1:8765", Token: tok}, true, tok},
		{"loopback token file", httpConfig{Listen: "localhost:8765", TokenFile: file}, true, tok},
		{"token flag and file", httpConfig{Listen: "127.0.0.1:8765", Token: tok, TokenFlag: true, TokenFile: file}, false, ""},
		{"loopback no-auth", httpConfig{Listen: "127.0.0.1:8765", NoAuth: true}, true, ""},
		{"no-auth with token", httpConfig{Listen: "127.0.0.1:8765", NoAuth: true, Token: tok}, false, ""},
		{"remote no-auth", httpConfig{Listen: "0.0.0.0:8765", NoAuth: true, AllowRemote: true}, false, ""},
		{"remote without allow", httpConfig{Listen: "0.0.0.0:8765", Token: tok, TLSCert: "c", TLSKey: "k"}, false, ""},
		{"remote without tls", httpConfig{Listen: "0.0.0.0:8765", Token: tok, AllowRemote: true}, false, ""},
		{"remote empty host", httpConfig{Listen: ":8765", Token: tok, AllowRemote: true}, false, ""},
		{"remote tls", httpConfig{Listen: "0.0.0.0:8765", Token: tok, AllowRemote: true, TLSCert: "c", TLSKey: "k"}, true, tok},
		{"remote behind proxy", httpConfig{Listen: "10.0.0.5:8765", Token: tok, AllowRemote: true, AllowPlaintext: true}, true, tok},
		{"cert without key", httpConfig{Listen: "127.0.0.1:8765", Token: tok, TLSCert: "c"}, false, ""},
		{"bad listen", httpConfig{Listen: "8765", Token: tok}, false, ""},
	}
	for _, c := range cases {
		got, err := c.c.check()
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: got %q, %v", c.name, got, err)
		}
	}
}
