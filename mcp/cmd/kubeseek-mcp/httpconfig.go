package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/mcp"
)

const minTokenLen = 16

// httpConfig is what "mcp serve --transport http" was asked for.
type httpConfig struct {
	Listen         string
	Token          string // --token or env KUBESEEK_MCP_TOKEN
	TokenFlag      bool   // the token came in as a command-line argument
	TokenFile      string
	NoAuth         bool
	TLSCert        string
	TLSKey         string
	AllowRemote    bool
	AllowPlaintext bool
}

// check enforces the HTTP rules and returns the bearer token to require:
//   - a token (16+ characters) always, unless --no-auth on loopback;
//   - a non-loopback address only with --allow-remote and TLS, or with
//     --allow-plaintext when a TLS-terminating proxy sits in front.
func (c httpConfig) check() (string, error) {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return "", fmt.Errorf("--listen: %w", err)
	}
	loopback := mcp.IsLoopback(host)
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return "", errors.New("--tls-cert and --tls-key go together")
	}
	tok := c.Token
	if c.TokenFile != "" {
		if c.TokenFlag {
			return "", errors.New("pass --token or --token-file, not both")
		}
		b, err := readSecretFile(c.TokenFile)
		if err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		tok = strings.TrimSpace(string(b))
	}
	if c.NoAuth {
		if !loopback {
			return "", errors.New("--no-auth is only allowed on a loopback --listen")
		}
		if tok != "" {
			return "", errors.New("--no-auth conflicts with a token")
		}
		return "", nil
	}
	if len(tok) < minTokenLen {
		return "", fmt.Errorf("http needs a bearer token of %d+ characters: set env KUBESEEK_MCP_TOKEN or --token-file (or --no-auth on loopback)", minTokenLen)
	}
	if !loopback {
		if !c.AllowRemote {
			return "", errors.New("refusing a non-loopback --listen without --allow-remote")
		}
		if c.TLSCert == "" && !c.AllowPlaintext {
			return "", errors.New("a non-loopback listener needs --tls-cert/--tls-key (or --allow-plaintext behind a TLS-terminating proxy)")
		}
	}
	return tok, nil
}

func readSecretFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 4<<10))
}
