package mcp

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/url"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPOptions configures the Streamable HTTP transport.
type HTTPOptions struct {
	Token          string   // required bearer token ("" allowed only on loopback)
	AllowedOrigins []string // extra allowed Origin values besides loopback
}

// HTTPHandler serves MCP over the SDK's Streamable HTTP transport in
// stateless JSON mode: every POST /mcp carries one JSON-RPC message and
// gets a JSON response (202 for notifications); no session ids and no SSE
// stream. Before the SDK sees a request, a browser Origin must be loopback
// or listed, and the bearer token must match when one is set.
func (s *Server) HTTPHandler(opt HTTPOptions) http.Handler {
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s.sdk },
		&sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxMessageBytes})
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if !originAllowed(r.Header.Get("Origin"), opt.AllowedOrigins) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if opt.Token != "" {
			got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="kubeseek"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

// originAllowed blocks DNS-rebinding: browsers send Origin, and only
// loopback origins (or explicitly allowed ones) may call the server.
func originAllowed(origin string, extra []string) bool {
	if origin == "" {
		return true // non-browser clients
	}
	for _, o := range extra {
		if o == origin {
			return true
		}
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return IsLoopback(u.Hostname())
}

// IsLoopback reports whether host is a loopback name or address.
func IsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
