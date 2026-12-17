package mcp

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"
)

// The server tells clients its icon: the KubeSeek mark as a PNG data URI.
func TestServerInfoIcon(t *testing.T) {
	s, _ := newTestServer(t)
	info := session(t, s).InitializeResult().ServerInfo
	if info == nil || len(info.Icons) != 1 {
		t.Fatalf("server info icons: %+v", info)
	}
	ic := info.Icons[0]
	const prefix = "data:image/png;base64,"
	if ic.MIMEType != "image/png" || !strings.HasPrefix(ic.Source, prefix) {
		t.Fatalf("icon %q %q", ic.MIMEType, ic.Source[:min(len(ic.Source), 40)])
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ic.Source, prefix))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || cfg.Width != 128 || cfg.Height != 128 || len(ic.Sizes) != 1 || ic.Sizes[0] != "128x128" {
		t.Fatalf("icon png %dx%d sizes %v: %v", cfg.Width, cfg.Height, ic.Sizes, err)
	}
}
