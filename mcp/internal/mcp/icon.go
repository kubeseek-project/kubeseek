package mcp

import (
	_ "embed"
	"encoding/base64"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// icon.png is the KubeSeek mark (the logo without its word), 128x128, so
// clients that show server icons show KubeSeek's. It travels inside the
// initialize answer as a data URI: the server reaches no network for it.
//
//go:embed icon.png
var iconPNG []byte

func serverIcons() []sdk.Icon {
	return []sdk.Icon{{
		Source:   "data:image/png;base64," + base64.StdEncoding.EncodeToString(iconPNG),
		MIMEType: "image/png",
		Sizes:    []string{"128x128"},
	}}
}
