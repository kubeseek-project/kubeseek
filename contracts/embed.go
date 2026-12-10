// Package contracts provides shared data contracts; it makes no security verdicts.
package contracts

import "embed"

//go:embed collector/*.json native/*.json report/*.json
var files embed.FS

func Files() embed.FS { return files }

type ArtifactReference struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
