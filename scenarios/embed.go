// Package scenarios contains the authoritative scenario data only.
package scenarios

import "embed"

//go:embed definitions/*.yaml schemas/*.json policy/*.json checks/*.yaml checks/mappings/*.yaml source-lock.json
var files embed.FS

// Files returns an immutable view of the embedded product definitions.
func Files() embed.FS { return files }
