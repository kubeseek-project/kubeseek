// Package version holds the generator version recorded in lineage.
package version

// Generator is the KubeSeek SIEM generator version, recorded in lineage and
// rule authorship and never part of rule ids. Builds set it like
// the kubeseek CLI: -ldflags "-X github.com/kubeseek-project/kubeseek/mcp/internal/version.Generator=v1.2.3".
var Generator = "dev"
