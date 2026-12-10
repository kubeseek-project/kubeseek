# Build the kubeseek CLI and the tools it runs into bin\ (needs Go and the root go.work).
# -Server also builds the API server and the evaluation runner for the dashboard.
# -Mcp also builds the MCP server and SIEM rule generator; -McpVersion sets the
# generator version written into generated rules (default dev).
param([switch]$Server, [switch]$Mcp, [string]$McpVersion = 'dev')
$ErrorActionPreference = 'Stop'
go -C $PSScriptRoot build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($Server) {
    go -C $PSScriptRoot build -o bin/ ./server/cmd/kubeseek-server ./server/cmd/kubeseek-runner
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if ($Mcp) {
    go -C $PSScriptRoot build -ldflags "-X github.com/kubeseek-project/kubeseek/mcp/internal/version.Generator=$McpVersion" -o bin/ ./mcp/cmd/kubeseek-mcp
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
