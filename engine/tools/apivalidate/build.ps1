# Builds the API request validators (external review P0-1) offline, one per
# Kubernetes version, from the upstream sources in the module cache. Each
# validator is main.go linked against k8s.io/kubernetes at that version; the
# staging modules the validation packages do not load are replaced by empty
# stub modules.
#
#   . .\env.ps1; .\tools\apivalidate\build.ps1 -Out <empty dir>
#
# Output: <Out>\apivalidate-<version>.exe (and the per-version build dirs).
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [string[]]$Versions = @('1.33.0', '1.34.13', '1.35.10', '1.36.6', '1.37.2')
)
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding($false)
$staging = @('api', 'apiextensions-apiserver', 'apimachinery', 'apiserver', 'cli-runtime', 'client-go',
    'cloud-provider', 'cluster-bootstrap', 'code-generator', 'component-base', 'component-helpers',
    'controller-manager', 'cri-api', 'cri-client', 'cri-streaming', 'csi-translation-lib',
    'dynamic-resource-allocation', 'endpointslice', 'externaljwt', 'kms', 'kube-aggregator',
    'kube-controller-manager', 'kube-proxy', 'kube-scheduler', 'kubectl', 'kubelet', 'metrics',
    'mount-utils', 'pod-security-admission', 'sample-apiserver', 'sample-cli-plugin',
    'sample-controller', 'streaming')
$cache = Join-Path (go env GOMODCACHE) 'cache\download\k8s.io'
$env:GOSUMDB = 'off'
$env:GOFLAGS = '-mod=mod'
New-Item -ItemType Directory -Force $Out | Out-Null
foreach ($v in $Versions) {
    $minor = '0.' + $v.Substring(2)
    $dir = Join-Path $Out ('v' + $v)
    New-Item -ItemType Directory -Force $dir | Out-Null
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("module apivalidate`n`ngo 1.24`n`nrequire k8s.io/kubernetes v$v`n`nreplace (")
    foreach ($m in $staging) {
        if (Test-Path (Join-Path $cache "$m\@v\v$minor.zip")) {
            [void]$sb.AppendLine("`tk8s.io/$m => k8s.io/$m v$minor")
        } else {
            $stub = Join-Path $dir "stub\$m"
            New-Item -ItemType Directory -Force $stub | Out-Null
            [IO.File]::WriteAllText((Join-Path $stub 'go.mod'), "module k8s.io/$m`n`ngo 1.24`n", $utf8)
            [void]$sb.AppendLine("`tk8s.io/$m => ./stub/$m")
        }
    }
    [void]$sb.AppendLine(')')
    # the split googleapis modules provide the packages; an older monolithic
    # genproto in the graph (1.33) is only consulted for import ambiguity,
    # and its archive is not in the cache: use the post-split release that is
    [void]$sb.AppendLine("`nreplace google.golang.org/genproto => google.golang.org/genproto v0.0.0-20230822172742-b8732ec3820d")
    [IO.File]::WriteAllText((Join-Path $dir 'go.mod'), $sb.ToString(), $utf8)
    Copy-Item (Join-Path $src 'main.go') (Join-Path $dir 'main.go') -Force
    $exe = Join-Path $Out "apivalidate-$v.exe"
    # go reports module extraction on stderr: not an error by itself
    $ErrorActionPreference = 'Continue'
    go -C $dir build -o $exe . 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "build failed for $v" }
    Write-Output "built $exe"
}
