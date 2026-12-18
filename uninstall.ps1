# Remove KubeSeek from this Windows computer: what install.ps1 put here (the
# install folder, which also holds the MCP cache, and its entry in the user
# PATH) and kubeseek's settings. Scan results (kubeseek-results folders) and
# the data of kubeseek serve (kubeseek-server-data folders) stay where they
# were made. Works in Windows PowerShell 5.1 and PowerShell 7, with no
# administrator rights.
#
#   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.ps1 | iex
#
# This touches nothing in a cluster. To remove what kubeseek install put in
# a cluster, run kubeseek uninstall before this script.
#
# Environment:
#   KUBESEEK_INSTALL_DIR  the folder KubeSeek was installed into (default: %LOCALAPPDATA%\kubeseek)
#   KUBESEEK_CONFIG_DIR   kubeseek's settings folder, when it was set for kubeseek
#
# Linux and macOS: uninstall.sh in the same repository.

& {
    $ErrorActionPreference = 'Stop'

    function Say([string]$m) { Write-Host "kubeseek-uninstall: $m" }

    $dir = $env:KUBESEEK_INSTALL_DIR
    if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'kubeseek' }
    $dir = [IO.Path]::GetFullPath($dir).TrimEnd('\')

    # The install folder, but never a folder that is not one.
    $home_ = [IO.Path]::GetFullPath($HOME).TrimEnd('\')
    if ($dir -eq $home_ -or $dir -eq [IO.Path]::GetPathRoot($dir).TrimEnd('\')) { throw "kubeseek-uninstall: refusing to remove '$dir'" }
    if (Test-Path -LiteralPath $dir) {
        $isOurs = Test-Path -LiteralPath (Join-Path $dir 'kubeseek.exe')
        $isEmpty = -not (Get-ChildItem -LiteralPath $dir -Force | Select-Object -First 1)
        if (-not ($isOurs -or $isEmpty)) { throw "kubeseek-uninstall: $dir is not a KubeSeek install; set KUBESEEK_INSTALL_DIR" }
        try { Remove-Item -LiteralPath $dir -Recurse -Force }
        catch { throw "kubeseek-uninstall: could not remove $dir (is kubeseek or the dashboard still running?): $_" }
        Say "removed $dir"
    }
    else { Say "no install in $dir" }

    # The user PATH entry install.ps1 added. Read and write the raw registry
    # value so entries such as %USERPROFILE%\bin stay unexpanded and the value
    # keeps its type.
    $same = { param($p) $p -and ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -eq $dir) }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $raw = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -ne $raw) {
            $parts = @("$raw" -split ';')
            $keep = @($parts | Where-Object { -not (& $same $_) })
            if ($keep.Count -ne $parts.Count) {
                $key.SetValue('Path', ($keep -join ';'), $key.GetValueKind('Path'))
                # Setting a user variable through .NET announces the change, so new
                # terminals and Explorer pick up the new PATH without signing out.
                [Environment]::SetEnvironmentVariable('KUBESEEK_INSTALL_NOTIFY', '1', 'User')
                [Environment]::SetEnvironmentVariable('KUBESEEK_INSTALL_NOTIFY', $null, 'User')
                Say "removed $dir from the user PATH"
            }
        }
    }
    finally { $key.Close() }
    $env:Path = (@($env:Path -split ';') | Where-Object { $_ -and -not (& $same $_) }) -join ';'   # this window

    # kubeseek's settings, with the notes of a running kubeseek serve.
    $conf = Join-Path $env:APPDATA 'kubeseek'
    if (Test-Path -LiteralPath $conf) {
        Remove-Item -LiteralPath $conf -Recurse -Force
        Say "removed $conf"
    }
    if ($env:KUBESEEK_CONFIG_DIR -and (Test-Path -LiteralPath $env:KUBESEEK_CONFIG_DIR)) {
        Say "KUBESEEK_CONFIG_DIR is $($env:KUBESEEK_CONFIG_DIR): remove it yourself if it holds nothing else"
    }

    # Another kubeseek (copied by hand, or from a package manager) is not this
    # script's to remove.
    $other = Get-Command kubeseek -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($other) { Say "another kubeseek is still on PATH: $($other.Source) (not installed by install.ps1; remove it yourself)" }
    Say 'scan results (kubeseek-results) and dashboard data (kubeseek-server-data) were left in the folders where kubeseek ran'
}
