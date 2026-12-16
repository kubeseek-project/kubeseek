# Install KubeSeek on Windows: download the release archive for this computer,
# check it against the release's checksums.txt, unpack it into one folder and
# put that folder on the user PATH. Run it again to update. Works in Windows
# PowerShell 5.1 and PowerShell 7, with no administrator rights.
#
#   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.ps1 | iex
#
# Environment:
#   KUBESEEK_VERSION         version to install, e.g. 1.1.0 (default: the latest release)
#   KUBESEEK_INSTALL_DIR     folder to install into (default: %LOCALAPPDATA%\kubeseek)
#   KUBESEEK_NO_MODIFY_PATH  set to 1 to leave the user PATH alone
#
# Linux and macOS: install.sh in the same repository.

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'  # the progress bar slows downloads down a lot in 5.1
    $repo = 'kubeseek-project/kubeseek'

    function Say([string]$m) { Write-Host "kubeseek-install: $m" }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $cpu = $env:PROCESSOR_ARCHITEW6432
    if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
    switch ($cpu) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "kubeseek-install: no release for CPU $cpu (amd64 and arm64 only)" }
    }

    $dir = $env:KUBESEEK_INSTALL_DIR
    if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'kubeseek' }
    $dir = [IO.Path]::GetFullPath($dir).TrimEnd('\')

    # Replace an earlier install, but never a folder that is not one.
    $home_ = [IO.Path]::GetFullPath($HOME).TrimEnd('\')
    if ($dir -eq $home_ -or $dir -eq [IO.Path]::GetPathRoot($dir).TrimEnd('\')) { throw "kubeseek-install: refusing to install into '$dir'" }
    if (Test-Path -LiteralPath $dir) {
        $isOurs = Test-Path -LiteralPath (Join-Path $dir 'kubeseek.exe')
        $isEmpty = -not (Get-ChildItem -LiteralPath $dir -Force | Select-Object -First 1)
        if (-not ($isOurs -or $isEmpty)) { throw "kubeseek-install: $dir exists and is not a KubeSeek install; set KUBESEEK_INSTALL_DIR" }
    }

    $version = $env:KUBESEEK_VERSION
    if (-not $version) {
        $latest = Invoke-RestMethod -UseBasicParsing -Headers @{ 'User-Agent' = 'kubeseek-install' } "https://api.github.com/repos/$repo/releases/latest"
        $version = $latest.tag_name
    }
    $version = "$version" -replace '^v', ''
    if ($version -notmatch '^[0-9A-Za-z.-]+$') { throw "kubeseek-install: not a release version: '$version'" }

    $base = "kubeseek_${version}_windows_$arch"
    $url = "https://github.com/$repo/releases/download/v$version"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("kubeseek-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        Say "downloading $base.zip"
        $zip = Join-Path $tmp "$base.zip"
        $sums = Join-Path $tmp 'checksums.txt'
        Invoke-WebRequest -UseBasicParsing "$url/$base.zip" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing "$url/checksums.txt" -OutFile $sums

        $want = $null
        foreach ($line in Get-Content $sums) {
            $f = -split $line
            if ($f.Count -eq 2 -and $f[1] -eq "$base.zip") { $want = $f[0].ToLowerInvariant() }
        }
        if (-not $want) { throw "kubeseek-install: checksums.txt has no line for $base.zip" }
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
        if ($got -ne $want) { throw "kubeseek-install: checksum mismatch for $base.zip (got $got, want $want)" }
        Say 'checksum OK'

        $x = Join-Path $tmp 'x'
        Expand-Archive -LiteralPath $zip -DestinationPath $x
        $src = Join-Path $x $base
        if (-not (Test-Path -LiteralPath (Join-Path $src 'kubeseek.exe'))) { throw "kubeseek-install: the archive has no $base\kubeseek.exe" }

        if (Test-Path -LiteralPath $dir) {
            try { Remove-Item -LiteralPath $dir -Recurse -Force }
            catch { throw "kubeseek-install: could not remove the old install in $dir (is kubeseek or the dashboard still running?): $_" }
        }
        New-Item -ItemType Directory -Force $dir | Out-Null
        # Copy, not Move-Item: Windows PowerShell cannot move a folder to another drive.
        Copy-Item -Path (Join-Path $src '*') -Destination $dir -Recurse -Force
        Get-ChildItem -LiteralPath $dir -Recurse -File | Unblock-File
    }
    finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $exe = Join-Path $dir 'kubeseek.exe'
    $shown = & $exe version 2>$null
    if (-not $shown) { $shown = "v$version" }
    Say "installed $shown in $dir"

    $same = { param($p) $p -and ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -eq $dir) }
    if (-not (@($env:Path -split ';') | Where-Object { & $same $_ })) {
        $env:Path = "$dir;$env:Path"   # this window
    }
    if ($env:KUBESEEK_NO_MODIFY_PATH -ne '1') {
        # Read and write the raw registry value so entries such as %USERPROFILE%\bin
        # stay unexpanded and the value keeps its type.
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        try {
            $raw = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($null -ne $key.GetValue('Path')) { $kind = $key.GetValueKind('Path') }
            if (-not (@("$raw" -split ';') | Where-Object { & $same $_ })) {
                $new = (@("$raw".TrimEnd(';')) + $dir | Where-Object { $_ }) -join ';'
                $key.SetValue('Path', $new, $kind)
                # Setting a user variable through .NET announces the change, so new
                # terminals and Explorer pick up the new PATH without signing out.
                [Environment]::SetEnvironmentVariable('KUBESEEK_INSTALL_NOTIFY', '1', 'User')
                [Environment]::SetEnvironmentVariable('KUBESEEK_INSTALL_NOTIFY', $null, 'User')
                Say "added $dir to the user PATH"
            }
        }
        finally { $key.Close() }
    }
    Say 'then run: kubeseek'
}
