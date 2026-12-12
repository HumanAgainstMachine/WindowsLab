<#
.SYNOPSIS
    Install or update WinGet (Microsoft.DesktopAppInstaller) without GitHub REST API calls
    and return one status object per computer.

.EXAMPLE
    lab -FilePath .\Update-Winget.ps1 | Sort-Object PSComputerName | Format-Table -AutoSize
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($PSVersionTable.PSEdition -eq 'Core') {
    Import-Module -Name 'Appx' -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
}

function Get-WingetVersion {
    $pkg = Get-AppxPackage -AllUsers -Name 'Microsoft.DesktopAppInstaller' -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Version } -Descending |
        Select-Object -First 1
    if ($pkg) { return [string]$pkg.Version }
    return $null
}

function Get-LatestWingetRelease {
    $req = [System.Net.HttpWebRequest]::Create('https://github.com/microsoft/winget-cli/releases/latest')
    $req.Method = 'HEAD'
    $req.AllowAutoRedirect = $false
    $req.UserAgent = 'WindowsLab'

    $resp = $null
    try {
        $resp = $req.GetResponse()
        $location = $resp.Headers['Location']
    }
    finally {
        if ($null -ne $resp) { $resp.Close() }
    }

    if (-not $location -or $location -notmatch '/releases/tag/(?<tag>v[0-9]+(?:\.[0-9]+){2,3})') {
        throw "Could not resolve latest winget-cli release tag from '$location'."
    }

    $tag = $Matches['tag']
    $rawVersion = $tag.TrimStart('v')
    if ($rawVersion.Split('.').Count -eq 3) {
        $rawVersion = "$rawVersion.0"
    }

    return @{
        Tag     = $tag
        Version = [version]$rawVersion
    }
}

function Get-ArchFolder {
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($arch.ToUpperInvariant()) {
        'AMD64' { return 'x64' }
        'ARM64' { return 'arm64' }
        'X86'   { return 'x86' }
        default { throw "Unsupported processor architecture: $arch" }
    }
}

$before = Get-WingetVersion

try {
    $latest = Get-LatestWingetRelease

    if ($before -and ([version]$before -ge $latest.Version)) {
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            Before       = $before
            After        = $before
            Status       = 'UpToDate'
            Detail       = 'OK'
        }
        return
    }

    $arch = Get-ArchFolder
    $tempDir = Join-Path -Path $env:TEMP -ChildPath ('WindowsLab-Winget-' + [guid]::NewGuid().ToString('N'))
    New-Item -Path $tempDir -ItemType Directory -Force | Out-Null

    $bundlePath = Join-Path -Path $tempDir -ChildPath 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle'
    $depsZipPath = Join-Path -Path $tempDir -ChildPath 'DesktopAppInstaller_Dependencies.zip'
    $depsDir = Join-Path -Path $tempDir -ChildPath 'deps'

    $bundleUrl = "https://github.com/microsoft/winget-cli/releases/download/$($latest.Tag)/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
    $depsUrl = "https://github.com/microsoft/winget-cli/releases/download/$($latest.Tag)/DesktopAppInstaller_Dependencies.zip"

    $registerNote = $null
    $wc = New-Object System.Net.WebClient
    $wc.Headers['User-Agent'] = 'WindowsLab'
    try {
        $wc.DownloadFile($bundleUrl, $bundlePath)
        $wc.DownloadFile($depsUrl, $depsZipPath)

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($depsZipPath, $depsDir)

        $archDepsDir = Join-Path -Path $depsDir -ChildPath $arch
        [string[]]$depPaths = @(Get-ChildItem -LiteralPath $archDepsDir -File -ErrorAction Stop |
            Where-Object { $_.Extension -in '.appx', '.msix' } |
            ForEach-Object { $_.FullName })

        $provisionParams = @{
            Online      = $true
            PackagePath = $bundlePath
            SkipLicense = $true
            ErrorAction = 'Stop'
        }
        if ($depPaths.Count -gt 0) {
            $provisionParams['DependencyPackagePath'] = $depPaths
        }
        Add-AppxProvisionedPackage @provisionParams | Out-Null

        try {
            $addParams = @{
                Path        = $bundlePath
                ErrorAction = 'Stop'
            }
            if ($depPaths.Count -gt 0) {
                $addParams['DependencyPath'] = $depPaths
            }
            Add-AppxPackage @addParams | Out-Null
        }
        catch {
            $registerNote = $_.Exception.Message
        }
    }
    finally {
        $wc.Dispose()
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $after = Get-WingetVersion
    if (-not $before -and $after) {
        $status = 'Installed'
        $detail = if ($registerNote) { "Provisioned for all users ($registerNote)" } else { 'OK' }
    }
    elseif ($before -and $after -and $before -ne $after) {
        $status = 'Updated'
        $detail = if ($registerNote) { "Provisioned for all users ($registerNote)" } else { 'OK' }
    }
    elseif ($registerNote) {
        $status = 'Provisioned'
        $detail = "Provisioned for all users ($registerNote)"
    }
    elseif ($after) {
        $status = 'UpToDate'
        $detail = 'OK'
    }
    else {
        $status = 'Failed'
        $detail = 'Microsoft.DesktopAppInstaller package was not found after installation.'
    }

    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Before       = if ($before) { $before } else { 'Not installed' }
        After        = if ($after) { $after } else { 'Not installed' }
        Status       = $status
        Detail       = $detail
    }
}
catch {
    $after = Get-WingetVersion
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Before       = if ($before) { $before } else { 'Not installed' }
        After        = if ($after) { $after } else { 'Not installed' }
        Status       = 'Failed'
        Detail       = $_.Exception.Message
    }
}
