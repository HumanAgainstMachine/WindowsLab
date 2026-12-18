<#
.SYNOPSIS
    Check whether Google Chrome is installed on the computer and report its
    installed version (meant to be run via lab -FilePath).

.DESCRIPTION
    Inspects standard machine-wide and per-user installation locations,
    registry App Paths, and Uninstall entries to locate chrome.exe, reads its
    FileVersionInfo (ProductVersion / FileVersion), and detects if a downloaded
    update (new_chrome.exe) is waiting for a browser restart. Returns one
    status object per computer compatible with both lab -Summary and
    Format-Table.

.EXAMPLE
    lab -FilePath .\Scripts\Get-LabChrome.ps1 -Summary

.EXAMPLE
    lab -FilePath .\Scripts\Get-LabChrome.ps1 | Sort-Object ComputerName | Format-Table ComputerName, Installed, Version, PendingVersion, Scope, Path -AutoSize
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-ExecutableVersion {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    try {
        $info = (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo
        if (-not [string]::IsNullOrWhiteSpace($info.ProductVersion)) {
            return $info.ProductVersion.Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($info.FileVersion)) {
            return $info.FileVersion.Trim()
        }
    }
    catch {
        # Best-effort version lookup.
    }

    return ''
}

function Get-MachineChromeScope {
    param(
        [string]$Path
    )

    $pf86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($pf86) -and -not [string]::IsNullOrWhiteSpace($Path)) {
        if ($Path.StartsWith($pf86, [System.StringComparison]::OrdinalIgnoreCase)) {
            return 'Machine (x86)'
        }
    }

    if ([Environment]::Is64BitOperatingSystem) {
        return 'Machine (x64)'
    }

    return 'Machine (x86)'
}

$seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$installations = [System.Collections.Generic.List[object]]::new()

function Add-ChromeCandidate {
    param(
        [string]$CandidatePath,
        [string]$Scope
    )

    if ([string]::IsNullOrWhiteSpace($CandidatePath)) {
        return
    }

    $cleanPath = $CandidatePath.Trim().Trim('"')
    if ([string]::IsNullOrWhiteSpace($cleanPath)) {
        return
    }

    try {
        $cleanPath = [System.IO.Path]::GetFullPath($cleanPath)
    }
    catch {
        # Keep trimmed path if normalization fails.
    }

    if (-not (Test-Path -LiteralPath $cleanPath -PathType Leaf)) {
        return
    }

    if (-not $seenPaths.Add($cleanPath)) {
        return
    }

    $version = Get-ExecutableVersion -Path $cleanPath
    $pendingVersion = ''
    $appDir = Split-Path -Parent $cleanPath
    if (-not [string]::IsNullOrWhiteSpace($appDir)) {
        $newChromePath = Join-Path -Path $appDir -ChildPath 'new_chrome.exe'
        if (Test-Path -LiteralPath $newChromePath -PathType Leaf) {
            $newVer = Get-ExecutableVersion -Path $newChromePath
            if (-not [string]::IsNullOrWhiteSpace($newVer) -and $newVer -ne $version) {
                $pendingVersion = $newVer
            }
        }
    }

    $installations.Add([pscustomobject]@{
        Path           = $cleanPath
        Scope          = $Scope
        Version        = $version
        PendingVersion = $pendingVersion
    })
}

# 1. HKLM App Paths
try {
    $appPathEntry = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe' -ErrorAction SilentlyContinue
    if ($null -ne $appPathEntry -and -not [string]::IsNullOrWhiteSpace([string]$appPathEntry.'(default)')) {
        $exePath = [string]$appPathEntry.'(default)'
        Add-ChromeCandidate -CandidatePath $exePath -Scope (Get-MachineChromeScope -Path $exePath)
    }
}
catch {
    # Ignore registry lookup issues and continue checking standard locations.
}

# 2. Standard machine-wide Program Files locations
if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
    $pfScope = if ([Environment]::Is64BitOperatingSystem) { 'Machine (x64)' } else { 'Machine (x86)' }
    $pfChrome = Join-Path -Path $env:ProgramFiles -ChildPath 'Google\Chrome\Application\chrome.exe'
    Add-ChromeCandidate -CandidatePath $pfChrome -Scope $pfScope
}

# 3. Standard 32-bit Program Files location
$pf86Root = ${env:ProgramFiles(x86)}
if (-not [string]::IsNullOrWhiteSpace($pf86Root)) {
    $pf86Chrome = Join-Path -Path $pf86Root -ChildPath 'Google\Chrome\Application\chrome.exe'
    Add-ChromeCandidate -CandidatePath $pf86Chrome -Scope 'Machine (x86)'
}

# 4. Uninstall registry entries (also capture DisplayVersion as orphaned-entry fallback)
$orphanedRegVersion = ''
$uninstallSources = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; DefaultScope = 'Machine' }
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; DefaultScope = 'Machine (x86)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; DefaultScope = "User ($env:USERNAME)" }
)

foreach ($source in $uninstallSources) {
    $entries = Get-ItemProperty -Path $source.Path -ErrorAction SilentlyContinue
    foreach ($entry in $entries) {
        if (([string]$entry.DisplayName).Trim() -ne 'Google Chrome') {
            continue
        }

        if ([string]::IsNullOrWhiteSpace($orphanedRegVersion) -and -not [string]::IsNullOrWhiteSpace([string]$entry.DisplayVersion)) {
            $orphanedRegVersion = ([string]$entry.DisplayVersion).Trim()
        }

        $installLocation = [string]$entry.InstallLocation
        if (-not [string]::IsNullOrWhiteSpace($installLocation)) {
            $candidate = Join-Path -Path $installLocation.Trim().Trim('"') -ChildPath 'chrome.exe'
            $scope = if ($source.DefaultScope -eq 'Machine') {
                Get-MachineChromeScope -Path $candidate
            }
            else {
                $source.DefaultScope
            }
            Add-ChromeCandidate -CandidatePath $candidate -Scope $scope
        }
    }
}

# 5. Current user App Paths & LocalAppData
try {
    $hkcuAppPath = Get-ItemProperty -LiteralPath 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe' -ErrorAction SilentlyContinue
    if ($null -ne $hkcuAppPath -and -not [string]::IsNullOrWhiteSpace([string]$hkcuAppPath.'(default)')) {
        Add-ChromeCandidate -CandidatePath ([string]$hkcuAppPath.'(default)') -Scope "User ($env:USERNAME)"
    }
}
catch {
    # Ignore HKCU App Paths errors.
}

if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    $localChrome = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Google\Chrome\Application\chrome.exe'
    Add-ChromeCandidate -CandidatePath $localChrome -Scope "User ($env:USERNAME)"
}

# 6. Other local user profiles
$profileEntries = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction SilentlyContinue
foreach ($profile in $profileEntries) {
    if ($profile.PSChildName -notmatch '^S-1-5-21-') {
        continue
    }

    $rawProfilePath = [string]$profile.ProfileImagePath
    if ([string]::IsNullOrWhiteSpace($rawProfilePath)) {
        continue
    }

    $profilePath = [Environment]::ExpandEnvironmentVariables($rawProfilePath)
    if ([string]::IsNullOrWhiteSpace($profilePath)) {
        continue
    }

    $userLabel = Split-Path -Leaf $profilePath
    $userChrome = Join-Path -Path $profilePath -ChildPath 'AppData\Local\Google\Chrome\Application\chrome.exe'
    Add-ChromeCandidate -CandidatePath $userChrome -Scope "User ($userLabel)"
}

if ($installations.Count -gt 0) {
    $primary = $installations[0]
    $installed = $true
    $version = $primary.Version
    $pendingVersion = $primary.PendingVersion
    $scope = $primary.Scope
    $path = $primary.Path
    $status = 'OK'

    if (-not [string]::IsNullOrWhiteSpace($version)) {
        $detail = "Chrome $version ($scope)"
    }
    else {
        $detail = "Chrome (version unknown; $scope)"
    }

    if (-not [string]::IsNullOrWhiteSpace($pendingVersion)) {
        $detail = "$detail; update $pendingVersion pending restart"
    }

    if ($installations.Count -gt 1) {
        $extra = @($installations | Select-Object -Skip 1 | ForEach-Object {
            $v = if (-not [string]::IsNullOrWhiteSpace($_.Version)) { $_.Version } else { 'version unknown' }
            "$v ($($_.Scope))"
        })
        $detail = "$detail; also found: $($extra -join ', ')"
    }
}
else {
    $installed = $false
    $version = ''
    $pendingVersion = ''
    $scope = ''
    $path = ''
    $status = 'Warning'

    if (-not [string]::IsNullOrWhiteSpace($orphanedRegVersion)) {
        $detail = "Google Chrome executable not found (orphaned registry entry: $orphanedRegVersion)."
    }
    else {
        $detail = 'Google Chrome is not installed.'
    }
}

[pscustomobject]@{
    ComputerName   = $env:COMPUTERNAME
    Installed      = $installed
    Version        = $version
    PendingVersion = $pendingVersion
    Scope          = $scope
    Path           = $path
    Status         = $status
    Detail         = $detail
}
