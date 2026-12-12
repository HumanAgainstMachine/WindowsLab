<#
.SYNOPSIS
    Install or upgrade a WinGet package across LabPCs (defaulting to machine scope)
    and return one status object per computer.

.PARAMETER PackageId
    Exact WinGet package identifier (for example, '7zip.7zip').

.PARAMETER Scope
    Installation scope ('machine' or 'user'). Defaults to 'machine'.

.PARAMETER Force
    Force installation or upgrade even if no update is listed.

.EXAMPLE
    lab -FilePath .\Update-WingetPackage.ps1 -ArgumentList '7zip.7zip' | Sort-Object ComputerName | Format-Table ComputerName, PackageId, Before, After, Status, Detail -AutoSize
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$PackageId,

    [Parameter(Position = 1)]
    [ValidateSet('machine', 'user')]
    [string]$Scope = 'machine',

    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($PSVersionTable.PSEdition -eq 'Core') {
    Import-Module -Name 'Appx' -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
}

function Resolve-WingetPath {
    $cmd = Get-Command -Name 'winget.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }

    $localAlias = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Microsoft\WindowsApps\winget.exe'
    if (Test-Path -LiteralPath $localAlias) {
        return $localAlias
    }

    $pattern = Join-Path -Path $env:ProgramFiles -ChildPath 'WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe'
    $packaged = Get-Item -Path $pattern -ErrorAction SilentlyContinue |
        Sort-Object -Property FullName -Descending |
        Select-Object -First 1
    if ($packaged) {
        return $packaged.FullName
    }

    return $null
}

function Invoke-Winget {
    param(
        [string]$WingetPath,
        [string[]]$Arguments
    )

    $prevErrorAction = $ErrorActionPreference
    $hasNativePref = Test-Path -Path 'Variable:\PSNativeCommandUseErrorActionPreference'
    if ($hasNativePref) {
        $prevNativePref = $PSNativeCommandUseErrorActionPreference
    }

    try {
        $ErrorActionPreference = 'Continue'
        if ($hasNativePref) {
            $PSNativeCommandUseErrorActionPreference = $false
        }

        $lines = @(& $WingetPath @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevErrorAction
        if ($hasNativePref) {
            $PSNativeCommandUseErrorActionPreference = $prevNativePref
        }
    }

    return @{
        ExitCode = $code
        Lines    = $lines
    }
}

function Test-WingetSourceFresh {
    try {
        $pkg = Get-AppxPackage -Name 'Microsoft.Winget.Source' -ErrorAction SilentlyContinue |
            Sort-Object { [version]$_.Version } -Descending |
            Select-Object -First 1
        if (-not $pkg) {
            return $false
        }

        $v = [version]$pkg.Version
        $year = $v.Major
        $month = [int][math]::Floor($v.Minor / 100)
        $day = $v.Minor % 100
        $hour = [int][math]::Floor($v.Build / 100)
        $minute = $v.Build % 100

        $pkgDate = [datetime]::new($year, $month, $day, $hour, $minute, 0, [System.DateTimeKind]::Utc)
        return ($pkgDate -ge [datetime]::UtcNow.AddHours(-6))
    }
    catch {
        return $false
    }
}

function Install-WingetSourcePackage {
    $tempFile = Join-Path -Path $env:TEMP -ChildPath ('WindowsLab-WingetSource-' + [guid]::NewGuid().ToString('N') + '.msix')
    $wc = New-Object System.Net.WebClient
    $wc.Headers['User-Agent'] = 'WindowsLab'
    try {
        $wc.DownloadFile('https://cdn.winget.microsoft.com/cache/source2.msix', $tempFile)
        Add-AppxPackage -Path $tempFile -ErrorAction Stop
    }
    finally {
        $wc.Dispose()
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
        }
    }
}

function Reset-WingetSource {
    param(
        [string]$WingetPath
    )

    Install-WingetSourcePackage
    return @{
        ExitCode = 0
        Lines    = @()
    }
}

function Update-WingetSource {
    param(
        [string]$WingetPath,
        [switch]$ForceRefresh
    )

    if (-not $ForceRefresh -and (Test-WingetSourceFresh)) {
        return @{
            ExitCode = 0
            Lines    = @()
        }
    }

    Install-WingetSourcePackage
    return @{
        ExitCode = 0
        Lines    = @()
    }
}

function Get-InstalledPackageInfo {
    param(
        [string]$WingetPath,
        [string]$Id
    )

    $result = Invoke-Winget -WingetPath $WingetPath -Arguments @(
        'list', '--id', $Id, '--exact', '--source', 'winget',
        '--accept-source-agreements', '--disable-interactivity'
    )
    if ($result.ExitCode -ne 0) {
        return $null
    }

    $pastSeparator = $false
    $rowPattern = "(?i)(?:^|\s)$([regex]::Escape($Id))\s+(?<ver>(?:<\s*)?\S+)(?:\s+(?<avail>\S+))?"

    foreach ($line in $result.Lines) {
        if (-not $pastSeparator) {
            if ($line -match '^\s*-+\s*$') {
                $pastSeparator = $true
            }
            continue
        }

        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }

        if ($line -match $rowPattern) {
            $ver = $Matches['ver']
            $avail = if ($Matches['avail'] -and $Matches['avail'] -ne 'winget') { $Matches['avail'] } else { $null }
            return @{
                Version   = $ver
                Available = $avail
            }
        }
    }

    return $null
}

function Get-WingetErrorDetail {
    param(
        [string[]]$Lines,
        [int]$ExitCode
    )

    $hex = '0x{0:X8}' -f $ExitCode
    $meaningful = @($Lines |
        ForEach-Object { $_.Trim() } |
        Where-Object {
            $_ -and
            $_ -notmatch '^-+$' -and
            $_ -notmatch '^[-\\|/]$'
        })

    if ($meaningful.Count -gt 0) {
        $lastLine = $meaningful[-1]
        if ($lastLine -match [regex]::Escape($hex)) {
            return $lastLine
        }
        return "$lastLine ($hex)"
    }

    return "winget failed with exit code $hex."
}

function New-PackageResult {
    param(
        [string]$Before,
        [string]$After,
        [string]$Status,
        [string]$Detail
    )

    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        PackageId    = $PackageId
        Before       = if ($Before) { $Before } else { 'Not installed' }
        After        = if ($After) { $After } else { 'Not installed' }
        Status       = $Status
        Detail       = $Detail
    }
}

$before = $null

try {
    $wingetPath = Resolve-WingetPath
    if (-not $wingetPath) {
        New-PackageResult -Before $null -After $null -Status 'Failed' -Detail 'winget.exe not found. Run Update-Winget.ps1 first.'
        return
    }

    $null = Update-WingetSource -WingetPath $wingetPath -ForceRefresh:$Force

    $beforeInfo = Get-InstalledPackageInfo -WingetPath $wingetPath -Id $PackageId
    $before = if ($beforeInfo) { $beforeInfo.Version } else { $null }

    if ($beforeInfo -and (-not $beforeInfo.Available) -and ($before -ne 'Unknown') -and (-not $Force)) {
        New-PackageResult -Before $before -After $before -Status 'UpToDate' -Detail 'OK'
        return
    }

    $action = if ($beforeInfo) { 'upgrade' } else { 'install' }
    $wingetArgs = @(
        $action,
        '--id', $PackageId,
        '--exact',
        '--source', 'winget',
        '--scope', $Scope,
        '--silent',
        '--accept-package-agreements',
        '--accept-source-agreements',
        '--disable-interactivity'
    )
    if ($Force) {
        $wingetArgs += '--force'
    }

    $run = Invoke-Winget -WingetPath $wingetPath -Arguments $wingetArgs
    if ($run.ExitCode -eq -1978335217) {
        Install-WingetSourcePackage
        $run = Invoke-Winget -WingetPath $wingetPath -Arguments $wingetArgs
    }
    $detail = 'OK'

    switch ($run.ExitCode) {
        0 {
            $detail = 'OK'
        }
        { $_ -in 3010, -1978334975, -1978334974 } {
            $detail = 'Reboot required.'
        }
        { $_ -in -1978335189, -1978335135 } {
            $afterInfo = Get-InstalledPackageInfo -WingetPath $wingetPath -Id $PackageId
            $after = if ($afterInfo) { $afterInfo.Version } else { $before }
            New-PackageResult -Before $before -After $after -Status 'UpToDate' -Detail 'OK'
            return
        }
        -1978335216 {
            New-PackageResult -Before $before -After $before -Status 'Failed' -Detail "No applicable '$Scope' installer found. (0x8A150010)"
            return
        }
        default {
            $afterInfo = Get-InstalledPackageInfo -WingetPath $wingetPath -Id $PackageId
            $after = if ($afterInfo) { $afterInfo.Version } else { $before }
            $errDetail = Get-WingetErrorDetail -Lines $run.Lines -ExitCode $run.ExitCode
            New-PackageResult -Before $before -After $after -Status 'Failed' -Detail $errDetail
            return
        }
    }

    $afterInfo = Get-InstalledPackageInfo -WingetPath $wingetPath -Id $PackageId
    $after = if ($afterInfo) { $afterInfo.Version } else { $null }

    if (-not $before -and $after) {
        $status = 'Installed'
    }
    elseif ($before -and $after -and $before -ne $after) {
        $status = 'Updated'
    }
    elseif (-not $before -and -not $after) {
        $status = 'Installed'
    }
    else {
        $status = 'UpToDate'
    }

    New-PackageResult -Before $before -After $after -Status $status -Detail $detail
}
catch {
    New-PackageResult -Before $before -After $before -Status 'Failed' -Detail $_.Exception.Message
}
