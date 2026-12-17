<#
.SYNOPSIS
    List installed programs from the Windows Uninstall registry hives on the computer
    and return one object per program (meant to be run via lab -FilePath).

.PARAMETER Filter
    Optional wildcard filter applied to DisplayName (for example, '*Chrome*').

.PARAMETER IncludeCurrentUser
    Also query the current remoting user's HKCU Uninstall hive in addition to HKLM (64-bit and 32-bit).

.EXAMPLE
    lab -FilePath .\Get-LabPrograms.ps1 | Sort-Object ComputerName, Name | Format-Table -GroupBy ComputerName Name, Version, Publisher, Scope -AutoSize

.EXAMPLE
    lab -FilePath .\Get-LabPrograms.ps1 -ArgumentList '*Chrome*' | Sort-Object ComputerName, Name | Format-Table ComputerName, Name, Version, Publisher, Scope -AutoSize

.EXAMPLE
    lab -FilePath .\Get-LabPrograms.ps1 | Sort-Object ComputerName, Name | Select-Object ComputerName, Name, Version, Publisher, Scope, InstallDate | Export-Csv .\lab-programs.csv -NoTypeInformation
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Filter,

    [Parameter(Position = 1)]
    [bool]$IncludeCurrentUser = $false
)

$sources = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'Machine (x64)' }
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'Machine (x86)' }
)
if ($IncludeCurrentUser) {
    $sources += @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'User' }
}

$seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$results = [System.Collections.Generic.List[object]]::new()

foreach ($source in $sources) {
    $entries = Get-ItemProperty -Path $source.Path -ErrorAction SilentlyContinue
    foreach ($entry in $entries) {
        $name = [string]$entry.DisplayName
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if ($entry.SystemComponent -eq 1) { continue }
        if (-not [string]::IsNullOrWhiteSpace([string]$entry.ParentKeyName)) { continue }
        if ([string]$entry.ReleaseType -match 'Update|Hotfix') { continue }

        $name = $name.Trim()
        if ($Filter -and ($name -notlike $Filter)) { continue }

        $version = [string]$entry.DisplayVersion
        $key = "$name|$version|$($source.Scope)"
        if (-not $seen.Add($key)) { continue }

        $results.Add([pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            Name         = $name
            Version      = $version
            Publisher    = [string]$entry.Publisher
            Scope        = $source.Scope
            InstallDate  = [string]$entry.InstallDate
        })
    }
}

$results | Sort-Object -Property Name, Version
