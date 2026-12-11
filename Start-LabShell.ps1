#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Bootstrap script for the dedicated Windows Terminal WindowsLab profile.
#>
[CmdletBinding()]
param()

$manifest = Join-Path -Path $PSScriptRoot -ChildPath 'WindowsLab\WindowsLab.psd1'
Import-Module -Name $manifest -Force -ErrorAction Stop

Show-Lab

function global:prompt {
    $module = Get-Module -Name 'WindowsLab'
    $lab = if ($module) { & $module { $script:selectedLab } } else { $null }

    if ($lab) {
        $pcCount = @($lab.PcNames).Count
        $label = "$($lab.Name) ($pcCount PC)"
        $labelColor = "`e[33m"
        $title = "WindowsLab - $label"
    }
    else {
        $label = 'no lab selected'
        $labelColor = "`e[91m"
        $title = 'WindowsLab'
    }

    $Host.UI.RawUI.WindowTitle = $title
    $location = $ExecutionContext.SessionState.Path.CurrentLocation
    "${labelColor}[${label}]`e[0m PS ${location}> "
}

function global:Invoke-LabCommand {
    <#
    .SYNOPSIS
        Run a ScriptBlock or local .ps1 script on every PC in the selected lab.

    .EXAMPLE
        Invoke-LabCommand { hostname }

    .EXAMPLE
        lab { Get-Service wuauserv }

    .EXAMPLE
        lab -FilePath .\script.ps1 -ArgumentList 'value1'
    #>
    [CmdletBinding(DefaultParameterSetName = 'ScriptBlock', SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ScriptBlock')]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory, ParameterSetName = 'FilePath')]
        [string]$FilePath,

        [object[]]$ArgumentList,

        [string[]]$ComputerName
    )

    if (-not $ComputerName) {
        $module = Get-Module -Name 'WindowsLab'
        if (-not $module -or -not (& $module { Test-Lab })) { return }
        $ComputerName = @(& $module { $script:selectedLab.PcNames })
    }

    $action = if ($PSCmdlet.ParameterSetName -eq 'FilePath') {
        "Run script '$FilePath'"
    }
    else {
        'Run remote script block'
    }

    $targetPCs = @($ComputerName | Where-Object { $PSCmdlet.ShouldProcess($_, $action) })
    if ($targetPCs.Count -eq 0) { return }

    $invokeParams = @{
        ComputerName = $targetPCs
    }
    if ($PSBoundParameters.ContainsKey('ArgumentList')) {
        $invokeParams['ArgumentList'] = $ArgumentList
    }
    if ($PSCmdlet.ParameterSetName -eq 'FilePath') {
        $invokeParams['FilePath'] = $FilePath
    }
    else {
        $invokeParams['ScriptBlock'] = $ScriptBlock
    }

    Invoke-Command @invokeParams
}

Set-Alias -Name lab -Value Invoke-LabCommand -Scope Global
