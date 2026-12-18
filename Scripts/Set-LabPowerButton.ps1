<#
.SYNOPSIS
    Configure or disable the physical power button action on Windows 10 and
    Windows 11 LabPCs while Windows is running.

.DESCRIPTION
    Updates the "Power button action" setting (PBUTTONACTION) across all power
    schemes on the target computer via powercfg.exe, writes (or removes) the
    machine-wide HKLM Power Policy lock so standard users and Control Panel
    changes cannot override it on Pro/Education/Enterprise editions, re-activates
    the current power scheme so the change takes effect immediately without a
    reboot, and verifies the active AC/DC indices using powercfg /qh.

    Note: Disabling the power button (DoNothing) prevents shutdown/sleep when
    the button is pressed normally while Windows is running (including at the
    lock screen). Holding the physical button down for 4-5 seconds still
    triggers a motherboard/ACPI hard power-off that Windows cannot block.

    Compatible with both Windows PowerShell 5.1 (default WinRM endpoint) and
    PowerShell 7+.

.PARAMETER Action
    Desired power button action: DoNothing (default, 0), Sleep (1),
    Hibernate (2), ShutDown (3), or TurnOffDisplay (4).

.PARAMETER RemovePolicy
    Remove the HKLM Power Policy registry values (ACSettingIndex and
    DCSettingIndex) instead of writing them.

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabPowerButton.ps1 -Summary

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabPowerButton.ps1 | Sort-Object ComputerName | Format-Table ComputerName, Action, SchemesUpdated, Policy, Verified, Status, Detail -AutoSize

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabPowerButton.ps1 -ArgumentList 'ShutDown' -Summary

.EXAMPLE
    .\Scripts\Set-LabPowerButton.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Position = 0)]
    [ValidateSet('DoNothing', 'Sleep', 'Hibernate', 'ShutDown', 'TurnOffDisplay')]
    [string]$Action = 'DoNothing',

    [switch]$RemovePolicy
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$subButtonsGuid = '4f971e89-eebd-4455-a8de-9e59040e7347'
$pButtonActionGuid = '7648efa3-dd9c-4e3e-b566-50f929386280'
$policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\7648EFA3-DD9C-4E3E-B566-50F929386280'

$actionMap = @{
    'DoNothing'      = 0
    'Sleep'          = 1
    'Hibernate'      = 2
    'ShutDown'       = 3
    'TurnOffDisplay' = 4
}
$actionIndex = $actionMap[$Action]

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-PowerCfg {
    param(
        [Parameter(Mandatory)]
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

        $lines = @(& powercfg.exe @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevErrorAction
        if ($hasNativePref) {
            $PSNativeCommandUseErrorActionPreference = $prevNativePref
        }
    }

    return [pscustomobject]@{
        ExitCode = $code
        Lines    = $lines
        Output   = ($lines -join ' ').Trim()
    }
}

function Set-HklmRegistryValue {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [object]$Value,

        [Parameter(Mandatory)]
        [ValidateSet('DWord', 'String')]
        [string]$Type
    )

    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", "Set $Type value to '$Value'")) {
        return [pscustomobject]@{ Applied = $false; Error = $null }
    }

    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        return [pscustomobject]@{ Applied = $true; Error = $null }
    }
    catch {
        return [pscustomobject]@{ Applied = $false; Error = "HKLM '$Path\$Name': $($_.Exception.Message)" }
    }
}

function Get-PowerSchemeInventory {
    $guidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $schemeGuids = [System.Collections.Generic.List[string]]::new()
    $activeGuid = $null

    $listRes = Invoke-PowerCfg -Arguments @('/list')
    if ($listRes.ExitCode -eq 0) {
        foreach ($line in $listRes.Lines) {
            $m = [regex]::Match($line, $guidPattern)
            if (-not $m.Success) {
                continue
            }

            $guid = $m.Value.ToLowerInvariant()
            if ($seen.Add($guid)) {
                $schemeGuids.Add($guid)
            }
            if ($line.TrimEnd().EndsWith('*')) {
                $activeGuid = $guid
            }
        }
    }

    if ([string]::IsNullOrEmpty($activeGuid)) {
        $activeRes = Invoke-PowerCfg -Arguments @('/getactivescheme')
        if ($activeRes.ExitCode -eq 0) {
            $m = [regex]::Match($activeRes.Output, $guidPattern)
            if ($m.Success) {
                $activeGuid = $m.Value.ToLowerInvariant()
                if ($seen.Add($activeGuid)) {
                    $schemeGuids.Add($activeGuid)
                }
            }
        }
    }

    if ($schemeGuids.Count -eq 0) {
        $schemeGuids.Add('SCHEME_CURRENT')
    }
    if ([string]::IsNullOrEmpty($activeGuid)) {
        $activeGuid = 'SCHEME_CURRENT'
    }

    return [pscustomobject]@{
        SchemeGuids  = @($schemeGuids)
        ActiveScheme = $activeGuid
    }
}

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    [pscustomobject]@{
        ComputerName   = $env:COMPUTERNAME
        Action         = "$Action ($actionIndex)"
        SchemesUpdated = '0/0'
        Policy         = 'Unchanged'
        Verified       = $false
        Status         = 'Failed'
        Detail         = 'Administrator privileges are required.'
    }
    return
}

$inventory = Get-PowerSchemeInventory
$schemeGuids = @($inventory.SchemeGuids)
$targetActiveScheme = $inventory.ActiveScheme

$errors = [System.Collections.Generic.List[string]]::new()
$warnings = [System.Collections.Generic.List[string]]::new()
$schemesUpdated = 0
$policyStatus = 'Unchanged'
$verified = $null

# 1. Apply power button action (AC and DC) to all discovered power schemes
foreach ($schemeGuid in $schemeGuids) {
    if ($PSCmdlet.ShouldProcess("Power scheme $schemeGuid", "Set AC and DC power button action to $Action ($actionIndex)")) {
        $acRes = Invoke-PowerCfg -Arguments @('/setacvalueindex', $schemeGuid, $subButtonsGuid, $pButtonActionGuid, [string]$actionIndex)
        $dcRes = Invoke-PowerCfg -Arguments @('/setdcvalueindex', $schemeGuid, $subButtonsGuid, $pButtonActionGuid, [string]$actionIndex)

        if ($acRes.ExitCode -eq 0 -and $dcRes.ExitCode -eq 0) {
            $schemesUpdated++
        }
        else {
            if ($acRes.ExitCode -ne 0) {
                $errors.Add("powercfg /setacvalueindex $schemeGuid exited with $($acRes.ExitCode): $($acRes.Output)")
            }
            if ($dcRes.ExitCode -ne 0) {
                $errors.Add("powercfg /setdcvalueindex $schemeGuid exited with $($dcRes.ExitCode): $($dcRes.Output)")
            }
        }
    }
}

# 2. Apply or remove HKLM Power Policy lock
if ($RemovePolicy) {
    if (Test-Path -LiteralPath $policyPath) {
        if ($PSCmdlet.ShouldProcess($policyPath, 'Remove HKLM power button policy values')) {
            try {
                $keyItem = Get-Item -LiteralPath $policyPath -ErrorAction Stop
                $valueNames = @($keyItem.GetValueNames())
                foreach ($valName in @('ACSettingIndex', 'DCSettingIndex')) {
                    if ($valueNames -contains $valName) {
                        Remove-ItemProperty -LiteralPath $policyPath -Name $valName -ErrorAction Stop
                    }
                }

                $remainingKey = Get-Item -LiteralPath $policyPath -ErrorAction Stop
                if ($remainingKey.ValueCount -eq 0 -and $remainingKey.SubKeyCount -eq 0) {
                    Remove-Item -LiteralPath $policyPath -ErrorAction Stop
                }
                $policyStatus = 'Removed'
            }
            catch {
                $policyStatus = 'Failed'
                $errors.Add("Remove policy '$policyPath': $($_.Exception.Message)")
            }
        }
    }
}
else {
    $acPolicyRes = Set-HklmRegistryValue -Path $policyPath -Name 'ACSettingIndex' -Value $actionIndex -Type 'DWord'
    $dcPolicyRes = Set-HklmRegistryValue -Path $policyPath -Name 'DCSettingIndex' -Value $actionIndex -Type 'DWord'

    if ($acPolicyRes.Applied -and $dcPolicyRes.Applied) {
        $policyStatus = 'Applied'
    }
    elseif ($null -ne $acPolicyRes.Error -or $null -ne $dcPolicyRes.Error) {
        $policyStatus = 'Failed'
        if ($null -ne $acPolicyRes.Error) { $errors.Add($acPolicyRes.Error) }
        if ($null -ne $dcPolicyRes.Error) { $errors.Add($dcPolicyRes.Error) }
    }
}

# 3. Re-activate the active power scheme so changes take effect immediately
if ($PSCmdlet.ShouldProcess("Active power scheme $targetActiveScheme", 'Re-activate power scheme')) {
    $activateRes = Invoke-PowerCfg -Arguments @('/setactive', $targetActiveScheme)
    if ($activateRes.ExitCode -ne 0) {
        $errors.Add("powercfg /setactive $targetActiveScheme exited with $($activateRes.ExitCode): $($activateRes.Output)")
    }
}

# 4. Verify active AC and DC settings using powercfg /qh (locale-independent)
if (-not $WhatIfPreference) {
    $verified = $false
    $qhRes = Invoke-PowerCfg -Arguments @('/qh', $targetActiveScheme, $subButtonsGuid, $pButtonActionGuid)
    if ($qhRes.ExitCode -ne 0) {
        $warnings.Add("Verification query failed (exit $($qhRes.ExitCode)): $($qhRes.Output)")
    }
    else {
        $hexMatches = [regex]::Matches(($qhRes.Lines -join "`n"), '0x[0-9a-fA-F]+')
        if ($hexMatches.Count -lt 2) {
            $warnings.Add("Verification could not parse AC/DC indices from powercfg /qh output.")
        }
        else {
            $currentAc = [Convert]::ToInt32($hexMatches[0].Value, 16)
            $currentDc = [Convert]::ToInt32($hexMatches[1].Value, 16)
            if ($currentAc -eq $actionIndex -and $currentDc -eq $actionIndex) {
                $verified = $true
            }
            else {
                $warnings.Add("Active scheme '$targetActiveScheme' reported AC=$currentAc, DC=$currentDc (expected $actionIndex).")
            }
        }
    }
}

$allIssues = [System.Collections.Generic.List[string]]::new()
foreach ($err in $errors) { $allIssues.Add($err) }
foreach ($warn in $warnings) { $allIssues.Add($warn) }

if ($WhatIfPreference) {
    $status = 'Unchanged'
    $policyActionText = if ($RemovePolicy) { 'remove HKLM power button policy' } else { "apply HKLM power button policy ($actionIndex)" }
    $detail = "Dry run (WhatIf): would set AC/DC PBUTTONACTION=$Action ($actionIndex) across $($schemeGuids.Count) power scheme(s), $policyActionText, and re-activate scheme '$targetActiveScheme'."
}
elseif ($errors.Count -eq 0 -and $warnings.Count -eq 0 -and $verified) {
    $status = 'OK'
    $policySummary = if ($RemovePolicy) { "policy $policyStatus" } else { "HKLM policy $policyStatus" }
    $detail = "Set PBUTTONACTION=$Action ($actionIndex) on $schemesUpdated/$($schemeGuids.Count) power scheme(s), $policySummary, active scheme '$targetActiveScheme' verified."
}
elseif ($schemesUpdated -eq 0 -and $policyStatus -ne 'Applied' -and $policyStatus -ne 'Removed') {
    $status = 'Failed'
    $issueSummary = ($allIssues | Select-Object -First 3) -join ' | '
    if ($allIssues.Count -gt 3) {
        $issueSummary = "$issueSummary (+$($allIssues.Count - 3) more)"
    }
    $detail = "Schemes: $schemesUpdated/$($schemeGuids.Count); Policy: $policyStatus. Errors: $issueSummary"
}
else {
    $status = 'Warning'
    $issueSummary = ($allIssues | Select-Object -First 3) -join ' | '
    if ($allIssues.Count -gt 3) {
        $issueSummary = "$issueSummary (+$($allIssues.Count - 3) more)"
    }
    $detail = "Schemes: $schemesUpdated/$($schemeGuids.Count); Policy: $policyStatus; Verified: $verified. Warnings: $issueSummary"
}

[pscustomobject]@{
    ComputerName   = $env:COMPUTERNAME
    Action         = "$Action ($actionIndex)"
    SchemesUpdated = "$schemesUpdated/$($schemeGuids.Count)"
    Policy         = $policyStatus
    Verified       = $verified
    Status         = $status
    Detail         = $detail
}
