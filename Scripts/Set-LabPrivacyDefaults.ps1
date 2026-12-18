<#
.SYNOPSIS
    Configure strict privacy defaults, skip the first sign-in privacy wizard, and
    disable the first sign-in animation on Windows 10 and Windows 11 LabPCs.

.DESCRIPTION
    Applies Option A (machine-wide HKLM settings, including disabling the first
    sign-in animation) and Option B (Default user profile template hive at
    C:\Users\Default\NTUSER.DAT) so newly created local accounts skip the OOBE
    privacy prompts and start with protective privacy defaults.

    Detects the remote machine's Windows edition (Home, Pro, or
    Education/Enterprise) and adapts telemetry levels and GPO-only policy keys
    accordingly. Compatible with both Windows PowerShell 5.1 (default WinRM
    endpoint) and PowerShell 7+.

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabPrivacyDefaults.ps1 -Summary

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabPrivacyDefaults.ps1 | Sort-Object ComputerName | Format-Table ComputerName, Edition, Strategy, Status, Detail -AutoSize
#>
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-WindowsEditionInfo {
    $editionId = ''
    $productName = ''
    $currentBuild = ''

    try {
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($null -ne $cv.EditionID) { $editionId = [string]$cv.EditionID }
        if ($null -ne $cv.ProductName) { $productName = [string]$cv.ProductName }
        if ($null -ne $cv.CurrentBuild) { $currentBuild = [string]$cv.CurrentBuild }
    }
    catch {
        # Best-effort fallback to CIM below.
    }

    $osSku = $null
    $caption = ''
    try {
        Import-Module -Name 'CimCmdlets' -WhatIf:$false -ErrorAction SilentlyContinue
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($null -ne $os.OperatingSystemSKU) { $osSku = [int]$os.OperatingSystemSKU }
        if ($null -ne $os.Caption) { $caption = [string]$os.Caption }
    }
    catch {
        # CIM query is optional; registry values remain primary.
    }

    $homeSkus = @(98, 99, 100, 101)
    $eduEntSkus = @(4, 27, 70, 72, 121, 122, 125, 126, 171, 172, 188, 191)
    $proSkus = @(48, 49, 161, 162, 164, 165)

    if (($editionId -match '^Core') -or ($null -ne $osSku -and $homeSkus -contains $osSku)) {
        $tier = 'Home'
    }
    elseif (($editionId -match '^(Education|Enterprise|IoTEnterprise|Server)') -or ($null -ne $osSku -and $eduEntSkus -contains $osSku)) {
        $tier = 'EducationOrEnterprise'
    }
    elseif (($editionId -match '^Professional') -or ($null -ne $osSku -and $proSkus -contains $osSku)) {
        $tier = 'Pro'
    }
    else {
        $tier = 'Unknown'
    }

    if ($tier -eq 'EducationOrEnterprise') {
        $telemetryLevel = 0
    }
    else {
        $telemetryLevel = 1
    }

    if (-not [string]::IsNullOrWhiteSpace($editionId)) {
        $label = "$editionId ($tier)"
    }
    elseif (-not [string]::IsNullOrWhiteSpace($caption)) {
        $label = "$caption ($tier)"
    }
    elseif (-not [string]::IsNullOrWhiteSpace($productName)) {
        $label = "$productName ($tier)"
    }
    else {
        $label = $tier
    }

    switch ($tier) {
        'Home' {
            $strategy = 'Option A (Home-effective HKLM + no animation) + Option B (Default NTUSER.DAT)'
        }
        'EducationOrEnterprise' {
            $strategy = 'Option A (Full GPO HKLM + Telemetry=0 + no animation) + Option B (Default NTUSER.DAT)'
        }
        'Pro' {
            $strategy = 'Option A (Full GPO HKLM + Telemetry=1 + no animation) + Option B (Default NTUSER.DAT)'
        }
        default {
            $strategy = 'Option A (Fallback GPO HKLM + Telemetry=1 + no animation) + Option B (Default NTUSER.DAT)'
        }
    }

    return [pscustomobject]@{
        EditionID      = $editionId
        ProductName    = $productName
        CurrentBuild   = $currentBuild
        OperatingSystemSKU = $osSku
        Tier           = $tier
        TelemetryLevel = $telemetryLevel
        Label          = $label
        Strategy       = $strategy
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

function Invoke-RegExe {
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

        $output = @(& reg.exe @Arguments 2>&1 | ForEach-Object { [string]$_ })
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
        Output   = ($output -join ' ').Trim()
    }
}

function Get-DefaultUserHivePath {
    $defaultDir = $null
    try {
        $profileList = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop
        if ($null -ne $profileList.Default -and -not [string]::IsNullOrWhiteSpace([string]$profileList.Default)) {
            $defaultDir = [Environment]::ExpandEnvironmentVariables([string]$profileList.Default)
        }
    }
    catch {
        # Fallback to standard system drive path below.
    }

    if ([string]::IsNullOrWhiteSpace($defaultDir)) {
        $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
        $defaultDir = Join-Path -Path ($sysDrive + '\') -ChildPath 'Users\Default'
    }

    return (Join-Path -Path $defaultDir -ChildPath 'NTUSER.DAT')
}

$editionInfo = Get-WindowsEditionInfo

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Edition      = $editionInfo.Label
        Strategy     = $editionInfo.Strategy
        Status       = 'Failed'
        Detail       = 'Administrator privileges are required.'
    }
    return
}

$telemetryLevel = $editionInfo.TelemetryLevel

# Option A: machine-wide HKLM entries common to all Windows editions.
$hklmEntries = New-Object System.Collections.Generic.List[object]

$commonHklmEntries = @(
    # Skip first sign-in privacy wizard
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'; Name = 'DisablePrivacyExperience'; Value = 1; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE'; Name = 'PrivacyConsentStatus'; Value = 1; Type = 'DWord' }

    # Disable first sign-in animation ("Hi / We're getting everything ready for you...")
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableFirstLogonAnimation'; Value = 0; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'EnableFirstLogonAnimation'; Value = 0; Type = 'DWord' }

    # Diagnostic data (edition minimum)
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Value = $telemetryLevel; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'; Name = 'AllowTelemetry'; Value = $telemetryLevel; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'; Name = 'MaxTelemetryAllowed'; Value = $telemetryLevel; Type = 'DWord' }

    # Device-level location deny (effective on Home & Pro/Edu)
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'; Name = 'Value'; Value = 'Deny'; Type = 'String' }

    # Find My Device off (effective on Home + policy)
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Settings\FindMyDevice'; Name = 'LocationSyncEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FindMyDevice'; Name = 'AllowFindMyDevice'; Value = 0; Type = 'DWord' }

    # Advertising ID / Tailored experiences / Activity feed policies
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo'; Name = 'DisabledByGroupPolicy'; Value = 1; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableTailoredExperiencesWithDiagnosticData'; Value = 1; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableSoftLanding'; Value = 1; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'EnableActivityFeed'; Value = 0; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'PublishUserActivities'; Value = 0; Type = 'DWord' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'UploadUserActivities'; Value = 0; Type = 'DWord' }
)

foreach ($entry in $commonHklmEntries) {
    $hklmEntries.Add([pscustomobject]$entry)
}

# Additional GPO lockdown keys applied on Pro, Education/Enterprise, and Unknown
# (skipped on Home where GPO-only keys are ignored by the OS).
if ($editionInfo.Tier -ne 'Home') {
    $gpoHklmEntries = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableLocation'; Value = 1; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableWindowsLocationProvider'; Value = 1; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableLocationScripting'; Value = 1; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'DoNotShowFeedbackNotifications'; Value = 1; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDiagnosticLogCollection'; Value = 1; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization'; Name = 'AllowInputPersonalization'; Value = 0; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Speech'; Name = 'AllowSpeechModelUpdate'; Value = 0; Type = 'DWord' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableWindowsConsumerFeatures'; Value = 1; Type = 'DWord' }
    )

    foreach ($entry in $gpoHklmEntries) {
        $hklmEntries.Add([pscustomobject]$entry)
    }
}

# Option B: Default User template hive (NTUSER.DAT) entries.
$defaultHiveEntries = @(
    @{ SubKey = 'Software\Policies\Microsoft\Windows\OOBE'; Name = 'DisablePrivacyExperience'; Value = '1'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo'; Name = 'Enabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\Privacy'; Name = 'TailoredExperiencesWithDiagnosticDataEnabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'; Name = 'Value'; Value = 'Deny'; Type = 'REG_SZ' }
    @{ SubKey = 'Software\Microsoft\InputPersonalization'; Name = 'RestrictImplicitInkCollection'; Value = '1'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\InputPersonalization'; Name = 'RestrictImplicitTextCollection'; Value = '1'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\InputPersonalization\TrainedDataStore'; Name = 'HarvestContacts'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Personalization\Settings'; Name = 'AcceptedPrivacyPolicy'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy'; Name = 'HasAccepted'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Siuf\Rules'; Name = 'NumberOfSIUFInPeriod'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack'; Name = 'ShowedToastAtLevel'; Value = '1'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement'; Name = 'ScoobeSystemSettingEnabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-310093Enabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338393Enabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353694Enabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353696Enabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SoftLandingEnabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SystemPaneSuggestionsEnabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SilentInstalledAppsEnabled'; Value = '0'; Type = 'REG_DWORD' }
    @{ SubKey = 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackProgs'; Value = '0'; Type = 'REG_DWORD' }
)

$optionAErrors = New-Object System.Collections.Generic.List[string]
$optionBErrors = New-Object System.Collections.Generic.List[string]
$optionAApplied = 0
$optionBApplied = 0
$hiveUnloadFailed = $false

foreach ($entry in $hklmEntries) {
    $setResult = Set-HklmRegistryValue -Path $entry.Path -Name $entry.Name -Value $entry.Value -Type $entry.Type
    if ($setResult.Applied) {
        $optionAApplied++
    }
    elseif ($null -ne $setResult.Error) {
        $optionAErrors.Add($setResult.Error)
    }
}

$defaultHivePath = Get-DefaultUserHivePath
$hiveLoaded = $false
$mountKey = 'HKU\WindowsLabDefaultUser_' + ([guid]::NewGuid().ToString('N').Substring(0, 8))

if ($PSCmdlet.ShouldProcess($defaultHivePath, 'Load Default user hive and apply privacy defaults')) {
    if (-not (Test-Path -LiteralPath $defaultHivePath)) {
        $optionBErrors.Add("Default user hive not found at '$defaultHivePath'.")
    }
    else {
        try {
            $loadRes = Invoke-RegExe -Arguments @('load', $mountKey, $defaultHivePath)
            if ($loadRes.ExitCode -ne 0) {
                $optionBErrors.Add("Failed to load Default hive '$defaultHivePath': $($loadRes.Output)")
            }
            else {
                $hiveLoaded = $true
                foreach ($entry in $defaultHiveEntries) {
                    $fullKey = "$mountKey\$($entry.SubKey)"
                    $addRes = Invoke-RegExe -Arguments @('add', $fullKey, '/v', $entry.Name, '/t', $entry.Type, '/d', $entry.Value, '/f')
                    if ($addRes.ExitCode -eq 0) {
                        $optionBApplied++
                    }
                    else {
                        $optionBErrors.Add("Default hive '$($entry.SubKey)\$($entry.Name)': $($addRes.Output)")
                    }
                }
            }
        }
        finally {
            if ($hiveLoaded) {
                [gc]::Collect()
                [gc]::WaitForPendingFinalizers()

                $unloaded = $false
                $lastUnloadOutput = ''
                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    $unloadRes = Invoke-RegExe -Arguments @('unload', $mountKey)
                    if ($unloadRes.ExitCode -eq 0) {
                        $unloaded = $true
                        break
                    }
                    $lastUnloadOutput = $unloadRes.Output
                    Start-Sleep -Milliseconds 300
                }

                if (-not $unloaded) {
                    $hiveUnloadFailed = $true
                    $optionBErrors.Add("Failed to unload Default hive '$mountKey': $lastUnloadOutput")
                }
            }
        }
    }
}

$allErrors = New-Object System.Collections.Generic.List[string]
foreach ($err in $optionAErrors) { $allErrors.Add($err) }
foreach ($err in $optionBErrors) { $allErrors.Add($err) }

if ($WhatIfPreference) {
    $status = 'Unchanged'
    $detail = "Dry run (WhatIf): would apply $($hklmEntries.Count) HKLM values (Option A, Telemetry=$telemetryLevel, first-logon animation off) and $($defaultHiveEntries.Count) Default NTUSER.DAT values (Option B) for $($editionInfo.Label)."
}
elseif ($allErrors.Count -eq 0) {
    $status = 'OK'
    $detail = "Applied $optionAApplied/$($hklmEntries.Count) HKLM values (Option A, Telemetry=$telemetryLevel, first-logon animation off) and $optionBApplied/$($defaultHiveEntries.Count) Default NTUSER.DAT values (Option B)."
}
elseif ($hiveUnloadFailed -or ($optionAApplied -eq 0) -or ($editionInfo.Tier -eq 'Home' -and $optionBErrors.Count -gt 0)) {
    $status = 'Failed'
    $errorSummary = ($allErrors | Select-Object -First 3) -join ' | '
    if ($allErrors.Count -gt 3) {
        $errorSummary = "$errorSummary (+$($allErrors.Count - 3) more)"
    }
    $detail = "Option A: $optionAApplied/$($hklmEntries.Count); Option B: $optionBApplied/$($defaultHiveEntries.Count). Errors: $errorSummary"
}
else {
    $status = 'Warning'
    $errorSummary = ($allErrors | Select-Object -First 3) -join ' | '
    if ($allErrors.Count -gt 3) {
        $errorSummary = "$errorSummary (+$($allErrors.Count - 3) more)"
    }
    $detail = "Option A: $optionAApplied/$($hklmEntries.Count); Option B: $optionBApplied/$($defaultHiveEntries.Count). Warnings: $errorSummary"
}

[pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Edition      = $editionInfo.Label
    Strategy     = $editionInfo.Strategy
    Status       = $status
    Detail       = $detail
}
