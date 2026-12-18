<#
.SYNOPSIS
    Clean all existing Google Chrome profiles, disable Google account sign-in
    and Chrome Sync, and enforce strict privacy and no-telemetry policies on LabPCs.

.DESCRIPTION
    Closes running chrome.exe processes, deletes
    <UserProfile>\AppData\Local\Google\Chrome\User Data across all local Windows
    user profiles (and removes orphaned non-Default Chrome profile desktop
    shortcuts), and applies machine-wide Chrome Enterprise policies under
    HKLM:\SOFTWARE\Policies\Google\Chrome.

    Compatible with both Windows PowerShell 5.1 (default WinRM endpoint) and
    PowerShell 7+.

.PARAMETER SkipProfileCleanup
    Skip stopping Chrome processes and deleting existing Chrome User Data folders
    and profile shortcuts; only apply HKLM Chrome policies.

.PARAMETER EphemeralProfiles
    Also enforce ForceEphemeralProfiles = 1 so Chrome wipes browsing data
    (history, cookies, cache) every time the browser closes.

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabChromePrivacy.ps1 -Summary

.EXAMPLE
    lab -FilePath .\Scripts\Set-LabChromePrivacy.ps1 | Sort-Object ComputerName | Format-Table ComputerName, ProfilesCleaned, ShortcutsRemoved, PoliciesApplied, Status, Detail -AutoSize

.EXAMPLE
    .\Scripts\Set-LabChromePrivacy.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$SkipProfileCleanup,
    [switch]$EphemeralProfiles
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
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

function Test-ContainerPath {
    param(
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Exists = $false; Error = $null }
    }

    try {
        $exists = Test-Path -LiteralPath $Path -PathType Container -ErrorAction Stop
        return [pscustomobject]@{ Exists = $exists; Error = $null }
    }
    catch {
        return [pscustomobject]@{ Exists = $false; Error = $_.Exception.Message }
    }
}

function Get-UserProfileRoots {
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $roots = [System.Collections.Generic.List[string]]::new()

    function Add-ProfileRoot {
        param([string]$CandidatePath)

        if ([string]::IsNullOrWhiteSpace($CandidatePath)) {
            return
        }

        $expanded = [Environment]::ExpandEnvironmentVariables($CandidatePath.Trim())
        if ([string]::IsNullOrWhiteSpace($expanded)) {
            return
        }

        try {
            $expanded = [System.IO.Path]::GetFullPath($expanded)
        }
        catch {
            # Keep expanded path if normalization fails.
        }

        if ((Test-ContainerPath -Path $expanded).Exists -and $seen.Add($expanded)) {
            $roots.Add($expanded)
        }
    }

    $profileListEntries = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction SilentlyContinue
    foreach ($entry in $profileListEntries) {
        if ($entry.PSChildName -notmatch '^S-1-5-21-') {
            continue
        }
        Add-ProfileRoot -CandidatePath ([string]$entry.ProfileImagePath)
    }

    $defaultDir = $null
    try {
        $profileListKey = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop
        if ($null -ne $profileListKey.Default -and -not [string]::IsNullOrWhiteSpace([string]$profileListKey.Default)) {
            $defaultDir = [Environment]::ExpandEnvironmentVariables([string]$profileListKey.Default)
        }
    }
    catch {
        # Fallback to standard system drive Default path below.
    }

    if ([string]::IsNullOrWhiteSpace($defaultDir)) {
        $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
        $defaultDir = Join-Path -Path ($sysDrive + '\') -ChildPath 'Users\Default'
    }

    if ((Test-ContainerPath -Path $defaultDir).Exists) {
        $defaultChromeData = Join-Path -Path $defaultDir -ChildPath 'AppData\Local\Google\Chrome\User Data'
        if ((Test-ContainerPath -Path $defaultChromeData).Exists) {
            Add-ProfileRoot -CandidatePath $defaultDir
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        Add-ProfileRoot -CandidatePath $env:USERPROFILE
    }

    return $roots
}

function Remove-DirectoryWithRetry {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        }
        catch {
            if ($attempt -eq 3 -or -not (Test-Path -LiteralPath $Path)) {
                throw
            }
            Start-Sleep -Milliseconds 500
        }
    }
}

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    [pscustomobject]@{
        ComputerName     = $env:COMPUTERNAME
        ProfilesCleaned  = 0
        ShortcutsRemoved = 0
        PoliciesApplied  = 0
        PoliciesTotal    = 0
        Status           = 'Failed'
        Detail           = 'Administrator privileges are required.'
    }
    return
}

$policyBase = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$chromePolicies = [System.Collections.Generic.List[object]]::new()

$basePolicyEntries = @(
    # Google Account sign-in, Chrome Sync, and profile restrictions
    @{ Path = $policyBase; Name = 'BrowserSignin'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SyncDisabled'; Value = 1; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'BrowserAddPersonEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'ProfilePickerOnStartupAvailability'; Value = 1; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'BrowserGuestModeEnabled'; Value = 0; Type = 'DWord' }

    # Telemetry, diagnostic reporting, feedback, and promotional UI
    @{ Path = $policyBase; Name = 'MetricsReportingEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'UrlKeyedAnonymizedDataCollectionEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SafeBrowsingProtectionLevel'; Value = 1; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SafeBrowsingExtendedReportingEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SafeBrowsingSurveysEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'UserFeedbackAllowed'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'PromotionsEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'DefaultBrowserSettingEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'BackgroundModeEnabled'; Value = 0; Type = 'DWord' }

    # Strict privacy: cookies, network prediction, web services, permissions, autofill, AI
    @{ Path = $policyBase; Name = 'BlockThirdPartyCookies'; Value = 1; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SearchSuggestEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'AlternateErrorPagesEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'SpellCheckServiceEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'NetworkPredictionOptions'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'DefaultGeolocationSetting'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'DefaultNotificationsSetting'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'PasswordManagerEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'AutofillAddressEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'AutofillCreditCardEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'ShoppingListEnabled'; Value = 0; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'HistorySearchSettings'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'TabCompareSettings'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'CreateThemesSettings'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'HelpMeWriteSettings'; Value = 2; Type = 'DWord' }
    @{ Path = $policyBase; Name = 'DevToolsGenAiSettings'; Value = 2; Type = 'DWord' }
)

foreach ($entry in $basePolicyEntries) {
    $chromePolicies.Add([pscustomobject]$entry)
}

if ($EphemeralProfiles) {
    $chromePolicies.Add([pscustomobject]@{
        Path  = $policyBase
        Name  = 'ForceEphemeralProfiles'
        Value = 1
        Type  = 'DWord'
    })
}

$cleanupErrors = [System.Collections.Generic.List[string]]::new()
$policyErrors = [System.Collections.Generic.List[string]]::new()
$runningChromeCount = 0
$existingUserDataPaths = [System.Collections.Generic.List[string]]::new()
$profileShortcuts = [System.Collections.Generic.List[string]]::new()
$profilesRemoved = 0
$shortcutsRemoved = 0
$policiesApplied = 0

if (-not $SkipProfileCleanup) {
    $runningProcs = @(Get-Process -Name 'chrome' -ErrorAction SilentlyContinue)
    $runningChromeCount = $runningProcs.Count

    if ($runningChromeCount -gt 0 -and $PSCmdlet.ShouldProcess("$runningChromeCount chrome.exe process(es)", 'Stop running Chrome processes')) {
        try {
            $runningProcs | Stop-Process -Force -ErrorAction SilentlyContinue
            for ($waitStep = 0; $waitStep -lt 12; $waitStep++) {
                if (@(Get-Process -Name 'chrome' -ErrorAction SilentlyContinue).Count -eq 0) {
                    break
                }
                Start-Sleep -Milliseconds 250
            }
        }
        catch {
            $cleanupErrors.Add("Stop chrome.exe: $($_.Exception.Message)")
        }
    }

    $profileRoots = Get-UserProfileRoots
    $seenUserData = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($root in $profileRoots) {
        $candidateUd = Join-Path -Path $root -ChildPath 'AppData\Local\Google\Chrome\User Data'
        try {
            $candidateUd = [System.IO.Path]::GetFullPath($candidateUd)
        }
        catch {
            # Keep raw path if normalization fails.
        }
        $udCheck = Test-ContainerPath -Path $candidateUd
        if ($udCheck.Exists -and $seenUserData.Add($candidateUd)) {
            $existingUserDataPaths.Add($candidateUd)
        }
        elseif ($null -ne $udCheck.Error -and -not $WhatIfPreference) {
            $cleanupErrors.Add("Inspect '$candidateUd': $($udCheck.Error)")
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $localUd = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Google\Chrome\User Data'
        try {
            $localUd = [System.IO.Path]::GetFullPath($localUd)
        }
        catch {
            # Keep raw path if normalization fails.
        }
        $localUdCheck = Test-ContainerPath -Path $localUd
        if ($localUdCheck.Exists -and $seenUserData.Add($localUd)) {
            $existingUserDataPaths.Add($localUd)
        }
        elseif ($null -ne $localUdCheck.Error -and -not $WhatIfPreference) {
            $cleanupErrors.Add("Inspect '$localUd': $($localUdCheck.Error)")
        }
    }

    foreach ($udPath in $existingUserDataPaths) {
        if ($PSCmdlet.ShouldProcess($udPath, 'Remove Chrome User Data folder (all Chrome profiles)')) {
            try {
                Remove-DirectoryWithRetry -Path $udPath
                $profilesRemoved++
            }
            catch {
                $cleanupErrors.Add("Remove '$udPath': $($_.Exception.Message)")
            }
        }
    }

    # Best-effort scan for orphaned desktop shortcuts pointing to non-Default Chrome profiles
    $seenShortcuts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $wshShell = $null
    try {
        $wshShell = New-Object -ComObject WScript.Shell
        foreach ($root in $profileRoots) {
            $desktopDir = Join-Path -Path $root -ChildPath 'Desktop'
            if (-not (Test-ContainerPath -Path $desktopDir).Exists) {
                continue
            }

            $lnkFiles = @(Get-ChildItem -LiteralPath $desktopDir -Filter '*.lnk' -File -ErrorAction SilentlyContinue)
            foreach ($lnk in $lnkFiles) {
                $shortcut = $null
                try {
                    $shortcut = $wshShell.CreateShortcut($lnk.FullName)
                    $target = [string]$shortcut.TargetPath
                    $args = [string]$shortcut.Arguments
                    if ($target -match '(?i)\\chrome\.exe$' -and
                        $args -match '(?i)(?:^|\s)--profile-directory=(?:"(?!Default")[^"]+"|(?!Default(?:\s|$))[^\s"]+)') {
                        if ($seenShortcuts.Add($lnk.FullName)) {
                            $profileShortcuts.Add($lnk.FullName)
                        }
                    }
                }
                catch {
                    # Ignore unreadable shortcut files.
                }
                finally {
                    if ($null -ne $shortcut) {
                        $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut)
                    }
                }
            }
        }
    }
    catch {
        $cleanupErrors.Add("Shortcut scan: $($_.Exception.Message)")
    }
    finally {
        if ($null -ne $wshShell) {
            $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($wshShell)
        }
    }

    foreach ($lnkPath in $profileShortcuts) {
        if ($PSCmdlet.ShouldProcess($lnkPath, 'Remove orphaned Chrome profile desktop shortcut')) {
            try {
                Remove-Item -LiteralPath $lnkPath -Force -ErrorAction Stop
                $shortcutsRemoved++
            }
            catch {
                $cleanupErrors.Add("Remove shortcut '$lnkPath': $($_.Exception.Message)")
            }
        }
    }
}

foreach ($entry in $chromePolicies) {
    $setResult = Set-HklmRegistryValue -Path $entry.Path -Name $entry.Name -Value $entry.Value -Type $entry.Type
    if ($setResult.Applied) {
        $policiesApplied++
    }
    elseif ($null -ne $setResult.Error) {
        $policyErrors.Add($setResult.Error)
    }
}

$allErrors = [System.Collections.Generic.List[string]]::new()
foreach ($err in $cleanupErrors) { $allErrors.Add($err) }
foreach ($err in $policyErrors) { $allErrors.Add($err) }

if ($WhatIfPreference) {
    $status = 'Unchanged'
    if ($SkipProfileCleanup) {
        $detail = "Dry run (WhatIf): profile cleanup skipped; would apply $($chromePolicies.Count) HKLM Chrome policies."
    }
    else {
        $detail = "Dry run (WhatIf): would stop $runningChromeCount Chrome process(es), remove $($existingUserDataPaths.Count) Chrome User Data folder(s) ($($profileShortcuts.Count) profile shortcut(s)), and apply $($chromePolicies.Count) HKLM Chrome policies."
    }
}
elseif ($allErrors.Count -eq 0) {
    $status = 'OK'
    if ($SkipProfileCleanup) {
        $detail = "Profile cleanup skipped; applied $policiesApplied/$($chromePolicies.Count) HKLM Chrome policies."
    }
    else {
        $detail = "Removed $profilesRemoved Chrome User Data folder(s) ($shortcutsRemoved profile shortcut(s)) and applied $policiesApplied/$($chromePolicies.Count) HKLM Chrome policies."
    }
}
elseif ($policiesApplied -eq 0) {
    $status = 'Failed'
    $errorSummary = ($allErrors | Select-Object -First 3) -join ' | '
    if ($allErrors.Count -gt 3) {
        $errorSummary = "$errorSummary (+$($allErrors.Count - 3) more)"
    }
    $detail = "Profiles: $profilesRemoved/$($existingUserDataPaths.Count); Policies: $policiesApplied/$($chromePolicies.Count). Errors: $errorSummary"
}
else {
    $status = 'Warning'
    $errorSummary = ($allErrors | Select-Object -First 3) -join ' | '
    if ($allErrors.Count -gt 3) {
        $errorSummary = "$errorSummary (+$($allErrors.Count - 3) more)"
    }
    $detail = "Profiles: $profilesRemoved/$($existingUserDataPaths.Count); Policies: $policiesApplied/$($chromePolicies.Count). Warnings: $errorSummary"
}

[pscustomobject]@{
    ComputerName     = $env:COMPUTERNAME
    ProfilesCleaned  = $profilesRemoved
    ShortcutsRemoved = $shortcutsRemoved
    PoliciesApplied  = $policiesApplied
    PoliciesTotal    = $chromePolicies.Count
    Status           = $status
    Detail           = $detail
}
