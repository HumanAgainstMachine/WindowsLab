<#
.SYNOPSIS
    WindowsLab, tools to admin a Windows based Lab
#>

# ----------------
# Init Module Vars
# ----------------

# Get this script name without extension
$thisModuleName = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.MyCommand.Path)

# Create module directory if not exist
New-Item -Path $env:APPDATA -Name "$thisModuleName" -ItemType Directory -ErrorAction SilentlyContinue

# Set path to $HOME\AppData\Roaming\<module name>\config.json
$configPath = Join-Path -Path $env:APPDATA -ChildPath $thisModuleName 'new_config.json'

if (Test-Path -Path $configPath -PathType Leaf) {
    # Import config.json
    $config = Get-Content -Path $configPath -Raw | ConvertFrom-Json
    $selectedLab = $config.Labs[$config.SelectedLab]
}
else {
    $config = @{
        SelectedLab = 0
        Labs        = @()
    }
    $selectedLab = $null
}

# -----------------
# Private functions
# -----------------

function Write-Terminal {
    <#
    .SYNOPSIS
        [Private] multicolor line writing to terminal
    .PARAMETER ProgressLine
        Append text to the temporary progress line. Call without text to clear it.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0, ValueFromPipeline = $true)]
        [string[]]$Text,

        [Parameter(Position = 1)]
        [ValidateSet('Black', 'DarkBlue', 'DarkGreen', 'DarkCyan', 'DarkRed', 'DarkMagenta', 'DarkYellow', 'Gray', 'DarkGray', 'Blue', 'Green', 'Cyan', 'Red', 'Magenta', 'Yellow', 'White')]
        [string[]]$ForegroundColor,

        [Parameter(Position = 2)]
        [ValidateSet('Black', 'DarkBlue', 'DarkGreen', 'DarkCyan', 'DarkRed', 'DarkMagenta', 'DarkYellow', 'Gray', 'DarkGray', 'Blue', 'Green', 'Cyan', 'Red', 'Magenta', 'Yellow', 'White')]
        [string[]]$BackgroundColor,

        [switch]$Italic,
        [switch]$Underline,
        
        [switch]$NoWrap,
        [switch]$ProgressLine
    )

    begin {
        $esc = [char]27
        $fgMap = @{
            'Black' = '30'; 'DarkRed' = '31'; 'DarkGreen' = '32'; 'DarkYellow' = '33'
            'DarkBlue' = '34'; 'DarkMagenta' = '35'; 'DarkCyan' = '36'; 'Gray' = '37'
            'DarkGray' = '90'; 'Red' = '91'; 'Green' = '92'; 'Yellow' = '93'
            'Blue' = '94'; 'Magenta' = '95'; 'Cyan' = '96'; 'White' = '97'
        }
        $bgMap = @{
            'Black' = '40'; 'DarkRed' = '41'; 'DarkGreen' = '42'; 'DarkYellow' = '43'
            'DarkBlue' = '44'; 'DarkMagenta' = '45'; 'DarkCyan' = '46'; 'Gray' = '47'
            'DarkGray' = '100'; 'Red' = '101'; 'Green' = '102'; 'Yellow' = '103'
            'Blue' = '104'; 'Magenta' = '105'; 'Cyan' = '106'; 'White' = '107'
        }
    }

    process {
        if ($ProgressLine -and (-not $Host.UI.SupportsVirtualTerminal -or
                ($Host.Name -eq 'ConsoleHost' -and [Console]::IsOutputRedirected))) { return }

        if ($null -eq $Text -or $Text.Count -eq 0 -or ($Text.Count -eq 1 -and $Text[0] -eq '')) {
            if ($ProgressLine) { Write-Host "`r$esc[2K" -NoNewline }
            else { Write-Host '' }
            return
        }

        $outputString = ""
        $styleCodes = @()
        if ($Italic) { $styleCodes += '3' }
        if ($Underline) { $styleCodes += '4' }

        for ($i = 0; $i -lt $Text.Count; $i++) {
            $ansiCodes = @($styleCodes)

            if ($ForegroundColor -and $ForegroundColor.Count -gt 0) {
                $fgName = $ForegroundColor[$i % $ForegroundColor.Count]
                $ansiCodes += $fgMap[$fgName]
            }

            if ($BackgroundColor -and $BackgroundColor.Count -gt 0) {
                $bgName = $BackgroundColor[$i % $BackgroundColor.Count]
                $ansiCodes += $bgMap[$bgName]
            }

            $sequence = ""
            if ($ansiCodes.Count -gt 0) {
                $joinedCodes = $ansiCodes -join ';'
                $sequence = "$esc[$($joinedCodes)m"
            }

            $reset = "$esc[0m"

            # Add space separator for multiple array elements
            if ($i -gt 0) { 
                $outputString += " "
            }

            $outputString += "${sequence}$($Text[$i])${reset}"
        }

        # Handle -NoWrap (Truncation)
        $prefix = if ($NoWrap -or $ProgressLine) { "$esc[?7l" } else { "" }
        $suffix = if ($NoWrap -or $ProgressLine) { "$esc[?7h" } else { "" }

        # Print final string
        Write-Host "${prefix}${outputString}${suffix}" -NoNewline:$ProgressLine
    }
}

function Get-LabWinRMError {
    param(
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [string]$ComputerName,
        [switch]$Probe
    )

    $errorId = ($ErrorRecord.FullyQualifiedErrorId -split ',', 2)[0]
    $row = [pscustomobject]@{
        ComputerName = $ComputerName
        Status       = 'Failed'
        Detail       = if ($Probe) { 'WinRM check failed.' } else { 'Remote command failed.' }
        ErrorId      = $ErrorRecord.FullyQualifiedErrorId
    }
    $connectionStatus = if ($ComputerName) { 'No response' } else { 'Failed' }
    $isTransportError = $row.ErrorId -like '*PSSessionStateBroken*'
    $messages = @($ErrorRecord.ErrorDetails.Message)
    $signals = @(
        $errorId
        [string]$ErrorRecord.CategoryInfo.Category
        for ($ex = $ErrorRecord.Exception; $null -ne $ex; $ex = $ex.InnerException) {
            $messages += $ex.Message
            $ex.GetType().Name
            $ex.HResult
            if ($ex -is [System.ComponentModel.Win32Exception]) { $ex.NativeErrorCode }
            if ($ex -is [System.Management.Automation.Remoting.PSRemotingTransportException]) {
                $isTransportError = $true
                $ex.ErrorCode
            }
        }
    )

    # Test-WSMan often wraps the native code in WSManFault XML with localized message text.
    foreach ($message in $messages) {
        if ($message -match '<(?:[\w.-]+:)?WSManFault\b[^>]*?\sCode\s*=\s*["''](?<code>0x[0-9a-f]{1,8}|-?\d{1,10})["'']') {
            $faultCode = [long]$Matches.code -band 0xffffffffL
            $row.ErrorId = '0x{0:X8}' -f $faultCode
            $signals = @($faultCode) + $signals
            break
        }
    }

    foreach ($signal in $signals) {
        $code = $signal -as [long]
        if ($null -ne $code) {
            $code = $code -band 0xffffffffL
            # HRESULT_FROM_WIN32 puts the Win32 code in the low 16 bits.
            if (($code -band 0xffff0000L) -eq 0x80070000L) { $code = $code -band 0xffff }
            $signal = '0x{0:X}' -f $code
        }
        $diagnosis = switch -Regex ($signal) {
            '^(AccessDenied|(System\.)?UnauthorizedAccess(Exception)?|PermissionDenied|0x5)$' {
                'Failed', 'Access denied.'
            }
            '^(AuthenticationError|AuthenticationFailed|InvalidAuthentication|LogonFailure|0x51F|0x52E)$' {
                'Failed', 'WinRM authentication failed.'
            }
            '^(ServerNotTrusted|0x803380E4)$' { 'Failed', 'WinRM does not trust the destination.' }
            '^(ComputerNotFound|0x2AF9|0x2EE7|0x803381B9)$' { $connectionStatus, 'Computer name could not be resolved.' }
            '^(WinRMOperationTimeout|0x5B4|0x274C|0x2EE2|0x80338126)$' {
                $connectionStatus, 'WinRM request timed out.'
            }
            '^(TimeoutException|OperationTimeout)$' {
                if ($Probe -or $isTransportError -or $errorId -eq 'WsManError') {
                    $connectionStatus, 'WinRM request timed out.'
                }
            }
            '^(CannotConnect|NetworkPathNotFound|0x35|0x274D|0x2EFD|0x80338012)$' { $connectionStatus, 'WinRM connection failed.' }
            '^(CannotConnectWinRMService|0x80338112)$' { 'Failed', 'WinRM service unavailable.' }
        }
        if ($diagnosis) {
            $row.Status, $row.Detail = $diagnosis
            return $row
        }
    }
    if ($isTransportError) {
        $row.Status = $connectionStatus
        $row.Detail = 'WinRM connection failed.'
    }
    return $row
}

function Write-LabPcSummary {
    param(
        [string[]]$ComputerName,
        [object[]]$Result,
        [scriptblock]$ReceiveResult = { $Result },
        [switch]$ShowProgress
    )

    $colors = @{ OK = 'DarkGreen'; Unchanged = 'Yellow'; Warning = 'Yellow'; Skipped = 'Yellow'
        Failed = 'DarkRed'; 'No response' = 'DarkRed' 
    }
    $byPC = [ordered]@{}
    $replied = @{}
    foreach ($pc in $ComputerName) {
        $byPC[$pc] = [System.Collections.Generic.List[object]]::new()
    }
    $progressShown = $false
    try {
        & $ReceiveResult | ForEach-Object {
            $item = $_
            if ($null -eq $item) { return }
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                # Connection errors can occur before a client has returned any objects.
                $pc = @($item.OriginInfo.PSComputerName, $item.PSComputerName, $item.TargetObject.ComputerName,
                    $item.TargetObject, $item.CategoryInfo.TargetName) |
                Where-Object { $_ -is [string] -and $byPC.Contains($_) } | Select-Object -First 1
                if (-not $pc -and $ComputerName.Count -eq 1) { $pc = $ComputerName[0] }
                $row = Get-LabWinRMError -ErrorRecord $item -ComputerName $pc
            }
            else {
                $row = $item
                # PSComputerName identifies the requested endpoint, including aliases and FQDNs.
                $pc = if ($row.PSComputerName) { $row.PSComputerName } else { $row.ComputerName }
                if ($pc -and $row.Status -ne 'No response') { $replied[$pc] = $true }
            }
            if (-not $pc -or -not $byPC.Contains($pc)) {
                $pc = '[WinRM]'
                if (-not $byPC.Contains($pc)) { $byPC[$pc] = [System.Collections.Generic.List[object]]::new() }
            }
            elseif ($ShowProgress -and $byPC[$pc].Count -eq 0) {
                $progressShown = $true
                $null = Write-Terminal -Text '=' -ForegroundColor Yellow -ProgressLine
            }
            $byPC[$pc].Add($row)
        }
    }
    finally {
        if ($progressShown) { $null = Write-Terminal -ProgressLine }
    }

    foreach ($pc in $byPC.Keys) {
        if ($byPC[$pc].Count -eq 0) {
            Write-Terminal -Text $pc, 'No response' -ForegroundColor DarkYellow, $colors['No response']
        }
        foreach ($row in $byPC[$pc]) {
            $status = $row.Status
            if ($status -eq 'No response' -and $replied[$pc]) { $status = 'Failed' }
            $detail = $row.Detail
            $id = ([string]$row.ErrorId -split ',', 2)[0]
            if ($id -cmatch '^[A-Za-z0-9_.-]+$') { $detail = "$detail ($id)" }
            $statusColor = if ($status -and $colors.ContainsKey($status)) { $colors[$status] } else { 'DarkCyan' }
            Write-Terminal -Text $pc, $status, $detail -ForegroundColor DarkYellow, $statusColor, Gray
        }
    }
}

function Invoke-LabPcCommand {
    param([string[]]$ComputerName, [scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(), [switch]$ShowProgress)
    if (-not $ComputerName) { return }

    Write-LabPcSummary -ComputerName $ComputerName -ShowProgress:$ShowProgress -ReceiveResult {
        try {
            Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Continue 2>&1
        }
        catch {
            $_
        }
    }
}

function ConvertTo-LabSummaryItem {
    <#
    .SYNOPSIS
        [Private] Normalize Invoke-Command pipeline items into summary rows for Write-LabPcSummary.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [object]$InputObject
    )

    process {
        if ($null -eq $InputObject) { return }
        if ($InputObject -is [System.Management.Automation.ErrorRecord]) {
            return $InputObject
        }

        if ($InputObject.PSObject.Properties['Status'] -and
            $InputObject.PSObject.Properties['Detail'] -and
            -not [string]::IsNullOrWhiteSpace([string]$InputObject.Status)) {
            return $InputObject
        }

        if ($InputObject -is [string] -and [string]::IsNullOrWhiteSpace($InputObject)) { return }

        $pc = if ($InputObject.PSObject.Properties['PSComputerName'] -and $InputObject.PSComputerName) {
            $InputObject.PSComputerName
        }
        elseif ($InputObject.PSObject.Properties['ComputerName'] -and $InputObject.ComputerName) {
            $InputObject.ComputerName
        }
        else {
            $null
        }

        $excludedProps = @('PSComputerName', 'RunspaceId', 'PSShowComputerName')
        $displayProps = $null
        if ($InputObject.PSStandardMembers -and $InputObject.PSStandardMembers['DefaultDisplayPropertySet']) {
            $displayProps = @($InputObject.PSStandardMembers['DefaultDisplayPropertySet'].ReferencedPropertyNames |
                Where-Object { $_ -notin $excludedProps })
        }

        if ($InputObject -is [string] -or $InputObject.GetType().IsValueType) {
            $detail = ([string]$InputObject).Trim()
        }
        elseif ($displayProps -and $displayProps.Count -gt 0) {
            $detail = ($displayProps | ForEach-Object { "$($_)=$($InputObject.$_)" }) -join ', '
        }
        elseif (($InputObject.PSObject.TypeNames -contains 'System.Management.Automation.PSCustomObject') -or
            ($InputObject.PSObject.TypeNames -contains 'Deserialized.System.Management.Automation.PSCustomObject')) {
            $detail = ($InputObject.PSObject.Properties |
                Where-Object { $_.Name -notin $excludedProps } |
                ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', '
        }
        else {
            $detail = ([string]$InputObject).Trim()
        }

        $detail = ($detail -replace '\r?\n', ' ').Trim()

        [pscustomobject]@{
            PSComputerName = $pc
            Status         = 'OK'
            Detail         = $detail
        }
    }
}

function Invoke-LabSessionLogoff {
    # This code runs on the LabPC for both Disconnect-User and Remove-LabUser.
    param([string]$UserName)
    if (-not (Get-Command quser.exe -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{ Status = 'Warning'; Detail = 'Session lookup unavailable (quser is missing).' }
        return
    }

    $queryArgs = @()
    if ($UserName) { $queryArgs = @($UserName) }
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $lines = @(quser.exe @queryArgs 2>&1)
        $queryExit = $LASTEXITCODE
    }
    catch {
        [pscustomobject]@{ Status = 'Warning'; Detail = 'Session lookup failed.'; ErrorId = $_.FullyQualifiedErrorId }
        return
    }
    if ($queryExit -ne 0) {
        # quser can use exit 1 for both an empty query and an error.
        if ($queryExit -eq 1 -and $lines.Count -eq 1 -and [string]$lines[0] -match '^No user exists for ') {
            [pscustomobject]@{ Status = 'Unchanged'; Detail = 'No matching user sessions.' }
        }
        else {
            [pscustomobject]@{ Status = 'Warning'; Detail = "Session query returned no usable list (quser exit code $queryExit)." }
        }
        return
    }
    if ($lines.Count -le 1) {
        [pscustomobject]@{ Status = 'Unchanged'; Detail = 'No matching user sessions.' }
        return
    }

    # quser pads its columns. Locate the username boundary without relying on a translated label.
    $header = [regex]::Match([string]$lines[0], '^\s*\S.*?\s{2,}(?=\S)')
    if (-not $header.Success) {
        [pscustomobject]@{ Status = 'Failed'; Detail = 'Unrecognized quser columns. Logoff skipped.' }
        return
    }
    $reported = $false
    foreach ($line in $lines[1..($lines.Count - 1)]) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line.Length -le $header.Length -or
            $line.Substring($header.Length) -notmatch '^\s*(?:\S+\s+)?(?<id>[0-9]+)\s+\S+') {
            [pscustomobject]@{ Status = 'Warning'; Detail = 'Unrecognized session row. Logoff skipped.' }
            $reported = $true
            continue
        }

        $sessionId = $Matches.id
        $name = $line.Substring(0, $header.Length).Trim().TrimStart('>').TrimStart()
        if ($UserName -and $name -ne $UserName) { continue }
        $reported = $true
        try {
            logoff.exe $sessionId *> $null
            if ($LASTEXITCODE -eq 0) {
                [pscustomobject]@{ Status = 'OK'; Detail = "User '$name' logged off (session $sessionId)." }
            }
            else {
                [pscustomobject]@{ Status = 'Failed'; Detail = "Logoff failed for '$name' (session $sessionId, exit code $LASTEXITCODE)." }
            }
        }
        catch {
            [pscustomobject]@{ Status = 'Failed'; Detail = "Logoff failed for '$name' (session $sessionId)."; ErrorId = $_.FullyQualifiedErrorId }
        }
    }
    if (-not $reported) {
        [pscustomobject]@{ Status = 'Unchanged'; Detail = 'No matching user sessions.' }
    }
}

function Test-Lab {
    <#
    .SYNOPSIS
        [Private] Return whether a lab is selected and tell the operator if one is needed.
    #>
    param()
    if ($null -ne $script:selectedLab) { return $true }
    Write-Terminal -Text "Lab not found" -ForegroundColor DarkRed
    Write-Terminal -Text "Run New-Lab to create a lab" -ForegroundColor DarkYellow
    return $false
}

# ----------------
# Public functions
# ----------------

function Show-Lab {
    <#
    .SYNOPSIS
        List all available labs and highlight which one is the current lab

    .EXAMPLE
        Show-Lab        
    #>
    [CmdletBinding()]
    param()

    if (-not (Test-Lab)) { return }

    foreach ($i in 0..($script:config.Labs.Count - 1)) {
        if ($i -eq $script:config.SelectedLab) {
            Write-Terminal -Text "$($script:config.Labs[$i].Name)", "(current lab)" -ForegroundColor DarkCyan, Yellow
        }
        else {
            Write-Terminal -Text "$($script:config.Labs[$i].Name)" -ForegroundColor DarkCyan
        }
    }
}

function Show-LabPc {
    <#
    .SYNOPSIS
        List all available LabPCs

    .EXAMPLE
        Show-LabPcNames
    #>
    [CmdletBinding()]
    param ()

    if (-not (Test-Lab)) { return }

    Write-Terminal -Text "Lab name:", "$($script:selectedLab.Name)" -ForegroundColor DarkYellow, DarkCyan
    for ($i = 0; $i -lt $script:selectedLab.PcNames.Count; $i++) {
        if ([bool]$script:selectedLab.PcMacs[$i]) {
            Write-Terminal -Text "$($script:selectedLab.PcNames[$i])", $script:selectedLab.PcMacs[$i] -ForegroundColor DarkYellow, DarkGreen
        }
        else {
            Write-Terminal -Text "$($script:selectedLab.PcNames[$i])", "MAC address missing" -ForegroundColor DarkYellow, DarkRed
        }
    }
}

function Get-SelectedLab {
    <#
    .SYNOPSIS
        Return the currently selected lab configuration object, or $null if none is selected.

    .EXAMPLE
        Get-SelectedLab
    #>
    [CmdletBinding()]
    param()

    if ($null -eq $script:selectedLab) { return $null }

    [pscustomobject]@{
        Name    = $script:selectedLab.Name
        PcNames = @($script:selectedLab.PcNames)
        PcMacs  = @($script:selectedLab.PcMacs)
    }
}

function Select-Lab {
    <#
    .SYNOPSIS
        Select  the current lab
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Enter the lab index number")]
        [string]$LabName
    )

    if (-not (Test-Lab)) { return }

    # Find LabIndex for LabName
    $labIndex = -1
    foreach ($i in 0..($script:config.Labs.Count - 1)) {
        if ($script:config.Labs[$i].Name -eq $LabName) {
            $labIndex = $i
            break
        }
    }    

    # Check lab exists
    if (-not [bool]($Script:config.Labs | Where-Object { $_.Name -eq $LabName })) {
        Write-Terminal "Lab does not exist" -ForegroundColor DarkRed
    }
    else {
        # Update module vars (non-persistent memory)
        $script:config.SelectedLab = $labIndex
        $script:selectedLab = $script:config.Labs[$labIndex]

        # Update config JSON file (persistent memory)
        $script:config | ConvertTo-Json -Depth 3 | Set-Content -Path $configPath -Encoding UTF8

        Write-Terminal "Lab", "$($script:selectedLab.Name)", "selected" -ForegroundColor Yellow, DarkCyan, Yellow
    }
}

function New-Lab {
    <#
    .SYNOPSIS
        Create a new lab
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Enter lab name")]
        [string]$LabName,
        [Parameter(Mandatory = $true, HelpMessage = "Enter comma separated LabPc Names")]
        [string[]]$LabPcNames
    )

    # Check if lab already exists
    if ([bool]($script:config.Labs | Where-Object { $_.Name -eq $LabName })) {
        Write-Terminal "Lab already exists" -ForegroundColor DarkRed
    } 
    else {
        # Split up names to an array
        $pcNames = $LabPcNames -split ",\s*"

        # Remove empty values
        $pcNames = $pcNames | Where-Object { $_ -ne "" }

        # Force PS treating a single name as an array
        $pcNames = $pcNames -as [System.Array]    
        
        # Update module var (non-persistent memory)
        $script:config.Labs += @{
            Name    = $LabName
            PcNames = $pcNames
            PcMacs  = @()
        }

        if ($null -eq $script:selectedLab) {
            $script:selectedLab = $script:config.Labs[0]
        }

        
        # Update config JSON file (persistent memory)
        $script:config | ConvertTo-Json -Depth 3 | Set-Content -Path $configPath -Encoding UTF8

        Write-Terminal "Lab", "$LabName", "created" -ForegroundColor Yellow, DarkCyan, Yellow
    }
}

function Remove-Lab {
    <#
    .SYNOPSIS
        Remove a lab
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Enter lab name")]
        [string]$LabName
    )

    if (-not (Test-Lab)) { return }

    # Find LabIndex for LabName
    $labIndex = -1
    foreach ($i in 0..($script:config.Labs.Count - 1)) {
        if ($script:config.Labs[$i].Name -eq $LabName) {
            $labIndex = $i
            break
        }
    }

    # Current lab check
    if ($script:config.Labs[$script:config.SelectedLab].Name -eq $LabName) {
        Write-Terminal "Current lab cannot be removed" -ForegroundColor DarkRed
    }
    # Lab existence check
    elseif (-not [bool]($Script:config.Labs | Where-Object { $_.Name -eq $LabName })) {
        Write-Terminal "Lab does not exist" -ForegroundColor DarkRed
    }
    else {
        $script:config.Labs = $script:config.Labs | Where-Object { $_.Name -ne $LabName }
        Write-Terminal "$LabName", "removed" -ForegroundColor DarkCyan, DarkGreen

        # Force treating a single item as an array
        $Script:config.Labs = $Script:config.Labs -as [System.Array]

        # Check SelectedLab index correction
        if ($script:config.SelectedLab -gt $labIndex) {
            $script:config.SelectedLab -= 1
        }

        # Update config JSON file (persistent memory)
        $script:config | ConvertTo-Json -Depth 3 | Set-Content -Path $configPath -Encoding UTF8           
    }   
}

function Get-LabMac {
    <#
    .SYNOPSIS
        Get Ethernet adapter MAC address for each LabPC

    .DESCRIPTION
        Refresh the stored MAC for each PC with one active Ethernet adapter.
        If discovery fails or is ambiguous, keep that PC's previous address.

    .NOTES
        MAC addresses are required for the Start-LabPc cmdlet to use
        Wake-on-LAN (WoL).        
    #>
    [CmdletBinding()]
    param ()

    if (-not (Test-Lab)) { return }
    $lab = $script:selectedLab
    $discovered = @{}
            Write-LabPcSummary -ComputerName $lab.PcNames -ShowProgress -ReceiveResult {
                foreach ($pcName in $lab.PcNames) {
                    $errorId = $null
                    try {
                        $adapters = @(Get-NetAdapter -Physical -CimSession $pcName -ErrorAction Stop |
                            Where-Object {
                                $_.Status -eq 'Up' -and ($_.PhysicalMediaType -like '*802.3*' -or $_.Name -like '*Ethernet*')
                            })

                            if ($adapters.Count -eq 0) {
                                $reason = 'No active Ethernet adapter.'
                            }
                            elseif ($adapters.Count -gt 1) {
                                $reason = 'Multiple active Ethernet adapters.'
                            }
                            elseif ($adapters[0].MacAddress -notmatch '^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$') {
                                $reason = 'The Ethernet adapter returned no usable MAC address.'
                            }
                            else {
                                $mac = $adapters[0].MacAddress
                                $discovered[$pcName] = $mac
                                [pscustomobject]@{ ComputerName = $pcName; Status = 'OK'; Detail = $mac }
                                continue
                            }
                        }
                            catch {
                                $reason = 'Ethernet query failed.'
                                $errorId = $_.FullyQualifiedErrorId
                            }
                            [pscustomobject]@{ ComputerName = $pcName; Status = 'Warning'; Detail = "$reason Keeping any saved MAC."; ErrorId = $errorId }
                        }
                    }

                    # Serialize only the merge and write. Another session may have discovered other PCs.
                    $pathBytes = [Text.Encoding]::UTF8.GetBytes($configPath.ToUpperInvariant())
                    $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($pathBytes))
                    $mutex = [Threading.Mutex]::new($false, "Global\WindowsLab.GetLabMac.$key")
                    $ownsMutex = $false
                    try {
                        try {
                            [void]$mutex.WaitOne()
                        }
                        catch [Threading.AbandonedMutexException] {
                            # WaitOne acquired the mutex after its previous owner exited.
                        }
                        $ownsMutex = $true
                        $latest = Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $storedLab = $latest.Labs | Where-Object { $_.Name -eq $lab.Name } | Select-Object -First 1
                        if ($null -eq $storedLab) { throw "Lab '$($lab.Name)' is no longer in the configuration." }

                        $names = [string[]]$storedLab.PcNames
                        $previous = @($storedLab.PcMacs)
                        $macs = [object[]]::new($names.Count)
                        $changed = $storedLab.PcMacs -isnot [array] -or $previous.Count -ne $names.Count
                        for ($i = 0; $i -lt $names.Count; $i++) {
                            if ($i -lt $previous.Count) { $macs[$i] = $previous[$i] }
                            $mac = $discovered[$names[$i]]
                            if ($mac -and $mac -ne $macs[$i]) {
                                $macs[$i] = $mac
                                $changed = $true
                            }
                        }
                        if ($changed) {
                            $storedLab.PcMacs = $macs
                            $tempPath = Join-Path (Split-Path -Parent $configPath) ([IO.Path]::GetRandomFileName())
                            try {
                                $latest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $tempPath -Encoding UTF8 -ErrorAction Stop
                                [IO.File]::Move($tempPath, $configPath, $true)
                            }
                            finally {
                                [IO.File]::Delete($tempPath)
                            }
                        }
                        # Keep this session on the lab it scanned, even if another session selected a different lab.
                        $script:config = $latest
                        $script:config.SelectedLab = [array]::IndexOf([array]$latest.Labs, $storedLab)
                        $script:selectedLab = $storedLab
                    }
                    finally {
                        if ($ownsMutex) { $mutex.ReleaseMutex() }
                        $mutex.Dispose()
                    }
                    if ($macs -contains $null) {
                        Write-Terminal 'Run Get-LabMac again after resolving the missing addresses.' -ForegroundColor DarkYellow
                    }
                }

                function Test-LabPcPrompt {
                    <#
    .SYNOPSIS
        Tests for each LabPC if the WinRM service is running.

    .DESCRIPTION
        Send a WS-Management identification request to each LabPC and report the result.

    .EXAMPLE
        Test-LabPcPrompt
    #>
                    [CmdletBinding()]
                    param ()

                    if (-not (Test-Lab)) { return }
                    Write-LabPcSummary -ComputerName $selectedLab.PcNames -ShowProgress -ReceiveResult {
                        foreach ($pc in $selectedLab.PcNames) {
                            try {
                                Test-WSMan -ComputerName $pc -ErrorAction Stop | Out-Null
                                [pscustomobject]@{ ComputerName = $pc; Status = 'OK'; Detail = 'WinRM responded.' }
                            }
                            catch {
                                Get-LabWinRMError -ErrorRecord $_ -ComputerName $pc -Probe
                            }
                        }
                    }
                }

                function Sync-LabPcDate {
                    <#
    .SYNOPSIS
        Sync Main Computer date with NTP time and then sync each LabPC date

        .EXAMPLE
        Sync-LabPcDate

    .NOTES
        The NtpTime module is required on Main Computer (https://www.powershellgallery.com/packages/NtpTime/1.1);
        Set-Date requires admin privilege to run;
    #>
                    [CmdletBinding()]
                    param ()

                    if (-not (Test-Lab)) { return }

                    # check if NtpTime module is installed
                    if ($null -eq (Get-Module -ListAvailable -Name NtpTime)) {
                        Write-Terminal -Text "`nNtpTime Module missing. Install the module with:" -ForegroundColor Yellow
                        Write-Terminal -Text "    Install-Module -Name NtpTime`n"
                        return
                    }

                    try {
                        # get datetime from default NTP server
                        $currentDate = (Get-NtpTime -MaxOffset 60000 -ErrorAction Stop).NtpTime

                        try {
                            Set-Date -Date $currentDate -ErrorAction Stop | Out-Null
                        }
                        catch {
                            $errEx = $_.Exception
                            $innerEx = $errEx.InnerException
                            $isPrivilegeError = ($errEx -is [System.ComponentModel.Win32Exception] -and $errEx.NativeErrorCode -in 5, 1314) -or
                                ($innerEx -is [System.ComponentModel.Win32Exception] -and $innerEx.NativeErrorCode -in 5, 1314) -or
                                ($errEx -is [UnauthorizedAccessException]) -or
                                ($_.CategoryInfo.Category -eq 'PermissionDenied')
                            if (-not $isPrivilegeError) { throw }

                            $pwshPath = (Get-Process -Id $PID).Path
                            $command = "Set-Date -Date ([datetime]::FromBinary($($currentDate.ToBinary()))) -ErrorAction Stop | Out-Null"
                            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
                            $proc = Start-Process -FilePath $pwshPath -Verb RunAs -Wait -PassThru -WindowStyle Hidden `
                                -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded -ErrorAction Stop
                            if ($null -eq $proc -or $proc.ExitCode -ne 0) {
                                throw [System.InvalidOperationException]::new("Elevated clock update exited with code $($proc.ExitCode).")
                            }
                        }
                        Write-Terminal -Text 'AdminPC', 'OK', "Clock synchronized with NTP ($currentDate)." -ForegroundColor DarkYellow, DarkGreen, Gray
                    }
                    catch {
                        $errEx = $_.Exception
                        $innerEx = $errEx.InnerException
                        $isUacCanceled = ($errEx -is [System.ComponentModel.Win32Exception] -and $errEx.NativeErrorCode -eq 1223) -or
                            ($innerEx -is [System.ComponentModel.Win32Exception] -and $innerEx.NativeErrorCode -eq 1223)
                        $detail = if ($isUacCanceled) {
                            'Clock synchronization canceled (UAC prompt declined).'
                        }
                        else {
                            'Clock synchronization failed.'
                        }
                        $row = [pscustomobject]@{ ComputerName = 'AdminPC'; Status = 'Failed'; Detail = $detail; ErrorId = $_.FullyQualifiedErrorId }
                        Write-LabPcSummary -ComputerName 'AdminPC' -Result $row
                        return
                    }
                    Invoke-LabPcCommand -ComputerName $selectedLab.PcNames -ArgumentList $currentDate -ShowProgress -ScriptBlock {
                        param($Date)
                        Set-Date -Date $Date -ErrorAction Stop | Out-Null
                        [pscustomobject]@{ Status = 'OK'; Detail = 'Clock synchronized.' }
                    }
                }

                function Start-LabPc {
                    <#
    .SYNOPSIS
        Turn on each computers if WoL setting is present and enabled in BIOS/UEFI

    .EXAMPLE
        Start-LabPc

    .NOTES
        https://www.pdq.com/blog/wake-on-lan-wol-magic-packet-powershell/
    #>
                    [CmdletBinding(SupportsShouldProcess)]
                    param ()

                    if (-not (Test-Lab)) { return }
                    Write-Terminal -Text "Remember, Start-LabPc works only if the LabPCs support WoL (Wake-on-LAN)." -ForegroundColor DarkYellow

                    # Send Magic Packet over LAN
                    $pcNames = [string[]]$selectedLab.PcNames
                    $macs = @($selectedLab.PcMacs)
                    $rows = @(for ($i = 0; $i -lt $pcNames.Count; $i++) {
                            $PcName = $pcNames[$i]
                            $Mac = $macs[$i]
                            if (-not $Mac) {
                                [pscustomobject]@{ ComputerName = $PcName; Status = 'Warning'; Detail = 'MAC address missing. Run Get-LabMac.' }
                                continue
                            }
                            if (-not $PSCmdlet.ShouldProcess($PcName, "Send Wake-on-LAN packet to $Mac")) { continue }
                            try {
                                $MacByteArray = $Mac -split "[:-]" | ForEach-Object { [Byte] "0x$_" }
                                [Byte[]] $MagicPacket = (, 0xFF * 6) + ($MacByteArray * 16)
                                $UdpClient = New-Object System.Net.Sockets.UdpClient
                                try {
                                    $UdpClient.Connect(([System.Net.IPAddress]::Broadcast), 7)
                                    $UdpClient.Send($MagicPacket, $MagicPacket.Length) | Out-Null
                                }
                                finally { $UdpClient.Close() }
                                [pscustomobject]@{ ComputerName = $PcName; Status = 'OK'; Detail = 'Wake-on-LAN packet sent.' }
                            }
                            catch {
                                [pscustomobject]@{ ComputerName = $PcName; Status = 'Failed'; Detail = 'Wake-on-LAN send failed.'; ErrorId = $_.FullyQualifiedErrorId }
                            }
                        })
                    Write-LabPcSummary -ComputerName $rows.ComputerName -Result $rows
                }

                function Stop-LabPc {
                    <#
    .SYNOPSIS
        Force an immediate shut down of each computer

        Stop-LabPc
    #>
                    [CmdletBinding(SupportsShouldProcess)]
                    param()

                    if (-not (Test-Lab)) { return }
                    $targetPCs = @($selectedLab.PcNames | Where-Object { $PSCmdlet.ShouldProcess($_, 'Shut down computer') })
                    if ($targetPCs.Count -eq 0) { return }

                    Stop-Computer -ComputerName $targetPCs -Force -Confirm:$false
                }

                function Restart-LabPc {
                    <#
    .SYNOPSIS
        Force an immediate restart of each computer and wait for them to come back online

        Restart-LabPc
    #>
                    [CmdletBinding(SupportsShouldProcess)]
                    param()

                    if (-not (Test-Lab)) { return }
                    $targetPCs = @($selectedLab.PcNames | Where-Object { $PSCmdlet.ShouldProcess($_, 'Restart computer') })
                    if ($targetPCs.Count -eq 0) { return }

                    Restart-Computer -ComputerName $targetPCs -Force -Wait -Confirm:$false
                }

                function Disconnect-User {
                    <#
    .SYNOPSIS
        Disconnect any connected user from each LabPC

    .EXAMPLE
        Disconnect-User

    .NOTES
        Requires quser.exe and logoff.exe on the LabPC.
    #>
                    [CmdletBinding()]
                    param()

                    if (-not (Test-Lab)) { return }
                    Invoke-LabPcCommand -ComputerName $selectedLab.PcNames -ScriptBlock ${function:Invoke-LabSessionLogoff} -ShowProgress
                }

                function New-LabUser {
                    <#
    .SYNOPSIS
        Create a Standard Lab user with a blank never-expiring password

    .EXAMPLE
        New-LabUser -UserName "Alunno"

    .NOTES
        I just want to clarify the usage of the New-LocalUser cmdlet's switch parameters
        -NoPassword and -UserMayNotChangePassword. According to Microsoft, the -NoPassword
        parameter indicates that the user account doesn't have a password. However, in my
        tests, the user was prompted to provide a password when signing in for the first time.
        This indicates that -NoPassword is different from a blank password. Consequently, using
        -NoPassword along with -UserMayNotChangePassword results in a deadlock.

        Windows Groups' description: https://ss64.com/nt/syntax-security_groups.html
    #>
                    [CmdletBinding(SupportsShouldProcess)]
                    param (
                        [Parameter(Mandatory = $True, HelpMessage = "Enter username for Lab User")]
                        [string]$UserName
                    )

                    if (-not (Test-Lab)) { return }
                    $targetPCs = @($selectedLab.PcNames | Where-Object { $PSCmdlet.ShouldProcess($_, "Create local user '$UserName'") })
                    if ($targetPCs.Count -eq 0) { return }

                        Invoke-LabPcCommand -ComputerName $targetPCs -ArgumentList $UserName -ShowProgress -ScriptBlock {
                            param($UserName)
                            try {
                                $options = @{
                                    Name                     = $UserName
                                    Password                 = [securestring]::new()
                                    PasswordNeverExpires     = $true
                                    UserMayNotChangePassword = $true
                                    AccountNeverExpires      = $true
                                }
                                New-LocalUser @options -ErrorAction Stop | Out-Null
                            }
                            catch {
                                if (($_.FullyQualifiedErrorId -split ',', 2)[0] -eq 'UserExists') {
                                    [pscustomobject]@{ Status = 'Unchanged'; Detail = "User '$UserName' already exists." }
                                }
                                else {
                                    [pscustomobject]@{ Status = 'Failed'; Detail = "Could not create user '$UserName'."; ErrorId = $_.FullyQualifiedErrorId }
                                }
                                return
                            }

                            try {
                                Add-LocalGroupMember -Group 'Users' -Member $UserName -ErrorAction Stop | Out-Null
                            }
                            catch {
                                if (($_.FullyQualifiedErrorId -split ',', 2)[0] -ne 'MemberExists') {
                                    [pscustomobject]@{ Status = 'Failed'; Detail = "User '$UserName' was created, but adding it to Users failed."; ErrorId = $_.FullyQualifiedErrorId }
                                    return
                                }
                            }
                            [pscustomobject]@{ Status = 'OK'; Detail = "User '$UserName' created." }
                        }
                    }

                    function Remove-LabUser {
                        <#
    .SYNOPSIS
        Remove specified Lab User, also remove registry entry and user profile folder if they exist

    .DESCRIPTION
        This cmdlet log out the lab user if he is logged in and completely remove it

    .EXAMPLE
        Remove-LabUser -Username "Alunno"

    .NOTES
        Inspiration: https://adamtheautomator.com/powershell-delete-user-profile/
    #>
                        [CmdletBinding(SupportsShouldProcess)]
                        param (
                            [Parameter(Mandatory = $True, HelpMessage = "Enter username for Lab User")]
                            [string]$UserName
                        )

                        if (-not (Test-Lab)) { return }
                        $targetPCs = @($selectedLab.PcNames | Where-Object { $PSCmdlet.ShouldProcess($_, "Remove local user '$UserName' and its profile") })
                        if ($targetPCs.Count -eq 0) { return }

                        $logoffDefinition = (${function:Invoke-LabSessionLogoff}).ToString()
                            Invoke-LabPcCommand -ComputerName $targetPCs -ArgumentList $UserName, $logoffDefinition -ShowProgress -ScriptBlock {
                                param($UserName, $LogoffDefinition)
                                ${function:Invoke-LabSessionLogoff} = $LogoffDefinition
                                $sessionResults = @(Invoke-LabSessionLogoff -UserName $UserName)
                                $logoffPrefix = if ($sessionResults.Status -contains 'OK') { 'Session logged off. ' } else { '' }

                                try {
                                    $localUser = Get-LocalUser -Name $UserName -ErrorAction Stop
                                    Remove-LocalUser -SID $localUser.SID.Value -ErrorAction Stop | Out-Null
                                }
                                catch {
                                    if (($_.FullyQualifiedErrorId -split ',', 2)[0] -eq 'UserNotFound') {
                                        [pscustomobject]@{ Status = 'Unchanged'; Detail = "${logoffPrefix}User '$UserName' does not exist." }
                                    }
                                    else {
                                        [pscustomobject]@{ Status = 'Failed'; Detail = "${logoffPrefix}Could not remove user '$UserName'."; ErrorId = $_.FullyQualifiedErrorId }
                                    }
                                    return
                                }

                                try {
                                    Get-CimInstance -Class Win32_UserProfile -ErrorAction Stop |
                                    Where-Object { $_.SID -eq $localUser.SID.Value } | Remove-CimInstance -ErrorAction Stop
                                    [pscustomobject]@{ Status = 'OK'; Detail = "${logoffPrefix}User '$UserName' removed." }
                                }
                                catch {
                                    [pscustomobject]@{ Status = 'Failed'; Detail = "${logoffPrefix}User '$UserName' was removed, but profile cleanup failed."; ErrorId = $_.FullyQualifiedErrorId }
                                }
                            }
                        }

                        function Set-LabUser {
                            <#
    .SYNOPSIS
        Set password and account type for the LabUser specified

    .EXAMPLE
        Set-LabUser -UserName "Alunno" -AccountType StandardUser
        Set-LabUser -UserName "Alunno" -SetPassword
        Set-LabUser -UserName "Alunno" -SetPassword -AccountType Administrator

    .NOTES
        LabUser Administrators can't change the password like standard users

        Windows Groups description: https://ss64.com/nt/syntax-security_groups.html
    #>
                            [CmdletBinding(SupportsShouldProcess)]
                            param (
                                [Parameter(Mandatory = $True, HelpMessage = "Enter the username for Lab User")]
                                [string]$UserName,
                                [switch]$SetPassword,
                                [validateSet('StandardUser', 'Administrator')]
                                [string]$AccountType
                            )

                            if (-not (Test-Lab)) { return }
                            $changes = @(
                                if ($SetPassword) { 'change password' }
                                if ($AccountType) { "set account type to $AccountType" }
                            )
                            if ($changes.Count -eq 0) { return }

                            $action = "Update local user '$UserName' ($($changes -join ', '))"
                            $targetPCs = @($selectedLab.PcNames | Where-Object { $PSCmdlet.ShouldProcess($_, $action) })
                            if ($targetPCs.Count -eq 0) { return }

                            $password = $null
                            if ($SetPassword) {
                                $password = Read-Host -Prompt 'Enter the new password' -AsSecureString
                            }
                                Invoke-LabPcCommand -ComputerName $targetPCs -ArgumentList $UserName, $password, $AccountType -ShowProgress -ScriptBlock {
                                    param($UserName, [securestring]$Password, $AccountType)
                                    if ($null -ne $Password) {
                                        try {
                                            Set-LocalUser -Name $UserName -Password $Password -PasswordNeverExpires $true -UserMayChangePassword $false -ErrorAction Stop | Out-Null
                                            [pscustomobject]@{ Status = 'OK'; Detail = "Password changed for '$UserName'." }
                                        }
                                        catch {
                                            [pscustomobject]@{ Status = 'Failed'; Detail = "Password change failed for '$UserName'."; ErrorId = $_.FullyQualifiedErrorId }
                                            if ($AccountType) {
                                                [pscustomobject]@{ Status = 'Skipped'; Detail = "Role change to $AccountType for '$UserName' skipped after password failure." }
                                            }
                                            return
                                        }
                                    }
                                    if (-not $AccountType) { return }

                                    try {
                                        if ($AccountType -eq 'Administrator') {
                                            Add-LocalGroupMember -Group 'Administrators' -Member $UserName -ErrorAction Stop | Out-Null
                                        }
                                        else {
                                            Remove-LocalGroupMember -Group 'Administrators' -Member $UserName -ErrorAction Stop | Out-Null
                                        }
                                        [pscustomobject]@{ Status = 'OK'; Detail = "Account type set to $AccountType for '$UserName'." }
                                    }
                                    catch {
                                        $id = ($_.FullyQualifiedErrorId -split ',', 2)[0]
                                        if ($AccountType -eq 'Administrator' -and $id -eq 'MemberExists') {
                                            [pscustomobject]@{ Status = 'Unchanged'; Detail = "User '$UserName' is already an administrator." }
                                        }
                                        elseif ($AccountType -eq 'StandardUser' -and $id -eq 'MemberNotFound') {
                                            [pscustomobject]@{ Status = 'Unchanged'; Detail = "User '$UserName' is not a member of Administrators." }
                                        }
                                        else {
                                            [pscustomobject]@{ Status = 'Failed'; Detail = "Account type change to $AccountType failed for '$UserName'."; ErrorId = $id }
                                        }
                                    }
                                }
                            }

function Initialize-LabShell {
    <#
    .SYNOPSIS
        Configure the current PowerShell host with the WindowsLab prompt and dynamic WinLab window title.

    .EXAMPLE
        Initialize-LabShell
    #>
    [CmdletBinding()]
    param()

    Show-Lab

    $promptBody = @'
$lab = if (Get-Command -Name 'Get-SelectedLab' -ErrorAction SilentlyContinue) {
    Get-SelectedLab
}
if ($lab) {
    $pcCount = @($lab.PcNames).Count
    $label = "$($lab.Name) ($pcCount PC)"
    $labelColor = "`e[33m"
    $title = "WinLab - $label"
}
else {
    $label = 'no lab selected'
    $labelColor = "`e[91m"
    $title = 'WinLab'
}
try {
    $Host.UI.RawUI.WindowTitle = $title
}
catch {}
$location = $ExecutionContext.SessionState.Path.CurrentLocation
"${labelColor}[${label}]`e[0m PS ${location}> "
'@

    Set-Item -Path 'Function:\global:prompt' -Value ([scriptblock]::Create($promptBody))
}

function Invoke-LabCommand {
    <#
    .SYNOPSIS
        Run a ScriptBlock or local .ps1 script on every PC in the selected lab.

    .EXAMPLE
        Invoke-LabCommand { hostname }

    .EXAMPLE
        lab { Get-Service wuauserv }

    .EXAMPLE
        lab -FilePath .\script.ps1 -ArgumentList 'value1'

    .EXAMPLE
        lab { hostname } -Summary
    #>
    [CmdletBinding(DefaultParameterSetName = 'ScriptBlock', SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ScriptBlock')]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory, ParameterSetName = 'FilePath')]
        [string]$FilePath,

        [object[]]$ArgumentList,

        [string[]]$ComputerName,

        [switch]$Summary
    )

    if (-not $ComputerName) {
        if (-not (Test-Lab)) { return }
        $ComputerName = @($script:selectedLab.PcNames)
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

    if ($Summary) {
        Write-LabPcSummary -ComputerName $targetPCs -ShowProgress -ReceiveResult {
            try {
                Invoke-Command @invokeParams -ErrorAction Continue 2>&1 | ConvertTo-LabSummaryItem
            }
            catch {
                $_
            }
        }
    }
    else {
        Invoke-Command @invokeParams
    }
}

Set-Alias -Name 'lab' -Value 'Invoke-LabCommand'
