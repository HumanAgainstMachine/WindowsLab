<#

#>
function Uninstall-InsperaApp {
<#
.SYNOPSIS
    Uninstalls Inspera software and its associated Safe Exam Browser dependencies.
.DESCRIPTION
    This script searches both the 32-bit and 64-bit system registry paths (and current user paths)
    to find the Uninstall string for Inspera applications and executes them silently.
.NOTES
    Author: PS Expert
    Requires: PowerShell 5.1 or higher
    Run as Administrator to ensure complete removal of machine-wide installations.
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [Switch]$IncludeDependencies
    )

    process {
        Write-Verbose "Starting search for Inspera applications..."
        
        # Define the target registry paths for installed software
        $RegPaths = @(
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
        )

        # Wildcard patterns to catch the app variations
        $AppPatterns = @("*Inspera*", "*Safe Exam Browser*")

        try {
            # Query the registry for matches
            $InstalledApps = Get-ItemProperty -Path $RegPaths -ErrorAction SilentlyContinue | 
                Where-Object { 
                    $displayName = $_.DisplayName
                    $null -ne $displayName -and ($AppPatterns | Where-Object { $displayName -like $_ })
                }

            if ($null -eq $InstalledApps) {
                Write-Output "No Inspera or Safe Exam Browser installations discovered on this system."
                return
            }

            foreach ($App in $InstalledApps) {
                # Skip Safe Exam Browser if the user didn't request dependency removal
                if ($App.DisplayName -like "*Safe Exam Browser*" -and -not $IncludeDependencies) {
                    Write-Warning "Found dependency: $($App.DisplayName). Use -IncludeDependencies to remove it."
                    continue
                }

                Write-Host "Found App: $($App.DisplayName) [Version: $($App.DisplayVersion)]" -ForegroundColor Cyan
                
                # Determine the quiet/silent uninstall string
                $UninstallString = ""
                if ($null -ne $App.QuietUninstallString) {
                    $UninstallString = $App.QuietUninstallString
                } elseif ($null -ne $App.UninstallString) {
                    # If an MsiExec string is found, force the silent parameters
                    if ($App.UninstallString -match "msiexec.exe") {
                        $UninstallString = $App.UninstallString -ireplace "/I", "/X"
                        $UninstallString = "$UninstallString /qn /norestart"
                    } else {
                        # Fallback to standard uninstall string if quiet isn't explicitly defined
                        $UninstallString = $App.UninstallString
                    }
                }

                if (-not [string]::IsNullOrEmpty($UninstallString)) {
                    Write-Host "Executing uninstallation command..." -ForegroundColor Yellow
                    
                    # Split arguments carefully to handle executable paths with spaces
                    if ($UninstallString -match '^"([^"]+)"\s*(.*)$' -or $UninstallString -match '^([^\s]+)\s*(.*)$') {
                        $ExePath = $Matches[1]
                        $Arguments = $Matches[2]

                        # Invoke the uninstaller process safely
                        $ProcessParams = @{
                            FilePath     = $ExePath
                            ArgumentList = $Arguments
                            Wait         = $true
                            NoNewWindow  = $true
                            ErrorAction  = "Stop"
                        }
                        Start-Process @ProcessParams
                        Write-Host "Successfully uninstalled $($App.DisplayName)." -ForegroundColor Green
                    }
                } else {
                    Write-Error "Could not resolve a valid uninstallation path for $($App.DisplayName)."
                }
            }
        }
        catch {
            Write-Error "An unexpected error occurred during the uninstallation sequence: $_"
        }
    }
}

$allPcs = "PCL01", "PCL02", "PCL03", "PCL04", "PCL05", "PCL06", "PCL07", "PCL08", "PCL09", "PCL10", "PCL11", "PCL12", "PCL13", "PCL14", "PCL15", "PCL16", "PCL17", "PCL18", "PCL19", "PCL20", "PCL21", "PCL22", "PCL23", "PCL24", "PCL25"

Invoke-Command -ComputerName $allPcs -ScriptBlock {
    ${function:Uninstall-InsperaApp} = ${using:function:Uninstall-InsperaApp}
    # Set-Location -Path "$env:USERPROFILE\Desktop"

    # . .\Inspera-Exam-Portal-1.16.12-127449474-default.exe /S /v/qn | Out-Null
    # $folder_test = Test-Path "C:\Program Files\Inspera Integrity Browser"
    # if ($folder_test -ne $true) {
    #     Write-Host $env:COMPUTERNAME, "Fail"
    # } else {
    #     Write-Host $env:COMPUTERNAME, "Success"   
    # }
    # Set-Location -Path ..    

    Uninstall-InsperaApp
}
