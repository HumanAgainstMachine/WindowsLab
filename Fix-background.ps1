Invoke-Command -ComputerName "PCL01", "PCL02", "PCL03", "PCL04", "PCL05", "PCL06", "PCL07", "PCL08", "PCL09", "PCL10", "PCL11", "PCL12", "PCL13", "PCL14", "PCL15", "PCL16", "PCL17", "PCL18", "PCL19", "PCL20", "PCL21", "PCL22", "PCL23", "PCL24", "PCL25" -ScriptBlock {    
    <#
    .SYNOPSIS
        Purges the Windows ContentDeliveryManager cache.

    .DESCRIPTION
        Stops the background service, deletes the corrupted asset database, 
        and clears the local state cache to prevent Spotlight from re-asserting 
        itself via cached configuration.
    #>

    $packagePath = "$env:LOCALAPPDATA\Packages\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy"
    $assetsPath = "$packagePath\LocalState\Assets"
    $settingsPath = "$packagePath\LocalState\Settings.dat"

    # 1. Stop the Background Service
    Write-Host "Stopping service: ContentDeliveryManager..." -ForegroundColor Yellow
    Get-Process -Name "SystemSettings" -ErrorAction SilentlyContinue | Stop-Process -Force
    Get-Process -Name "backgroundTaskHost" -ErrorAction SilentlyContinue | Stop-Process -Force

    # 2. Remove Assets and Settings
    try {
        if (Test-Path $assetsPath) {
            Remove-Item -Path "$assetsPath\*" -Force -Recurse
            Write-Host "Assets cleared." -ForegroundColor Green
        }
        
        if (Test-Path $settingsPath) {
            Remove-Item -Path $settingsPath -Force
            Write-Host "Settings.dat cleared." -ForegroundColor Green
        }
    }
    catch {
        Write-Warning "Could not clear all files. Some may be in use."
    }

    # 3. Final instruction to the user
    Write-Host "`nProcess complete. Please perform a RESTART of your computer now." -ForegroundColor Cyan
    Write-Host "After restart, set your background to 'Picture' one last time." -ForegroundColor White
}