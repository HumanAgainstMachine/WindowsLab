Invoke-Command -ComputerName "PCL01", "PCL02", "PCL03", "PCL04", "PCL05", "PCL06", "PCL07", "PCL08", "PCL09", "PCL10", "PCL11", "PCL12", "PCL13", "PCL14", "PCL15", "PCL16", "PCL17", "PCL18", "PCL19", "PCL20", "PCL21", "PCL22", "PCL23", "PCL24", "PCL25" -ScriptBlock {
    # 1. Get the SID for the user "Alunno"
    try {
        $UserAccount = New-Object System.Security.Principal.NTAccount("Alunno")
        $UserSID = $UserAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value
        Write-Host "Found SID for Alunno: $UserSID" -ForegroundColor Cyan
    } catch {
        Write-Error "Could not find user 'Alunno'. Is the name spelled correctly?"
        return
    }

    # 2. Check if the user's registry hive is actually loaded (logged in)
    $RegistryPathDesktop = "Registry::HKEY_USERS\$UserSID\Control Panel\Desktop"
    $RegistryPathColors  = "Registry::HKEY_USERS\$UserSID\Control Panel\Colors"

    if (Test-Path $RegistryPathDesktop) {
        # 3. Apply the background changes
        Write-Host "Applying classic blue background to Alunno's session..." -ForegroundColor Yellow
        
        # Remove wallpaper
        Set-ItemProperty -Path $RegistryPathDesktop -Name Wallpaper -Value ""
        
        # Set background color to Navy Blue (0 0 128)
        Set-ItemProperty -Path $RegistryPathColors -Name Background -Value "0 0 128"

        # 4. Force a refresh of the desktop parameters
        # Note: This affects the environment of the user running the script, 
        # but the Registry change will take effect for Alunno immediately or upon their next interaction.
        RUNDLL32.EXE user32.dll,UpdatePerUserSystemParameters
        
        Write-Host "Success! Alunno's background has been updated." -ForegroundColor Green
    } else {
        Write-Warning "User 'Alunno' is not currently logged in (Hive not found in HKEY_USERS)."
    }
}
