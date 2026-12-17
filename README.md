# WindowsLab PowerShell Module

WindowsLab lets a **LabAdmin** manage Windows 10 and 11 computers on the same LAN from one **AdminPC**. A **LabPC** is a computer in the selected lab. A **LabUser** is a local account, such as `Student`, that the administrator manages across those PCs.

## Prepare the lab

On each LabPC, set the lab network profile to **Private** and enable PowerShell remoting from an elevated Windows PowerShell session. Use computer names that the AdminPC can resolve.

```powershell
Enable-PSRemoting
```

For the workgroup setup used in this project, create a local administrator account on each PC with the same username and password. Sign in on the AdminPC with that account. Add the LabPC names to the AdminPC's trusted hosts from an elevated Windows PowerShell session, using your lab's names in the command below.

```powershell
Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'PC01,PC02,PC03' -Concatenate
```

The optional setup script uses WinGet to install PowerShell 7, sets network profiles to Private and enables remoting when it finds a single private connection. Run it on each PC from the repository root in an elevated Windows PowerShell session. [GettingLabReady.ps1](GettingLabReady.ps1)

```powershell
.\GettingLabReady.ps1
```

## Load the module on the AdminPC

Open **PowerShell 7.1 or later**. Administrator privileges on the AdminPC are only required for the initial setup (`GettingLabReady.ps1` / `TrustedHosts`); `Sync-LabPcDate` automatically prompts for elevation if needed to update the AdminPC's local clock. To use the version in this repository, run these commands from its root directory. The module manifest requires `NtpTime` 1.1 or later.

```powershell
Install-Module -Name NtpTime -MinimumVersion 1.1 -Scope CurrentUser
Import-Module .\WindowsLab\WindowsLab.psd1
Get-Command -Module WindowsLab
```

To install the release published on PowerShell Gallery, use `Install-Module -Name WindowsLab -Scope CurrentUser`. [WindowsLab on PowerShell Gallery](https://www.powershellgallery.com/packages/WindowsLab)

## Create and select a lab

```powershell
New-Lab -LabName 'Language Lab' -LabPcNames 'PC01','PC02','PC03'
Select-Lab -LabName 'Language Lab'
Show-LabPc
Test-LabPcPrompt
```

`New-Lab` selects the first lab automatically. Use `Select-Lab` to switch between labs. The AdminPC stores the inventory, MAC addresses and selection for the current Windows user in `%APPDATA%\WindowsLab\new_config.json`.

## Available commands

| Command | What it does |
| --- | --- |
| `New-Lab` | Creates a named lab with an ordered list of computer names. |
| `Show-Lab` | Lists the labs and marks the selected one. |
| `Select-Lab` | Selects a lab by name. |
| `Show-LabPc` | Lists the selected lab's computers and saved MAC addresses. |
| `Remove-Lab` | Removes a lab from the inventory. Select another lab first if the one to remove is active. |
| `Test-LabPcPrompt` | Checks whether each LabPC answers a WinRM identification request. |
| `Get-LabMac` | Saves the MAC address when it finds one active Ethernet adapter. Keeps the previous address if discovery fails or is ambiguous. |
| `Start-LabPc` | Sends a Wake-on-LAN packet for each PC with a saved MAC address. Enable wired Wake-on-LAN on the LabPCs and run `Get-LabMac` while they are online. |
| `Stop-LabPc` | Forces an immediate shutdown on each LabPC (`Stop-Computer -Force`). |
| `Restart-LabPc` | Forces an immediate restart on each LabPC and waits for them to come back online (`Restart-Computer -Force -Wait`). |
| `Sync-LabPcDate` | Sets the AdminPC clock from NTP (prompting for elevation if needed), then sends that time to the LabPCs. |
| `Disconnect-User` | Logs off the user sessions found on each LabPC. |
| `New-LabUser` | Creates a local standard account with a blank, non-expiring password. |
| `Set-LabUser` | Changes a LabUser's password, account type (`StandardUser` or `Administrator`), or both. |
| `Remove-LabUser` | Logs off the named user's sessions, removes the local account, then removes its Windows profile if present. |
| `Get-SelectedLab` | Returns the active lab object (`Name`, `PcNames`, `PcMacs`), or `$null` when no lab is selected. |
| `Initialize-LabShell` | Displays labs with `Show-Lab` and configures the `WinLab` dynamic prompt and tab title. |
| `Invoke-LabCommand` | Runs a script block or local `.ps1` script across the selected lab's PCs (alias `lab`). Use `-Summary` for ordered per-PC output. |

To preview an account change, use `-WhatIf`. When you run the change, the AdminPC prompts once for the new password.

```powershell
Set-LabUser -UserName Student -SetPassword -AccountType StandardUser -WhatIf
```

## Read the results

In an interactive terminal that supports in-place updates, the AdminPC shows one yellow `=` per LabPC on the same line. `Sync-LabPcDate`, `Disconnect-User`, `New-LabUser`, `Remove-LabUser` and `Set-LabUser` add the marker when the first result for a PC arrives. `Test-LabPcPrompt` and `Get-LabMac` add it as each LabPC check finishes, including timeouts and failures. The line clears before the ordered summary appears.

The AdminPC groups replies in the order shown by `Show-LabPc`. Each line gives the computer name, status and detail. When a command has multiple steps, such as changing a password and a role, each step can have its own result.

```text
PC01 OK WinRM responded.
PC02 Failed Access denied. (0x80070005)
PC03 No response WinRM connection failed. (0x80338012)
```

`No response` means the AdminPC received no result from that LabPC. When Windows supplies a cause, the summary includes it and, when available, the diagnostic code. `Wake-on-LAN packet sent.` describes the action that `Start-LabPc` could confirm.

`Remove-LabUser` reports one removal result per LabPC. If it logs off a session, the same line mentions the logoff before the account result.

`Stop-LabPc` and `Restart-LabPc` run `Stop-Computer -Force` and `Restart-Computer -Force -Wait` directly, leaving PowerShell's native output and errors untouched instead of printing the summary table.

## Windows Terminal profile (WinLab)

You can add a dedicated **WinLab** profile in Windows Terminal (`Ctrl+,` -> **Open JSON file**) that imports the installed module and starts `Initialize-LabShell`:

```json
{
    "name": "WinLab",
    "commandline": "pwsh.exe -NoLogo -NoExit -NoProfile -Command \"Import-Module WindowsLab; Initialize-LabShell\"",
    "startingDirectory": "%USERPROFILE%",
    "elevate": false
}
```

The tab title (`WinLab - <Lab> (<N> PC)`) and prompt (`[<Lab> (<N> PC)] PS <path>> `) update automatically whenever you switch labs with `Select-Lab`. Use `Invoke-LabCommand` (alias `lab`) to run ad-hoc commands or local `.ps1` scripts across the selected lab:

```powershell
lab { hostname }
lab -FilePath .\script.ps1
lab { hostname } -Summary
```

When developing locally from the repository, reload the local module manually in the same tab:

```powershell
Remove-Module WindowsLab
Import-Module .\WindowsLab\WindowsLab.psd1
```

## Usage note

I developed and actively use this module to manage computer labs at the school where I work as an IT assistant.
