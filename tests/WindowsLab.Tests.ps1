Describe 'WindowsLab' {
    BeforeAll {
        $originalAppData = $env:APPDATA
        $env:APPDATA = $TestDrive
        $manifest = Join-Path $PSScriptRoot '../WindowsLab/WindowsLab.psd1'
        $configDirectory = New-Item -Path $TestDrive -Name WindowsLab -ItemType Directory
        $configFile = Join-Path $configDirectory.FullName 'new_config.json'

        function Write-TestLab ($names, $macs) {
            $lab = @{ Name = 'Test lab'; PcNames = $names; PcMacs = $macs }
            @{ SelectedLab = 0; Labs = @($lab) } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configFile
        }
    }

    AfterAll {
        Remove-Module WindowsLab -ErrorAction SilentlyContinue
        $env:APPDATA = $originalAppData
    }

    Context 'PC and account operations' {
        BeforeEach {
            Write-TestLab @('PC01', 'PC02') @('02-00-00-00-00-01', '02-00-00-00-00-02')
            Import-Module $manifest -Force
            Mock Invoke-Command -ModuleName WindowsLab {}
            Mock New-Object -ModuleName WindowsLab -ParameterFilter { $TypeName -eq 'System.Net.Sockets.UdpClient' } {
                throw 'Unexpected UDP client'
            }
            Mock Read-Host -ModuleName WindowsLab { [securestring]::new() }
        }

        It '<Command> -WhatIf skips remote execution, UDP and password prompts' -ForEach @(
            @{ Command = 'Start-LabPc';    Options = @{} }
            @{ Command = 'Stop-LabPc';     Options = @{} }
            @{ Command = 'Restart-LabPc';  Options = @{} }
            @{ Command = 'New-LabUser';    Options = @{ UserName = 'Alunno' } }
            @{ Command = 'Remove-LabUser'; Options = @{ UserName = 'Alunno' } }
            @{ Command = 'Set-LabUser';    Options = @{ UserName = 'Alunno'; SetPassword = $true; AccountType = 'Administrator' } }
        ) {
            & $Command @Options -WhatIf
            Should -Invoke Invoke-Command -ModuleName WindowsLab -Exactly -Times 0
            Should -Invoke New-Object -ModuleName WindowsLab -Exactly -Times 0 -ParameterFilter {
                $TypeName -eq 'System.Net.Sockets.UdpClient'
            }
            Should -Invoke Read-Host -ModuleName WindowsLab -Exactly -Times 0
        }

        It 'prompts once for a combined account update and dispatches both PCs together' {
            Set-LabUser -UserName Alunno -SetPassword -AccountType StandardUser -Confirm:$false
            Should -Invoke Read-Host -ModuleName WindowsLab -Exactly -Times 1 -ParameterFilter { $AsSecureString }
            Should -Invoke Invoke-Command -ModuleName WindowsLab -Exactly -Times 1 -ParameterFilter {
                ($ComputerName -join ',') -eq 'PC01,PC02'
            }
        }

        It 'accepts an account type change on its own' {
            Set-LabUser -UserName Alunno -AccountType Administrator -Confirm:$false
            Should -Invoke Read-Host -ModuleName WindowsLab -Exactly -Times 0
            Should -Invoke Invoke-Command -ModuleName WindowsLab -Exactly -Times 1
        }
    }

    Context 'MAC discovery' {
        BeforeEach {
            $names = @('Offline', 'NoEthernet', 'Ambiguous', 'Invalid', 'Replaced', 'Unknown', 'New')
            $saved = @(1..5 | ForEach-Object { '02-00-00-00-00-{0:D2}' -f $_ })
            Write-TestLab $names $saved
            Import-Module $manifest -Force
            InModuleScope WindowsLab {
                # Use the same string endpoint on every test host, without loading the Windows CIM cmdlet.
                function script:Get-NetAdapter {
                    [CmdletBinding()]
                    param([string]$CimSession, [switch]$Physical)
                    throw 'Adapter queries must be mocked in this test'
                }
            }
        }

        It 'merges valid discoveries by PC and persists one slot for every name' {
            Mock Get-NetAdapter -ModuleName WindowsLab {
                $adapter = [pscustomobject]@{ Status = 'Up'; Name = 'Ethernet'; MacAddress = '02-00-00-00-00-99' }
                switch ($CimSession) {
                    'Offline'    { throw 'PC unavailable' }
                    'NoEthernet' { $adapter.Status = 'Down'; $adapter }
                    'Ambiguous'  { $adapter; $adapter }
                    'Invalid'    { $adapter.MacAddress = $null; $adapter }
                    'Replaced'   { $adapter }
                    'Unknown'    { throw 'Unexpected CIM error' }
                    'New'        { $adapter.MacAddress = '02-00-00-00-00-07'; $adapter }
                }
            }
            Get-LabMac
            $actual = (Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json).Labs[0].PcMacs
            $actual.Count | Should -Be $names.Count
            ($actual[0..3] -join ',') | Should -Be ($saved[0..3] -join ',')
            $actual[4] | Should -Be '02-00-00-00-00-99'
            ($null -eq $actual[5]) | Should -BeTrue
            $actual[6] | Should -Be '02-00-00-00-00-07'

            Mock Get-NetAdapter -ModuleName WindowsLab { throw 'All PCs offline' }
            $before = Get-Content -LiteralPath $configFile -Raw
            Get-LabMac
            (Get-Content -LiteralPath $configFile -Raw) | Should -BeExactly $before
        }

        It 'stores one MAC as an array and preserves other labs' {
            New-Lab -LabName Single -LabPcNames PC01
            Select-Lab -LabName Single
            Mock Get-NetAdapter -ModuleName WindowsLab {
                [pscustomobject]@{ Status = 'Up'; Name = 'Ethernet'; MacAddress = '02-00-00-00-00-01' }
            }
            Get-LabMac
            $config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
            ($config.Labs[1].PcMacs -is [array]) | Should -BeTrue
            $config.Labs[1].PcMacs.Count | Should -Be 1
            $config.Labs[1].PcMacs[0] | Should -Be '02-00-00-00-00-01'
            ($config.Labs[0].PcMacs -join ',') | Should -Be ($saved -join ',')
        }

        It 'merges by name into the latest saved inventory without changing another session''s selection' {
            $other = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
            $other.Labs[0].PcNames = @('New', 'Replaced')
            $other.Labs[0].PcMacs = @('02-00-00-00-00-07', $null)
            $other.Labs += @{ Name = 'Other lab'; PcNames = @('OtherPC'); PcMacs = @() }
            $other.SelectedLab = 1
            $other | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configFile
            Mock Get-NetAdapter -ModuleName WindowsLab {
                if ($CimSession -ne 'Replaced') { throw 'PC unavailable' }
                [pscustomobject]@{ Status = 'Up'; Name = 'Ethernet'; MacAddress = '02-00-00-00-00-99' }
            }
            Get-LabMac
            $config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
            ($config.Labs[0].PcMacs -join ',') | Should -Be '02-00-00-00-00-07,02-00-00-00-00-99'
            $config.SelectedLab | Should -Be 1
            (& (Get-Module WindowsLab) { $script:selectedLab.Name }) | Should -Be 'Test lab'
            (& (Get-Module WindowsLab) { $script:config.SelectedLab }) | Should -Be 0
        }

        It 'retains both the file and the in-memory MACs if saving fails' {
            $before = Get-Content -LiteralPath $configFile -Raw
            Mock Get-NetAdapter -ModuleName WindowsLab {
                [pscustomobject]@{ Status = 'Up'; Name = 'Ethernet'; MacAddress = '02-00-00-00-00-99' }
            }
            Mock Set-Content -ModuleName WindowsLab { throw 'Simulated write failure' }
            { Get-LabMac } | Should -Throw '*Simulated write failure*'
            (Get-Content -LiteralPath $configFile -Raw) | Should -BeExactly $before
            $current = & (Get-Module WindowsLab) { $script:selectedLab.PcMacs }
            ($current -join ',') | Should -Be ($saved -join ',')
        }
    }
}
