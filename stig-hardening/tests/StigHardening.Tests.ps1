BeforeDiscovery {
    $controlPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'controls'
    $script:ControlFiles = @(Get-ChildItem -LiteralPath $controlPath -Filter '*.psd1' | ForEach-Object {
            @{ Name = $_.BaseName; Definition = Import-PowerShellDataFile -LiteralPath $_.FullName }
        })
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:ControlPath = Join-Path $script:Root 'controls'
    Import-Module (Join-Path $script:Root 'StigHardening/StigHardening.psd1') -Force

    function script:Write-ControlFile {
        param([string]$Directory, [string]$Name, [string]$Body)
        $path = Join-Path $Directory "$Name.psd1"
        Set-Content -LiteralPath $path -Value $Body
        $path
    }
}

Describe 'Control library' {
    BeforeAll {
        $script:Controls = @(Get-StigControl -Path $script:ControlPath)
        $script:Files = @(Get-ChildItem -LiteralPath $script:ControlPath -Filter '*.psd1')
    }

    It 'loads every control file' {
        $script:Controls.Count | Should -Be $script:Files.Count
        $script:Controls.Count | Should -BeGreaterThan 0
    }

    It 'gives <Name> a title and rationale' -ForEach $script:ControlFiles {
        $Definition.Title | Should -Not -BeNullOrEmpty
        $Definition.Rationale | Should -Not -BeNullOrEmpty
    }

    It 'filters by Id' {
        $result = @(Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-000326')
        $result.Count | Should -Be 1
        $result[0].Id | Should -Be 'WN10-CC-000326'
    }

    It 'rejects unknown Ids' {
        { Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-999999' } | Should -Throw '*Unknown control*'
    }

    It 'targets the ScriptBlockLogging subkey for WN10-CC-000326' {
        $setting = (Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-000326').Settings[0]
        $setting.Path | Should -BeLike '*\PowerShell\ScriptBlockLogging'
    }

    It 'configures WN10-CC-000052 as an ordered multi-string' {
        $setting = (Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-000052').Settings[0]
        $setting.Type | Should -Be 'MultiString'
        $setting.Value | Should -Be @('NistP384', 'NistP256')
    }
}

Describe 'Definition validation' {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory -Path $script:Dir | Out-Null
    }

    It 'rejects a file whose name does not match its Id' {
        Write-ControlFile -Directory $script:Dir -Name 'WN10-CC-000001' -Body "@{ Id = 'WN10-CC-000002'; Title = 't'; Type = 'Registry'; Settings = @(@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'DWord'; Value = 1 }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw '*must match*'
    }

    It 'rejects a malformed Id' {
        Write-ControlFile -Directory $script:Dir -Name 'BAD' -Body "@{ Id = 'BAD'; Title = 't'; Type = 'Registry'; Settings = @(@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'DWord'; Value = 1 }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw '*invalid Id*'
    }

    It 'rejects an unsupported registry type' {
        Write-ControlFile -Directory $script:Dir -Name 'WN10-CC-000001' -Body "@{ Id = 'WN10-CC-000001'; Title = 't'; Type = 'Registry'; Settings = @(@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'Binary'; Value = 1 }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw '*unsupported registry type*'
    }

    It 'rejects a registry setting without a value' {
        Write-ControlFile -Directory $script:Dir -Name 'WN10-CC-000001' -Body "@{ Id = 'WN10-CC-000001'; Title = 't'; Type = 'Registry'; Settings = @(@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'DWord' }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw "*without 'Value'*"
    }

    It 'rejects a desired value outside AllowedValues' {
        Write-ControlFile -Directory $script:Dir -Name 'WN10-CC-000001' -Body "@{ Id = 'WN10-CC-000001'; Title = 't'; Type = 'Registry'; Settings = @(@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'DWord'; Value = 3; AllowedValues = @(0, 1) }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw '*outside its own AllowedValues*'
    }

    It 'rejects an unsupported service startup type' {
        Write-ControlFile -Directory $script:Dir -Name 'WN10-00-000001' -Body "@{ Id = 'WN10-00-000001'; Title = 't'; Type = 'Service'; Settings = @(@{ Name = 's'; StartupType = 'Boot' }) }" | Out-Null
        { Get-StigControl -Path $script:Dir } | Should -Throw '*unsupported startup type*'
    }
}

Describe 'Registry controls' {
    BeforeAll {
        $script:Telemetry = Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-000205'
        $script:Ecc = Get-StigControl -Path $script:ControlPath -Id 'WN10-CC-000052'
        $script:BitLocker = Get-StigControl -Path $script:ControlPath -Id 'WN10-00-000031'
    }

    BeforeEach {
        $script:FakeRegistry = @{}

        Mock -ModuleName StigHardening Get-RegistryState {
            $key = "$Path\$Name"
            if ($script:FakeRegistry.ContainsKey($key)) {
                $entry = $script:FakeRegistry[$key]
                [pscustomobject]@{ Exists = $true; Type = $entry.Type; Value = $entry.Value }
            }
            else {
                [pscustomobject]@{ Exists = $false; Type = $null; Value = $null }
            }
        }
        Mock -ModuleName StigHardening Write-RegistryState {
            $script:FakeRegistry["$Path\$Name"] = @{ Type = $Type; Value = $Value }
        }
        Mock -ModuleName StigHardening Clear-RegistryState {
            $script:FakeRegistry.Remove("$Path\$Name")
        }
    }

    AfterAll {
        Remove-Variable -Name FakeRegistry -Scope Script -ErrorAction SilentlyContinue
    }

    It 'reports a missing value as NonCompliant' {
        $result = @($script:Telemetry | Test-StigControl)
        $result.Status | Should -Be 'NonCompliant'
        $result.Actual | Should -Be '<not set>'
    }

    It 'accepts any value in AllowedValues' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'] = @{ Type = 'DWord'; Value = 0 }
        (@($script:Telemetry | Test-StigControl)).Status | Should -Be 'Compliant'
    }

    It 'flags a disallowed value' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'] = @{ Type = 'DWord'; Value = 3 }
        (@($script:Telemetry | Test-StigControl)).Status | Should -Be 'NonCompliant'
    }

    It 'flags the right value stored with the wrong type' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'] = @{ Type = 'String'; Value = '1' }
        $result = @($script:Telemetry | Test-StigControl)
        $result.Status | Should -Be 'NonCompliant'
        $result.Actual | Should -Be '1 (String)'
    }

    It 'treats multi-string order as significant' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002\EccCurves'] = @{ Type = 'MultiString'; Value = [string[]]@('NistP256', 'NistP384') }
        (@($script:Ecc | Test-StigControl)).Status | Should -Be 'NonCompliant'
    }

    It 'reports one result per setting' {
        @($script:BitLocker | Test-StigControl).Count | Should -Be 3
    }

    It 'remediates, verifies and records the previous state' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'] = @{ Type = 'DWord'; Value = 3 }
        $result = @($script:Telemetry | Invoke-StigRemediation -Confirm:$false)

        $result.Status | Should -Be 'Remediated'
        $result.Previous.Exists | Should -BeTrue
        $result.Previous.Value | Should -Be 3
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'].Value | Should -Be 1
    }

    It 'leaves compliant settings untouched' {
        $script:FakeRegistry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'] = @{ Type = 'DWord'; Value = 0 }
        $result = @($script:Telemetry | Invoke-StigRemediation -Confirm:$false)

        $result.Status | Should -Be 'Compliant'
        Should -Invoke -ModuleName StigHardening Write-RegistryState -Times 0 -Exactly
    }

    It 'writes nothing under WhatIf' {
        $result = @($script:Telemetry | Invoke-StigRemediation -WhatIf)

        $result.Status | Should -Be 'NonCompliant'
        Should -Invoke -ModuleName StigHardening Write-RegistryState -Times 0 -Exactly
    }

    It 'reports Failed when the written value does not verify' {
        Mock -ModuleName StigHardening Write-RegistryState { }
        (@($script:Telemetry | Invoke-StigRemediation -Confirm:$false)).Status | Should -Be 'Failed'
    }

    It 'reports Failed when the write throws' {
        Mock -ModuleName StigHardening Write-RegistryState { throw 'Access denied' }
        $result = @($script:Telemetry | Invoke-StigRemediation -Confirm:$false)
        $result.Status | Should -Be 'Failed'
        $result.Message | Should -Be 'Access denied'
    }

    It 'restores an overwritten value from a JSON backup' {
        $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'
        $script:FakeRegistry[$key] = @{ Type = 'DWord'; Value = 3 }
        $backup = @($script:Telemetry | Invoke-StigRemediation -Confirm:$false) | ConvertTo-Json -Depth 5 | ConvertFrom-Json

        $restored = @($backup | Restore-StigBaseline -Confirm:$false)

        $restored.Status | Should -Be 'Restored'
        $script:FakeRegistry[$key].Value | Should -Be 3
    }

    It 'removes a value on restore when it did not exist before' {
        $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'
        $backup = @($script:Telemetry | Invoke-StigRemediation -Confirm:$false)
        $script:FakeRegistry.ContainsKey($key) | Should -BeTrue

        $restored = @($backup | Restore-StigBaseline -Confirm:$false)

        $restored.Status | Should -Be 'Restored'
        $script:FakeRegistry.ContainsKey($key) | Should -BeFalse
    }

    It 'restores multi-string values as an ordered array' {
        $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002\EccCurves'
        $script:FakeRegistry[$key] = @{ Type = 'MultiString'; Value = [string[]]@('curve25519', 'NistP256') }
        $backup = @($script:Ecc | Invoke-StigRemediation -Confirm:$false) | ConvertTo-Json -Depth 5 | ConvertFrom-Json

        @($backup | Restore-StigBaseline -Confirm:$false).Status | Should -Be 'Restored'
        $script:FakeRegistry[$key].Value | Should -Be @('curve25519', 'NistP256')
    }
}

Describe 'Service controls' {
    BeforeAll {
        $script:SecLogon = Get-StigControl -Path $script:ControlPath -Id 'WN10-00-000175'
    }

    BeforeEach {
        $script:FakeService = [pscustomobject]@{ Exists = $true; StartupType = 'Manual'; Status = 'Stopped' }

        Mock -ModuleName StigHardening Get-ServiceState { $script:FakeService }
        Mock -ModuleName StigHardening Write-ServiceState { $script:FakeService.StartupType = $StartupType }
    }

    AfterAll {
        Remove-Variable -Name FakeService -Scope Script -ErrorAction SilentlyContinue
    }

    It 'flags a service that is not disabled' {
        $result = @($script:SecLogon | Test-StigControl)
        $result.Status | Should -Be 'NonCompliant'
        $result.Target | Should -Be 'Service:seclogon'
    }

    It 'treats an absent service as compliant when it must be disabled' {
        $script:FakeService = [pscustomobject]@{ Exists = $false; StartupType = $null; Status = $null }
        $result = @($script:SecLogon | Test-StigControl)
        $result.Status | Should -Be 'Compliant'
        $result.Message | Should -Be 'Service is not installed.'
    }

    It 'disables the service and restores the original startup type' {
        $remediated = @($script:SecLogon | Invoke-StigRemediation -Confirm:$false)
        $remediated.Status | Should -Be 'Remediated'
        $script:FakeService.StartupType | Should -Be 'Disabled'

        @($remediated | Restore-StigBaseline -Confirm:$false).Status | Should -Be 'Restored'
        $script:FakeService.StartupType | Should -Be 'Manual'
    }
}
