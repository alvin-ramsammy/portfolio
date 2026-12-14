@{
    RootModule           = 'StigHardening.psm1'
    ModuleVersion        = '3.0.0'
    GUID                 = '6f1c2a5e-8d4b-4f0e-9a37-2b7d5c9e4a11'
    Author               = 'Alvin Ramsammy'
    Copyright            = '(c) 2025 Alvin Ramsammy. MIT License.'
    Description          = 'Audits, remediates and rolls back DISA Windows 10 STIG controls defined as data files.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('StigHardening.Format.ps1xml')
    FunctionsToExport    = @('Get-StigControl', 'Test-StigControl', 'Invoke-StigRemediation', 'Restore-StigBaseline')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('STIG', 'DISA', 'Windows10', 'Hardening', 'Compliance', 'Security')
            LicenseUri = 'https://github.com/alvin-ramsammy/portfolio/blob/main/LICENSE'
            ProjectUri = 'https://github.com/alvin-ramsammy/portfolio'
        }
    }
}
