@{
    Id        = 'WN10-CC-000370'
    Title     = 'The convenience PIN for Windows 10 must be disabled.'
    Rationale = 'A domain convenience PIN is a short shared secret that bypasses the protections of Windows Hello for Business.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'AllowDomainPINLogon'; Type = 'DWord'; Value = 0 }
    )
}
