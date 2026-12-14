@{
    Id        = 'WN10-00-000031'
    Title     = 'Windows 10 systems must use a BitLocker PIN for pre-boot authentication.'
    Rationale = 'A pre-boot PIN stops an attacker with physical access from booting a stolen device straight to the Windows logon screen with the volume already unlocked.'
    Type      = 'Registry'
    Notes     = 'The policy only allows a PIN to be set. BitLocker must then be enabled or re-keyed with manage-bde -protectors -add C: -TPMAndPIN.'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'UseAdvancedStartup'; Type = 'DWord'; Value = 1 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'UseTPMPIN'; Type = 'DWord'; Value = 1 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'UseTPMKeyPIN'; Type = 'DWord'; Value = 1 }
    )
}
