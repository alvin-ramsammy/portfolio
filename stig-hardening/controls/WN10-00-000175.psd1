@{
    Id        = 'WN10-00-000175'
    Title     = 'The Secondary Logon service must be disabled on Windows 10.'
    Rationale = 'Secondary Logon (RunAs) lets a standard session launch processes with other credentials, which widens the exposure of privileged accounts.'
    Type      = 'Service'
    Settings  = @(
        @{ Name = 'seclogon'; StartupType = 'Disabled' }
    )
}
