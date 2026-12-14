@{
    Id        = 'WN10-CC-000005'
    Title     = 'Camera access from the lock screen must be disabled.'
    Rationale = 'An unauthenticated user at the lock screen should not be able to operate the device camera.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'; Name = 'NoLockScreenCamera'; Type = 'DWord'; Value = 1 }
    )
}
