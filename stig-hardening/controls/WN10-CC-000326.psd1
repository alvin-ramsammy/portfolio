@{
    Id        = 'WN10-CC-000326'
    Title     = 'PowerShell script block logging must be enabled on Windows 10.'
    Rationale = 'Script block logging records deobfuscated PowerShell to event 4104, the primary source for investigating fileless and living-off-the-land activity.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Type = 'DWord'; Value = 1 }
    )
}
