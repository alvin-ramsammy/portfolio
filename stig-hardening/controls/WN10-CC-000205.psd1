@{
    Id        = 'WN10-CC-000205'
    Title     = 'Windows Telemetry must not be configured to Full.'
    Rationale = 'Full diagnostic data can include document content and memory, so the level is held to Security or Basic.'
    Type      = 'Registry'
    Notes     = 'Enhanced (2) is acceptable only when V-220833 limits Enhanced data to what Windows Analytics needs; this control enforces the stricter 0 or 1.'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Type = 'DWord'; Value = 1; AllowedValues = @(0, 1) }
    )
}
