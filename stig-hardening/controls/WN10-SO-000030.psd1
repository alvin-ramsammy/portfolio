@{
    Id        = 'WN10-SO-000030'
    Title     = 'Audit policy using subcategories must be enabled.'
    Rationale = 'Forcing advanced audit subcategories keeps legacy category settings from overriding the granular audit policy that detections depend on.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'SCENoCategoryGrouping'; Type = 'DWord'; Value = 1 }
    )
}
