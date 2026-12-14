@{
    Id        = 'WN10-CC-000295'
    Title     = 'Attachments must be prevented from being downloaded from RSS feeds.'
    Rationale = 'Feed enclosures are fetched in the background without user review, which makes them a delivery path for malicious files.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds'; Name = 'DisableEnclosureDownload'; Type = 'DWord'; Value = 1 }
    )
}
