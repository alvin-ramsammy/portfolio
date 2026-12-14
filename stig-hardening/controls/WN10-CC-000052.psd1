@{
    Id        = 'WN10-CC-000052'
    Title     = 'Windows 10 must be configured to prioritize ECC curves with longer key lengths first.'
    Rationale = 'Offering NIST P-384 ahead of P-256 makes TLS negotiation settle on the stronger curve whenever the peer supports it.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'; Name = 'EccCurves'; Type = 'MultiString'; Value = @('NistP384', 'NistP256') }
    )
}
