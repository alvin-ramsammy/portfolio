# STIG Hardening Toolkit

![CI](https://github.com/alvin-ramsammy/portfolio/actions/workflows/stig-hardening.yml/badge.svg)

This is a PowerShell module I built to audit, fix and roll back DISA Windows 10 STIG controls.

## Why I built it this way

My first version was one script per control, and most of each script was the same registry code copied over and over. There was no way to check a machine without changing it, and no way to undo a change if it broke something.

So I split what a control needs from how it gets applied. Each control is a short `.psd1` file in [`controls/`](controls), and the module checks every file when it loads. By default it only reads the machine and reports what's out of line. When it does make a change, it reads the value back to confirm it, and it saves the old value to a JSON file so the whole run can be undone with `-RestoreFrom`. You can also preview everything with `-WhatIf` before anything is touched.

## Controls

| STIG ID | Requirement | Setting |
|---|---|---|
| WN10-00-000031 | BitLocker PIN for pre-boot authentication | `FVE\UseAdvancedStartup`, `UseTPMPIN`, `UseTPMKeyPIN` = 1 |
| WN10-00-000175 | Secondary Logon service disabled | `seclogon` startup type `Disabled` |
| WN10-CC-000005 | No camera access from the lock screen | `Personalization\NoLockScreenCamera` = 1 |
| WN10-CC-000052 | Prefer longer ECC curves | `SSL\00010002\EccCurves` = `NistP384`, `NistP256` |
| WN10-CC-000205 | Telemetry not set to Full | `DataCollection\AllowTelemetry` = 0 or 1 |
| WN10-CC-000295 | No RSS feed attachment downloads | `Internet Explorer\Feeds\DisableEnclosureDownload` = 1 |
| WN10-CC-000326 | PowerShell script block logging | `PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` = 1 |
| WN10-CC-000370 | Convenience PIN disabled | `System\AllowDomainPINLogon` = 0 |
| WN10-SO-000030 | Force audit policy subcategories | `Lsa\SCENoCategoryGrouping` = 1 |

## How to use it

```powershell
.\Invoke-StigHardening.ps1
.\Invoke-StigHardening.ps1 -ReportPath .\reports\audit.csv
.\Invoke-StigHardening.ps1 -Mode Remediate -WhatIf
.\Invoke-StigHardening.ps1 -Mode Remediate -Id WN10-CC-000326, WN10-CC-000005
.\Invoke-StigHardening.ps1 -RestoreFrom .\stig-backup-20251024-101500.json
```

The first line runs an audit, the second saves it as a report, the third previews a fix, the fourth fixes two specific controls and the last one undoes a previous run. Fixing and restoring need an admin PowerShell window. The script exits with `0` when everything is compliant and `1` when it isn't, so it can be used in a pipeline.

```text
Control          Status        Expected               Actual                 Target
-------          ------        --------               ------                 ------
WN10-00-000175   Remediated    Disabled               Disabled               Service:seclogon
WN10-CC-000205   Compliant     one of 0, 1            1                      HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry
WN10-CC-000326   Remediated    1                      1                      HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging
```

You can also use the module on its own.

```powershell
Import-Module .\StigHardening\StigHardening.psd1
Get-StigControl -Path .\controls | Test-StigControl | Where-Object Status -ne 'Compliant'
```

## Adding a control

Make a new file called `controls/<STIG-ID>.psd1`, the file name has to match the `Id` inside it.

```powershell
@{
    Id        = 'WN10-CC-000000'
    Title     = 'Requirement text from the STIG.'
    Rationale = 'Why the setting matters.'
    Type      = 'Registry'
    Settings  = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\...'; Name = 'ValueName'; Type = 'DWord'; Value = 1 }
    )
}
```

Registry settings can be `DWord`, `QWord`, `String`, `ExpandString` or `MultiString`, and you can add an `AllowedValues` list when the STIG accepts more than one value. Service settings only need a `Name` and a `StartupType`.

## Tests

```powershell
Invoke-Pester ./tests -Output Detailed
```

The tests swap the registry and services for fake in-memory versions, so they run on any OS. They cover the control file checks, the compliance logic, fixes, `-WhatIf`, failed writes and restoring from a backup. GitHub Actions also runs PSScriptAnalyzer and a real audit on a Windows machine.

## Folder layout

```text
stig-hardening/
├── Invoke-StigHardening.ps1        runs audits, fixes, restores and reports
├── StigHardening/                  the module that loads, checks and applies controls
├── controls/                       one data file per STIG control
├── tests/                          Pester tests
└── PSScriptAnalyzerSettings.psd1
`
