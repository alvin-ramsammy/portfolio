#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')]
    [ValidateSet('Audit', 'Remediate')]
    [string]$Mode = 'Audit',

    [Parameter(ParameterSetName = 'Run')]
    [string[]]$Id,

    [Parameter(ParameterSetName = 'Run')]
    [string]$ReportPath,

    [Parameter(ParameterSetName = 'Run')]
    [string]$BackupPath,

    [Parameter(Mandatory, ParameterSetName = 'Restore')]
    [string]$RestoreFrom,

    [Parameter()]
    [string]$ControlPath = (Join-Path $PSScriptRoot 'controls')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'StigHardening/StigHardening.psd1') -Force

function Test-IsAdministrator {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        return $false
    }
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Export-StigReport {
    param(
        [Parameter(Mandatory)]
        [object[]]$Result,

        [Parameter(Mandatory)]
        [string]$Path
    )

    $directory = Split-Path -Parent $Path
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    $rows = $Result | Select-Object ControlId, Title, Target, Expected, Actual, Status, Message
    switch -Regex ([IO.Path]::GetExtension($Path)) {
        '^\.csv$' {
            $csv = @{ LiteralPath = $Path; Encoding = 'UTF8' }
            if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }
            $rows | Export-Csv @csv
        }
        '^\.json$' { ConvertTo-Json -InputObject @($rows) -Depth 4 | Set-Content -LiteralPath $Path -Encoding UTF8 }
        default { throw "Unsupported report format '$Path'. Use a .csv or .json path." }
    }
    Write-Verbose "Report written to $Path"
}

$needsAdmin = $PSCmdlet.ParameterSetName -eq 'Restore' -or $Mode -eq 'Remediate'
if ($needsAdmin -and -not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw 'Remediation and restore change HKLM and service configuration. Run this script from an elevated PowerShell session.'
}

if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    $backup = Get-Content -LiteralPath $RestoreFrom -Raw | ConvertFrom-Json
    $restored = @($backup | Restore-StigBaseline -WhatIf:$WhatIfPreference)
    $restored
    $failed = @($restored | Where-Object Status -eq 'Failed').Count
    Write-Information ("Restore complete: {0} restored, {1} skipped, {2} failed." -f
        @($restored | Where-Object Status -eq 'Restored').Count,
        @($restored | Where-Object Status -eq 'Skipped').Count,
        $failed) -InformationAction Continue
    exit ([int]($failed -gt 0))
}

$controls = @(Get-StigControl -Path $ControlPath -Id $Id)

if ($Mode -eq 'Audit') {
    $results = @($controls | Test-StigControl)
}
else {
    $results = @($controls | Invoke-StigRemediation -WhatIf:$WhatIfPreference)

    $changed = @($results | Where-Object { $null -ne $_.Previous })
    if ($changed.Count -gt 0) {
        if (-not $BackupPath) {
            $BackupPath = Join-Path (Get-Location) ("stig-backup-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
        }
        ConvertTo-Json -InputObject $changed -Depth 5 | Set-Content -LiteralPath $BackupPath -Encoding UTF8
        Write-Information "Previous values saved to $BackupPath. Roll back with: .\Invoke-StigHardening.ps1 -RestoreFrom '$BackupPath'" -InformationAction Continue
    }
}

$results

if ($ReportPath) {
    Export-StigReport -Result $results -Path $ReportPath
}

$counts = $results | Group-Object Status -NoElement | Sort-Object Name | ForEach-Object { "$($_.Count) $($_.Name)" }
Write-Information ("{0} controls, {1} settings: {2}." -f $controls.Count, $results.Count, ($counts -join ', ')) -InformationAction Continue

$healthy = @('Compliant', 'Remediated')
$unhealthy = @($results | Where-Object { $healthy -notcontains $_.Status }).Count
exit ([int]($unhealthy -gt 0))
