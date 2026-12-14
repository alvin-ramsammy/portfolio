Set-StrictMode -Version Latest

$script:ResultTypeName = 'StigHardening.Result'
$script:SupportedRegistryTypes = @('DWord', 'QWord', 'String', 'ExpandString', 'MultiString')
$script:SupportedStartupTypes = @('Automatic', 'Manual', 'Disabled')

function Format-StigValue {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return '<not set>'
    }
    if ($Value -is [System.Array]) {
        return ($Value | ForEach-Object { [string]$_ }) -join ', '
    }
    return [string]$Value
}

function Assert-StigDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Definition,

        [Parameter(Mandatory)]
        [string]$Source
    )

    foreach ($key in 'Id', 'Title', 'Type', 'Settings') {
        if (-not $Definition.ContainsKey($key) -or $null -eq $Definition[$key]) {
            throw "Control definition '$Source' is missing required key '$key'."
        }
    }

    if ($Definition.Id -notmatch '^WN10-[A-Z0-9]{2}-\d{6}$') {
        throw "Control definition '$Source' has an invalid Id '$($Definition.Id)'."
    }

    $settings = @($Definition.Settings)
    if ($settings.Count -eq 0) {
        throw "Control '$($Definition.Id)' defines no settings."
    }

    switch ($Definition.Type) {
        'Registry' {
            foreach ($setting in $settings) {
                foreach ($key in 'Path', 'Name', 'Type', 'Value') {
                    if (-not $setting.ContainsKey($key)) {
                        throw "Control '$($Definition.Id)' has a registry setting without '$key'."
                    }
                }
                if ($setting.Path -notmatch '^HK(LM|CU):\\') {
                    throw "Control '$($Definition.Id)' uses unsupported registry path '$($setting.Path)'."
                }
                if ($script:SupportedRegistryTypes -notcontains $setting.Type) {
                    throw "Control '$($Definition.Id)' uses unsupported registry type '$($setting.Type)'."
                }
                if ($setting.ContainsKey('AllowedValues') -and @($setting.AllowedValues) -notcontains $setting.Value) {
                    throw "Control '$($Definition.Id)' sets Value '$($setting.Value)' outside its own AllowedValues."
                }
            }
        }
        'Service' {
            foreach ($setting in $settings) {
                foreach ($key in 'Name', 'StartupType') {
                    if (-not $setting.ContainsKey($key)) {
                        throw "Control '$($Definition.Id)' has a service setting without '$key'."
                    }
                }
                if ($script:SupportedStartupTypes -notcontains $setting.StartupType) {
                    throw "Control '$($Definition.Id)' uses unsupported startup type '$($setting.StartupType)'."
                }
            }
        }
        default {
            throw "Control '$($Definition.Id)' has unsupported Type '$($Definition.Type)'."
        }
    }
}

function Get-RegistryState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name
    )

    $state = [pscustomobject]@{ Exists = $false; Type = $null; Value = $null }

    if (-not (Test-Path -LiteralPath $Path)) {
        return $state
    }

    $key = Get-Item -LiteralPath $Path
    if ($key.GetValueNames() -notcontains $Name) {
        return $state
    }

    $state.Exists = $true
    $state.Type = $key.GetValueKind($Name).ToString()
    $state.Value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    return $state
}

function Write-RegistryState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [string]$Type,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object]$Value
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }

    if ($Type -eq 'MultiString') {
        $Value = [string[]]@($Value)
    }

    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force -ErrorAction Stop | Out-Null
}

function Clear-RegistryState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if ((Get-RegistryState -Path $Path -Name $Name).Exists) {
        Remove-ItemProperty -LiteralPath $Path -Name $Name -Force -ErrorAction Stop
    }
}

function Get-ServiceState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Name
    )

    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        return [pscustomobject]@{ Exists = $false; StartupType = $null; Status = $null }
    }

    return [pscustomobject]@{
        Exists      = $true
        StartupType = $service.StartType.ToString()
        Status      = $service.Status.ToString()
    }
}

function Write-ServiceState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [string]$StartupType
    )

    Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop

    if ($StartupType -eq 'Disabled' -and (Get-ServiceState -Name $Name).Status -eq 'Running') {
        Stop-Service -Name $Name -Force -ErrorAction Stop
    }
}

function Test-StigSettingState {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$Kind,

        [Parameter(Mandatory)]
        [hashtable]$Setting,

        [Parameter(Mandatory)]
        [psobject]$State
    )

    if ($Kind -eq 'Service') {
        if (-not $State.Exists) {
            return $Setting.StartupType -eq 'Disabled'
        }
        return $State.StartupType -eq $Setting.StartupType
    }

    if (-not $State.Exists -or $State.Type -ne $Setting.Type) {
        return $false
    }

    if ($Setting.ContainsKey('AllowedValues')) {
        return @($Setting.AllowedValues) -contains $State.Value
    }

    $expected = @($Setting.Value)
    $actual = @($State.Value)
    if ($expected.Count -ne $actual.Count) {
        return $false
    }
    for ($i = 0; $i -lt $expected.Count; $i++) {
        if ([string]$expected[$i] -cne [string]$actual[$i]) {
            return $false
        }
    }
    return $true
}

function Get-StigSettingState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Kind,

        [Parameter(Mandatory)]
        [hashtable]$Setting
    )

    if ($Kind -eq 'Service') {
        return Get-ServiceState -Name $Setting.Name
    }
    return Get-RegistryState -Path $Setting.Path -Name $Setting.Name
}

function ConvertTo-StigResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [psobject]$Control,

        [Parameter(Mandatory)]
        [hashtable]$Setting,

        [Parameter(Mandatory)]
        [psobject]$State,

        [Parameter(Mandatory)]
        [string]$Status,

        [Parameter()]
        [string]$Message,

        [Parameter()]
        [psobject]$Previous
    )

    if ($Control.Type -eq 'Service') {
        $target = "Service:$($Setting.Name)"
        $expected = $Setting.StartupType
        $actual = Format-StigValue $State.StartupType
    }
    else {
        $target = "$($Setting.Path)\$($Setting.Name)"
        $expected = if ($Setting.ContainsKey('AllowedValues')) { 'one of ' + (Format-StigValue $Setting.AllowedValues) } else { Format-StigValue $Setting.Value }
        $actual = Format-StigValue $State.Value
        if ($State.Exists -and $State.Type -ne $Setting.Type) {
            $actual = "$actual ($($State.Type))"
        }
    }

    $result = [pscustomobject]@{
        ControlId = $Control.Id
        Title     = $Control.Title
        Kind      = $Control.Type
        Target    = $target
        Expected  = $expected
        Actual    = $actual
        Status    = $Status
        Message   = $Message
        Previous  = $Previous
    }
    $result.PSObject.TypeNames.Insert(0, $script:ResultTypeName)
    return $result
}

function Get-StigControl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [string[]]$Id
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Control directory '$Path' does not exist."
    }

    $files = Get-ChildItem -LiteralPath $Path -Filter '*.psd1' -File | Sort-Object Name
    $seen = @{}

    $controls = foreach ($file in $files) {
        $definition = Import-PowerShellDataFile -LiteralPath $file.FullName
        Assert-StigDefinition -Definition $definition -Source $file.Name

        if ($file.BaseName -ne $definition.Id) {
            throw "Control file '$($file.Name)' declares Id '$($definition.Id)'; the file name and Id must match."
        }
        if ($seen.ContainsKey($definition.Id)) {
            throw "Control '$($definition.Id)' is defined more than once."
        }
        $seen[$definition.Id] = $true

        [pscustomobject]@{
            Id        = $definition.Id
            Title     = $definition.Title
            Rationale = $definition['Rationale']
            Notes     = $definition['Notes']
            Type      = $definition.Type
            Settings  = @($definition.Settings)
            Source    = $file.FullName
        }
    }

    if ($Id) {
        $unknown = $Id | Where-Object { -not $seen.ContainsKey($_) }
        if ($unknown) {
            throw "Unknown control Id(s): $($unknown -join ', ')."
        }
        $controls = $controls | Where-Object { $Id -contains $_.Id }
    }

    return $controls
}

function Test-StigControl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject[]]$Control
    )

    process {
        foreach ($item in $Control) {
            foreach ($setting in $item.Settings) {
                try {
                    $state = Get-StigSettingState -Kind $item.Type -Setting $setting
                    $compliant = Test-StigSettingState -Kind $item.Type -Setting $setting -State $state
                    $status = if ($compliant) { 'Compliant' } else { 'NonCompliant' }
                    $message = if ($item.Type -eq 'Service' -and -not $state.Exists) { 'Service is not installed.' } else { $null }
                    ConvertTo-StigResult -Control $item -Setting $setting -State $state -Status $status -Message $message
                }
                catch {
                    $empty = [pscustomobject]@{ Exists = $false; Type = $null; Value = $null; StartupType = $null }
                    ConvertTo-StigResult -Control $item -Setting $setting -State $empty -Status 'Error' -Message $_.Exception.Message
                }
            }
        }
    }
}

function Invoke-StigRemediation {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject[]]$Control
    )

    process {
        foreach ($item in $Control) {
            foreach ($setting in $item.Settings) {
                $state = $null
                try {
                    $state = Get-StigSettingState -Kind $item.Type -Setting $setting
                    if (Test-StigSettingState -Kind $item.Type -Setting $setting -State $state) {
                        ConvertTo-StigResult -Control $item -Setting $setting -State $state -Status 'Compliant'
                        continue
                    }

                    if ($item.Type -eq 'Service') {
                        $target = "service '$($setting.Name)'"
                        $action = "Set startup type to $($setting.StartupType)"
                        $previous = [pscustomobject]@{ Kind = 'Service'; Name = $setting.Name; Exists = $state.Exists; StartupType = $state.StartupType }
                    }
                    else {
                        $target = "$($setting.Path)\$($setting.Name)"
                        $action = "Set $($setting.Type) value to '$(Format-StigValue $setting.Value)'"
                        $previous = [pscustomobject]@{ Kind = 'Registry'; Path = $setting.Path; Name = $setting.Name; Exists = $state.Exists; Type = $state.Type; Value = $state.Value }
                    }

                    if (-not $PSCmdlet.ShouldProcess($target, $action)) {
                        ConvertTo-StigResult -Control $item -Setting $setting -State $state -Status 'NonCompliant' -Message 'Change skipped (WhatIf or declined).'
                        continue
                    }

                    if ($item.Type -eq 'Service') {
                        Write-ServiceState -Name $setting.Name -StartupType $setting.StartupType
                    }
                    else {
                        Write-RegistryState -Path $setting.Path -Name $setting.Name -Type $setting.Type -Value $setting.Value
                    }

                    $after = Get-StigSettingState -Kind $item.Type -Setting $setting
                    if (Test-StigSettingState -Kind $item.Type -Setting $setting -State $after) {
                        ConvertTo-StigResult -Control $item -Setting $setting -State $after -Status 'Remediated' -Previous $previous
                    }
                    else {
                        ConvertTo-StigResult -Control $item -Setting $setting -State $after -Status 'Failed' -Message 'Value did not verify after it was written.' -Previous $previous
                    }
                }
                catch {
                    if ($null -eq $state) {
                        $state = [pscustomobject]@{ Exists = $false; Type = $null; Value = $null; StartupType = $null }
                    }
                    ConvertTo-StigResult -Control $item -Setting $setting -State $state -Status 'Failed' -Message $_.Exception.Message
                }
            }
        }
    }
}

function Restore-StigBaseline {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject[]]$Result
    )

    process {
        foreach ($entry in $Result) {
            $previous = $entry.Previous
            if ($null -eq $previous) {
                continue
            }

            $outcome = [pscustomobject]@{
                ControlId = $entry.ControlId
                Target    = $entry.Target
                Restored  = $null
                Status    = $null
                Message   = $null
            }

            try {
                if ($previous.Kind -eq 'Service') {
                    $outcome.Restored = Format-StigValue $previous.StartupType
                    if (-not $previous.Exists) {
                        $outcome.Status = 'Skipped'
                        $outcome.Message = 'Service did not exist before remediation.'
                    }
                    elseif ($PSCmdlet.ShouldProcess($entry.Target, "Restore startup type to $($previous.StartupType)")) {
                        Write-ServiceState -Name $previous.Name -StartupType $previous.StartupType
                        $outcome.Status = 'Restored'
                    }
                    else {
                        $outcome.Status = 'Skipped'
                    }
                }
                elseif ($previous.Exists) {
                    $outcome.Restored = Format-StigValue $previous.Value
                    if ($PSCmdlet.ShouldProcess($entry.Target, "Restore $($previous.Type) value '$($outcome.Restored)'")) {
                        Write-RegistryState -Path $previous.Path -Name $previous.Name -Type $previous.Type -Value $previous.Value
                        $outcome.Status = 'Restored'
                    }
                    else {
                        $outcome.Status = 'Skipped'
                    }
                }
                else {
                    $outcome.Restored = '<not set>'
                    if ($PSCmdlet.ShouldProcess($entry.Target, 'Remove value that did not exist before remediation')) {
                        Clear-RegistryState -Path $previous.Path -Name $previous.Name
                        $outcome.Status = 'Restored'
                    }
                    else {
                        $outcome.Status = 'Skipped'
                    }
                }
            }
            catch {
                $outcome.Status = 'Failed'
                $outcome.Message = $_.Exception.Message
            }

            $outcome
        }
    }
}

Export-ModuleMember -Function Get-StigControl, Test-StigControl, Invoke-StigRemediation, Restore-StigBaseline
