Set-Variable -Name "ErrorActionPreference" -Value "Stop" -Scope "Script"

function Initialize-Variables {
    <#
    .SYNOPSIS
    Initialize module level variables

    #>
    [CmdletBinding()]
    Param()

    switch ($MyInvocation.MyCommand.Module.PrivateData.TimeFormat) {
        "ISO8601" { $ts = "yyyy-MM-dd HH\:mm\:ss"; $ds = "yyyy-MM-dd" }
        "America" { $ts = "MM\/dd\/yyyy HH\:mm\:ss"; $ds = "MM\/dd\/yyyy" }
        "Europe"  { $ts = "dd.MM.yyyy HH\:mm\:ss"; $ds = "dd.MM.yyyy" }
        default   { $ts = "yyyy-MM-dd HH\:mm\:ss"; $ds = "yyyy-MM-dd" }
    }

    # format string for timestamps
    New-Variable -Name "ts" -Value $ts -Option "Constant" -Scope "Script"
    # format string for date only
    New-Variable -Name "ds" -Value $ds -Option "Constant" -Scope "Script"
}

Initialize-Variables

function Convert-Hostname {
    <#
    .SYNOPSIS
    Convert a fully-qualified hostname to short format

    #>
    [CmdletBinding()]
    Param(
        [Parameter()]
        [string] $Hostname
    )

    $i = $Hostname.IndexOf(".")

    switch ($i -gt 0) {
        $true  { $result = $Hostname.SubString(0, $i) }
        $false { $result = $Hostname }
    }

    return $result
}

function Format-Date {
    <#
    .SYNOPSIS
    Format date object to string format

    #>
    [CmdletBinding(DefaultParameterSetName="Brief")]
    Param(
        [Parameter(Position=0)]
        $Date,

        [Parameter(ParameterSetName="Brief")]
        [switch] $Brief,

        [Parameter(ParameterSetName="Full")]
        [switch] $Full
    )

    switch ($PSCmdlet.ParameterSetName) {
        "Brief" { $sf = $ds }
        "Full"  { $sf = $ts }
    }

    switch ($Date -ne $null) {
        $true  { $result = $Date.ToString($sf) }
        $false { $result = $null }
    }

    return $result
}

function Format-Expiration {
    <#
    .SYNOPSIS
    Format date object to expiration string

    #>
    [CmdletBinding(DefaultParameterSetName="Brief")]
    Param(
        [Parameter(Position=0)]
        $Date,

        [Parameter()]
        [nullable[bool]] $Expired,

        [Parameter(ParameterSetName="Brief")]
        [switch] $Brief,

        [Parameter(ParameterSetName="Full")]
        [switch] $Full
    )

    switch ($PSCmdlet.ParameterSetName) {
        "Brief" { $sf = $ds }
        "Full"  { $sf = $ts }
    }

    switch ($null) {
        # only for password expirations, not account
        { ($Expired -eq $true) -and ($Date -eq $null) } {
            $result = "$Expired (must change)"
            break
        }
        { ($Expired -eq $false) -and ($Date -eq $null) } {
            $result = "$Expired (never expires)"
            break
        }
        # use the authoritative (server-side) answer
        # otherwise we could just go below...
        { ($Expired -ne $null) -and ($Date -ne $null) } {
            $result = "$Expired ({0})" -f $Date.ToString($sf)
            break
        }
        # account expirations
        { ($Date -ne $null) -eq $true } {
            $result = "{0} ({1})" -f ((Get-Date) -gt $Date), $Date.ToString($sf)
        }
        { ($Date -ne $null) -eq $false } {
            $result = "False"
        }
    }

    return $result
}
