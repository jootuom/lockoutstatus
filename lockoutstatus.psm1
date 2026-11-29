Set-Variable -Name "ErrorActionPreference" -Value "Stop" -Scope "Script"

function Get-LockoutStatus {
    <#
    .SYNOPSIS
    Get credential information about a user

    .DESCRIPTION
    This cmdlet displays information about the selected user:
    whether the user is locked out, when their password
    was last set and if it's expired.

    .EXAMPLE
    Get-LockoutStatus "user"

    .PARAMETER Identity
    The identity to get information about

    .PARAMETER Domain
    Domain name for the target directory service

    directory servers will be discovered through DNS and cached

    .PARAMETER Server
    Hostname(s) of target directory servers

    .PARAMETER Credential
    Credentials for the directory service

    #>
    [CmdletBinding(
        DefaultParameterSetName="Discover"
    )]
    Param(
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true)]
        [ValidateNotNullOrEmpty()]
        [Alias(
            "DistinguishedName",
            "UserPrincipalName",
            "SamAccountName"
        )]
        [string] $Identity,

        [Parameter(ParameterSetName="Discover")]
        [ValidateNotNullOrEmpty()]
        [string] $Domain,

        [Parameter(ParameterSetName="Explicit")]
        [ValidateNotNullOrEmpty()]
        [string[]] $Server,

        [Parameter()]
        [System.Management.Automation.PSCredential] $Credential
    )

    begin {
        switch ($PSCmdlet.ParameterSetName) {
            { $_ -eq "Discover" -and !$PSBoundParameters["Domain"] } {
                $PSBoundParameters.Add("Domain", $env:userdnsdomain.ToLower())
            }
            { $_ -eq "Discover" -and !$PSBoundParameters["Domain"] } {
                throw [ArgumentException]::New("Domain parameter is not set.")
            }
        }

        $results = [System.Collections.Generic.List[PSCustomObject]]::New()
    }

    process {
        # NOTE: pipeline usage is not very efficient, because the
        # runspace pools are created on every iteration...
        $responses = @(Invoke-CredentialQuery @PSBoundParameters | Sort-Object "Server")

        $responses.Where({
            $_.Status -ne "OK"
        }).ForEach({
            Write-Warning ([string]::format(
                "Error querying '{0}': {1}: {2}",
                $_.Server, $_.Status, $_.Exception
            ))
        })

        # TODO: formatting could be done in the format file to retain the raw values here...
        $responses.Where({
            $_.Status -eq "OK"
        }).ForEach({
            $result = [PSCustomObject]@{
                # header rows
                "Identity"  = $_.Identity
                "Name"      = $_.Values.displayname
                "LastLogon" = Format-Date -Date $_.Values.lastlogontimestamp -Full
                "Password"  = Format-Date -Date $_.Values.pwdLastSet -Full
                "SmartCard" = $_.Values.smartcardlogonrequired
                "Expired"   = Format-Expiration -Date $_.Values.accountexpires -Brief
                "Disabled"  = !$_.Values.enabled

                # data rows
                "DomainController" = Convert-Hostname $_.Server
                "Locked"           = $_.Values.lockedout
                "BadPasswordCount" = $_.Values.badpwdcount
                "LastLock"         = Format-Date -Date $_.Values.lockouttime -Full
                "LastBadAttempt"   = Format-Date -Date $_.Values.badpasswordtime -Full
                "PasswordExpired"  = Format-Expiration -Date $_.Values.passwordexpires -Expired $_.Values.passwordexpired -Full
            }
            $result.PSTypeNames.Insert(0, "LockoutStatusData")

            $results.Add($result)
        })
    }

    end {
        $results
    }
}
