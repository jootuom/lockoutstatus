Set-Variable -Name "ErrorActionPreference" -Value "Stop" -Scope "Script"

function Convert-FileTime {
    Param($FileTime)

    if (
        $FileTime -gt [uint64]::MinValue -and
        $FileTime -lt [int64]::MaxValue
    ) {
        $result = [DateTime]::FromFileTime($FileTime)
    } else {
        $result = $null
    }

    return $result
}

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

    .PARAMETER Server
    Hostname(s) of target directory servers

    .PARAMETER Credential
    Credentials for the directory service

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true)]
        [ValidateNotNullOrEmpty()]
        [Alias(
            "DistinguishedName",
            "UserPrincipalName",
            "SamAccountName"
        )]
        [string] $Identity,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]] $Server,

        [Parameter()]
        [System.Management.Automation.PSCredential] $Credential
    )

    begin {
        switch (![string]::IsNullOrEmpty($Server)) {
            $true  { $DCs = $Server }
            $false { $DCs = (Get-ADDomainController -Filter "*").HostName }
        }

        $props = @{
            "Properties" = @(
                "AccountExpirationDate",
                "AccountLockoutTime",
                "badPwdCount",
                "LastBadPasswordAttempt",
                "LastLogonDate",
                "LockedOut",
                "msDS-UserPasswordExpiryTimeComputed",
                "PasswordExpired",
                "PasswordLastSet",
                "SmartCardLogonRequired"
            )
        }

        if ($PSBoundParameters.ContainsKey("Credential")) {
            $props["Credential"] = $Credential
        }

        $results = [System.Collections.Generic.List[PSCustomObject]]::New()
    }

    process {
        $props["Identity"] = $Identity

        foreach ($DC in $DCs) {
            $props["Server"] = $DC

            try {
                $user = Get-ADUser @props
            } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
                Write-Warning "User not found on '$DC'."
                continue
            } catch [Microsoft.ActiveDirectory.Management.ADServerDownException] {
                Write-Warning "Unable to contact '$DC'."
                continue
            } catch {
                Write-Debug "Unknown error: $($_.Exception.GetType().FullName)"
                throw $_
            }

            $result = [PSCustomObject]@{
                # header rows
                "Identity"  = $user.SamAccountName
                "Name"      = $user.Name
                "LastLogon" = Format-Date -Date $user.LastLogonDate -Full
                "Password"  = Format-Date -Date $user.PasswordLastSet -Full
                "SmartCard" = $user.SmartcardLogonRequired
                "Disabled"  = !$user.Enabled
                "Expired"   = Format-Expiration -Date $user.AccountExpirationDate -Brief

                # data rows
                "DomainController" = Convert-Hostname $DC
                "Locked"           = $user.LockedOut
                "BadPasswordCount" = $user.badPwdCount
                "LastLock"         = Format-Date -Date $user.AccountLockoutTime -Full
                "LastBadAttempt"   = Format-Date -Date $user.LastBadPasswordAttempt -Full
                "PasswordExpired"  = Format-Expiration -Date (Convert-FileTime $user.'msDS-UserPasswordExpiryTimeComputed') -Expired $user.PasswordExpired -Full
            }
            $result.PSTypeNames.Insert(0, "LockoutStatusData")

            $results.Add($result)
        }
    }

    end {
        $results
    }
}
