Set-Variable -Name "ErrorActionPreference" -Value "Stop" -Scope "Script"

# DNS cache for domain name -> server mapping
$cache = @{}

function Find-DomainController {
    <#
    .SYNOPSIS
    Find Domain Controllers for a given domain name through DNS

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $DomainName
    )

    if ($cache.Contains($DomainName)) {
        return $cache[$DomainName]
    }

    $query = @{
        "Name"    = "_ldap._tcp.dc._msdcs.$DomainName"
        "Type"    = "SRV"
        "DnsOnly" = $true
    }

    $result = (Resolve-DnsName @query).Where({
        $_.Type -eq "SRV"
    }).ForEach({
        $_.NameTarget.ToLower()
    })

    $cache[$DomainName] = $result

    return $result
}

function Get-DomainName {
    <#
    .SYNOPSIS
    Get the domain name from a fully-qualified hostname

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $HostName
    )

    $dc = $HostName -split "\."

    switch ($dc.Count -gt 1) {
        $true  { $result = $dc[1..($dc.Count - 1)] -join "." }
        $false { $result = "" }
    }

    return $result
}

function Get-SearchBase {
    <#
    .SYNOPSIS
    Get the (assumed) search base from a domain name

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $DomainName
    )

    return "DC=" + ($DomainName -split "\." -join ",DC=")
}

function Get-ADCredentialState {
    <#
    .SYNOPSIS
    Query Active Directory server for an identity's credential state

    .DESCRIPTION
    This cmdlet will query an Active Directory server via LDAP to get the
    current state of a given user's credentials.

    .PARAMETER Server
    Server hostname

    .PARAMETER Port
    Server port

    .PARAMETER SearchBase
    Search base for the directory

    .PARAMETER Identity
    Identity of the user

    All common formats are supported:

    - DistinguishedName
    - UserPrincipalName
    - SamAccountName

    Computer objects can be queried for with the SamAccountName format

    .PARAMETER Credential
    Credentials for the directory

    If omitted, the default network credentials are used

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $Server,

        [Parameter()]
        [ValidateSet(389, 636)]
        [uint16] $Port = 389,

        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $SearchBase,

        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [Alias(
            "DistinguishedName",
            "UserPrincipalName",
            "SamAccountName"
        )]
        [string] $Identity,

        [Parameter()]
        [System.Management.Automation.PSCredential] $Credential
    )

    # NOTE: using constants would throw an exception in reused runspaces (without local scope)
    New-Variable -Name "ConnectionTimeout" -Value 10
    New-Variable -Name "QueryTimeout" -Value 10

    $result = [PSCustomObject]@{
        "Server"    = $Server
        "Status"    = "OK"
        "Exception" = $null
        "Identity"  = $Identity
        "Values"    = @{}
    }

    $attributes = [string[]]@(
        "accountExpires",
        "badPasswordTime",
        "badPwdCount",
        "displayName",
        "lastLogon", # not replicated
        "lastLogonTimestamp", # replicated
        "lockoutTime",
        "msDS-User-Account-Control-Computed",
        "msDS-UserPasswordExpiryTimeComputed",
        "pwdLastSet",
        "userAccountControl"
    )

    # NOTE: multi-valued attributes not accounted for
    $types = @{
        "FileTime" = @(
            "accountExpires",
            "badPasswordTime",
            "lastLogon",
            "lastLogonTimestamp",
            "lockoutTime",
            "msDS-UserPasswordExpiryTimeComputed",
            "pwdLastSet"
        )
        "LdapTime" = @()
        "Number"   = @(
            "badPwdCount",
            "msDS-User-Account-Control-Computed",
            "userAccountControl"
        )
        "String"   = @(
            "displayName"
        )
        "Binary"   = @()
        "SID"      = @()
        "GUID"     = @()
    }

    # -- configure connection

    $conn = [System.DirectoryServices.Protocols.LdapConnection]::New("${Server}:${Port}")
    $opts = $conn.SessionOptions

    # set connection timeout
    $conn.Timeout = [TimeSpan]::FromSeconds($ConnectionTimeout)

    # set credentials
    switch ($Credential -ne $null) {
        $true  { $conn.Credential = $Credential }
        $false { $conn.Credential = [System.Net.CredentialCache]::DefaultNetworkCredentials }
    }

    # don't prompt for certificate authentication...
    $opts.QueryClientCertificate = {}

    # NOTE: INSECURE - accept any certificate
    #$opts.VerifyServerCertificate = { return $true }

    # ignore referrals (huge performance increase)
    $opts.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None

    # -- connect

    # NOTE: security is automatically negotiated:
    # do not call $opts.StartTransportLayerSecurity($null)
    # the connection timeout is ignored and it can hang forever...

    try {
        $conn.Bind()
    } catch [Exception] {
        $result.Status    = "BindException"
        $result.Exception = $_
        $conn.Dispose()

        return $result
    }

    # -- prepare search filter

    # NOTE: there is no input validation for the filter
    # ldap search filter injection is possible with untrusted input!
    switch ($Identity) {
        { $_.StartsWith("CN=", "OrdinalIgnoreCase") } {
            $base   = $_
            $filter = "(objectClass=user)"
            $scope  = [System.DirectoryServices.Protocols.SearchScope]::Base
            break
        }
        { $_.Contains("@") } {
            $base   = $SearchBase
            $filter = "(userPrincipalName=$_)"
            $scope  = [System.DirectoryServices.Protocols.SearchScope]::Subtree
            break
        }
        default {
            $base   = $SearchBase
            $filter = "(&(objectClass=user)(sAMAccountName=$_))"
            $scope  = [System.DirectoryServices.Protocols.SearchScope]::Subtree
        }
    }

    # -- prepare request

    $req = [System.DirectoryServices.Protocols.SearchRequest]::New(
        $base, $filter, $scope, $attributes
    )
    $req.TimeLimit = [TimeSpan]::FromSeconds($QueryTimeout)

    # -- send request

    try {
        $rsp = $conn.SendRequest($req)
    } catch [Exception] {
        $result.Status    = "RequestException"
        $result.Exception = $_
        $conn.Dispose()

        return $result
    }

    # -- process response

    switch ($rsp.Entries.Count) {
        { $_ -gt 1 } {
            $result.Status    = "ResponseException"
            $result.Exception = "More than one search result."
            $conn.Dispose()

            return $result
        }
        { $_ -lt 1 } {
            $result.Status    = "ResponseException"
            $result.Exception = "No search results."
            $conn.Dispose()

            return $result
        }
    }

    foreach ($entry in $rsp.Entries) {
        :attributes foreach ($attr in $entry.Attributes.GetEnumerator()) {
            $k, $r = $attr.Key, $attr.Value.GetValues([byte[]])

            switch ($k) {
                # -- basic parsing

                { $_ -in $types["String"] -or $_ -in $types["LdapTime"] } {
                    $v = [System.Text.Encoding]::UTF8.GetString($r[0])
                }

                { $_ -in $types["Number"] -or $_ -in $types["FileTime"] } {
                    $v = [System.Text.Encoding]::UTF8.GetString($r[0]) -as [int64]
                }

                # -- additional parsing

                { $_ -in $types["FileTime"] } {
                    if (
                        $v -gt [uint64]::MinValue -and
                        $v -lt [int64]::MaxValue
                    ) {
                        $v = [DateTime]::FromFileTime($v)
                    } else {
                        $v = $null
                    }
                }

                # handle these like the native module
                # don't return the raw value at all
                { $_ -eq "msDS-User-Account-Control-Computed" } {
                    $result.Values["lockedout"] = ($v -band 0x10) -eq 0x10
                    $result.Values["passwordexpired"] = ($v -band 0x800000) -eq 0x800000

                    continue attributes
                }

                # handle these like the native module
                # don't return the raw value at all
                { $_ -eq "userAccountControl" } {
                    $result.Values["enabled"] = !(($v -band 0x2) -eq 0x2)
                    $result.Values["passwordneverexpires"] = ($v -band 0x10000) -eq 0x10000
                    $result.Values["smartcardlogonrequired"] = ($v -band 0x40000) -eq 0x40000

                    continue attributes
                }

                # the native module doesn't return or calculate this at all...
                { $_ -eq "msDS-UserPasswordExpiryTimeComputed" } {
                    $result.Values["passwordexpires"] = $v

                    continue attributes
                }

                default {
                    $v = $r
                }
            }

            $result.Values[$k] = $v
        }
    }

    $conn.Dispose()

    return $result
}

function Invoke-CredentialQuery {
    <#
    .SYNOPSIS
    Invoke a parallel query for a given user's Active Directory credential state

    .DESCRIPTION
    This cmdlet will query several Active Directory Domain Controllers for a
    given user's credential state with an aggressive timeout value.

    .PARAMETER Domain
    Target domain name

    DNS will be used to discover Domain Controllers

    .PARAMETER Server
    Target server hostname(s)

    NOTE: fully-qualified hostnames must be used

    .PARAMETER Identity
    Identity of the user

    All common formats are supported:

    - DistinguishedName
    - UserPrincipalName
    - SamAccountName

    Computer objects can be queried for with the SamAccountName format

    .PARAMETER Credential
    Credentials for the directory

    If omitted, the default network credentials are used

    .PARAMETER ThrottleLimit
    Concurrency limit for the number of workers

    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true, ParameterSetName="Discover")]
        [ValidateNotNullOrEmpty()]
        [string] $Domain,

        [Parameter(Mandatory=$true, ParameterSetName="Explicit")]
        [ValidateNotNullOrEmpty()]
        [string[]] $Server,

        [Parameter()]
        [string] $SearchBase,

        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string] $Identity,

        [Parameter()]
        [System.Management.Automation.PSCredential] $Credential,

        [Parameter()]
        [uint16] $ThrottleLimit
    )

    switch ($PSCmdlet.ParameterSetName) {
        "Discover" { $targets = (Find-DomainController $Domain) -as [string[]] }
        "Explicit" { $targets = $Server.ForEach({ $_.ToLower() }) }
    }

    # assume the search base can be determined from the domain
    switch ($SearchBase -ne "") {
        $true  { $base = $SearchBase }
        $false { $base = Get-SearchBase (Get-DomainName $targets[0]) }
    }

    switch ($ThrottleLimit -gt 0) {
        $true  { $size = [Math]::Min($ThrottleLimit, $targets.Count) }
        $false { $size = $targets.Count }
    }

    $init = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $init.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::New(
        "ErrorActionPreference", "Stop", "Stop on any error"
    ))

    $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(
        1, $size, $init, $Host
    )
    $pool.ApartmentState = [System.Threading.ApartmentState]::MTA
    $pool.Open()

    $jobs = foreach ($target in $targets) {
        $ps = [System.Management.Automation.PowerShell]::Create()
        $ps.RunspacePool = $pool

        $ps.AddScript(
            ${function:Get-ADCredentialState},
            $true
        ).AddParameters(@{
            "Server"     = $target
            "SearchBase" = $base
            "Identity"   = $Identity
            "Credential" = $Credential
        }) -as [void]

        [PSCustomObject]@{
            "Worker" = $target
            "Handle" = $ps
            "Status" = $ps.BeginInvoke()
        }
    }

    do {
        Start-Sleep -Milliseconds 100
    } while ($jobs.Status.IsCompleted -contains $false)

    # assume no exceptions
    $result = foreach ($job in $jobs) {
        $job.Handle.EndInvoke($job.Status)
        $job.Handle.Dispose()
    }

    $pool.Close()
    $pool.Dispose()

    return $result
}
