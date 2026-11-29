# Get-LockoutStatus

This module allows you to get a complete overview of an Active Directory account's current status.

Inspired by the Microsoft [LockoutStatus.exe](https://www.microsoft.com/en-us/download/details.aspx?id=15201) tool.

The latest version uses a runspace pool to execute queries *in parallel* against all domain controllers and custom low-level LDAP code to fine-tune connection & query timeouts - this should result in excellent performance. The timeouts are very aggressive by default (10 seconds) and need to be modified through the source code, if needed.

By default the domain controllers for a given domain are automatically discovered through DNS.

The old "native" version of this tool utilizing the standard ActiveDirectory module lives under legacy/native.psm1 and can be swapped in instead of relying on the custom code, if desired. The performance is much worse - each unavailable domain controller will block execution for 30 seconds.

## Example

    PS C:\> Get-LockoutStatus bob
    
    Identity  : bob (Bob Masters)
    LastLogon : 27.9.2015 16:12:59
    Password  : 26.5.2015 08:09:10
    SmartCard : False
    Expired   : True (31.10.2015)
    Disabled  : False
    
    DomainController     Locked BadPwdCount LastLock               LastBadPwd             PwdExpired
    ----------------     ------ ----------- --------               ----------             ----------
    mydc                 False  0           1.1.2016 16:15:00      1.1.2016 16:14:50      False (1.1.2016 13:14:37)
    
## Columns explained

Column | Definition | Attribute
------ | ---------- | ---------
Identity         | User identity                             | sAMAccountName (DisplayName)
LastLogon        | Replicated last logon date                | lastLogonTimestamp
Password         | Password set time                         | pwdLastSet
SmartCard        | Smart Card required for interactive logon | userAccountControl
Expired          | Account is expired (expiration date)      | accountExpires
Disabled         | Account is disabled                       | userAccountControl
DomainController | Domain Controller that was queried        | 
Locked           | Account is locked out                     | userAccountControl, LockedOut
BadPwdCount      | Bad password count                        | badPwdCount
LastLock         | Last account lock time                    | lockoutTime
LastBadPwd       | Last bad password time                    | badPasswordTime
PwdExpired       | Password is expired (expiration date)     | userAccountControl, msDS-UserPasswordExpiryTimeComputed
