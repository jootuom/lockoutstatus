@{

GUID = "7ca5ac7b-46da-437e-8ad4-98651b680f0e"

ModuleVersion     = "2.0.0"
PowerShellVersion = "5.1"

Author      = "Joonas Tuomisto"
CompanyName = ""
Copyright   = "(c) 2011-2026 Joonas Tuomisto. All rights reserved."
Description = "Module to get information about the Active Directory credentials of a given identity."

RootModule         = "lockoutstatus.psm1"
NestedModules      = @("helpers.psm1", "queries.psm1")
FormatsToProcess   = @("lockoutstatus.format.ps1xml")
RequiredModules    = @() # native: @("ActiveDirectory")
RequiredAssemblies = @("System.DirectoryServices.Protocols")

FunctionsToExport = @("Get-LockoutStatus")
CmdletsToExport   = @()
VariablesToExport = @()
AliasesToExport   = @()

PrivateData = @{
    PSData = @{
    }

    TimeFormat = "Europe"
}

}
