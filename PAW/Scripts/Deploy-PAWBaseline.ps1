#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys the OpenIntuneBaseline M365 PAW (v1.0) and Windows 365 (v1.1) baselines to Microsoft Intune.

.DESCRIPTION
    Automates end-to-end PAW & Windows 365 readiness via Microsoft Graph PowerShell:
      1. Ensures Entra ID Security Groups exist:
         - SG-PAW-Devices, SG-PAW-Devices-Pilot, SG-PAW-Admins, SG-W365-Users, SG-BreakGlass-Admins
      2. Ensures Intune Assignment Filters exist:
         - Filter-PAW-Devices: (device.enrollmentProfileName -eq "PAW") or (device.deviceCategory -eq "PAW")
         - Filter-W365-CloudPCs: (device.model -startsWith "Cloud PC")
      3. Converts SG-PAW-Admins Object ID -> Windows Entra SID (S-1-12-1-...) and injects it into
         'PAW - OIB - SC - Device Security - D - User Rights - v1.0' so standard user accounts cannot
         log into the physical PAW console.
      4. Imports PAW v1.0 and/or Windows 365 v1.1 Intune policies (idempotent: skips existing names).
      5. Optionally uploads Install-PAWAdminTools.ps1, deploys Windows App (Store ID 9N1F85V9T8BN) to PAWs,
         and creates Report-Only Conditional Access policies from PAW/ConditionalAccess/.

.EXAMPLE
    # Dry-run preview (makes zero changes in Entra/Intune)
    ./PAW/Scripts/Deploy-PAWBaseline.ps1 -DeployPAW -DeployWindows365 -DeployAdminToolsScript -DeployWindowsApp -DeployConditionalAccess -WhatIf

.EXAMPLE
    # Full deployment including Report-Only Conditional Access policies
    ./PAW/Scripts/Deploy-PAWBaseline.ps1 -DeployPAW -DeployWindows365 -DeployAdminToolsScript -DeployWindowsApp -DeployConditionalAccess
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$DeployPAW = $true,
    [switch]$DeployWindows365 = $true,
    [switch]$DeployAdminToolsScript,
    [switch]$DeployWindowsApp,
    [switch]$DeployConditionalAccess,

    [string]$PawAdminsGroupName       = 'SG-PAW-Admins',
    [string]$PawDevicesGroupName      = 'SG-PAW-Devices',
    [string]$PawDevicesPilotGroupName = 'SG-PAW-Devices-Pilot',
    [string]$W365UsersGroupName       = 'SG-W365-Users',
    [string]$BreakGlassGroupName      = 'SG-BreakGlass-Admins'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$PawRoot  = Split-Path -Parent $PSScriptRoot
$RepoRoot = Split-Path -Parent $PawRoot
$W365Root = Join-Path $RepoRoot 'WINDOWS365'
$Failures = [System.Collections.Generic.List[string]]::new()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function ConvertTo-EntraGroupSid ([Parameter(Mandatory)][string]$ObjectId) {
    $guid  = [Guid]::Parse($ObjectId)
    $bytes = $guid.ToByteArray()
    $rids  = for ($i = 0; $i -lt 16; $i += 4) {
        [BitConverter]::ToUInt32($bytes, $i)
    }
    return "S-1-12-1-$($rids -join '-')"
}

function Invoke-GraphJson {
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PATCH')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [object]$Body
    )
    if ($null -ne $Body) {
        $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 50 }
        return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body $json -ContentType 'application/json; charset=utf-8'
    }
    return Invoke-MgGraphRequest -Method $Method -Uri $Uri
}

function Invoke-GraphGetAll ([Parameter(Mandatory)][string]$Uri) {
    $items   = [System.Collections.Generic.List[object]]::new()
    $nextUri = $Uri
    while ($nextUri) {
        $resp = Invoke-GraphJson -Method GET -Uri $nextUri
        if ($resp -is [System.Collections.IDictionary] -and $resp.Contains('value') -and $null -ne $resp['value']) {
            foreach ($entry in $resp['value']) {
                $items.Add($entry)
            }
        }
        $nextUri = if ($resp -is [System.Collections.IDictionary] -and $resp.Contains('@odata.nextLink')) {
            $resp['@odata.nextLink']
        } else {
            $null
        }
    }
    return , $items.ToArray()
}

function Get-ItemPropertySafe ([object]$Item, [string]$PropertyName) {
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) {
        return $(if ($Item.Contains($PropertyName)) { $Item[$PropertyName] } else { $null })
    }
    if ($Item.PSObject.Properties[$PropertyName]) {
        return $Item.$PropertyName
    }
    return $null
}

function Ensure-SecurityGroup ([string]$DisplayName, [string]$Description) {
    $escaped = $DisplayName.Replace("'", "''")
    $existing = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$escaped'&`$select=id,displayName"
    if ($existing.Count -gt 0) {
        $gid = Get-ItemPropertySafe $existing[0] 'id'
        Write-Host "  [Group Exists] $DisplayName ($gid)" -ForegroundColor DarkGray
        return $existing[0]
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, 'Create Entra Security Group')) {
        $mailNick = ($DisplayName -replace '[^a-zA-Z0-9]', '').ToLower()
        $body = @{
            displayName     = $DisplayName
            description     = $Description
            mailEnabled     = $false
            mailNickname    = $mailNick
            securityEnabled = $true
        }
        $created = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/v1.0/groups' -Body $body
        $gid = Get-ItemPropertySafe $created 'id'
        Write-Host "  [Group Created] $DisplayName ($gid)" -ForegroundColor Green
        return $created
    }
    return @{ id = '00000000-0000-0000-0000-000000000000'; displayName = $DisplayName }
}

function Ensure-AssignmentFilter ([string]$DisplayName, [string]$Rule, [string]$Description) {
    $existing = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters'
    $match = $existing | Where-Object { (Get-ItemPropertySafe $_ 'displayName') -eq $DisplayName } | Select-Object -First 1
    if ($match) {
        $fid = Get-ItemPropertySafe $match 'id'
        Write-Host "  [Filter Exists] $DisplayName ($fid)" -ForegroundColor DarkGray
        return $match
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, "Create Intune Assignment Filter: $Rule")) {
        $body = @{
            displayName   = $DisplayName
            description   = $Description
            platform      = 'windows10AndLater'
            rule          = $Rule
            roleScopeTags = @('0')
        }
        $created = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters' -Body $body
        $fid = Get-ItemPropertySafe $created 'id'
        Write-Host "  [Filter Created] $DisplayName ($fid)" -ForegroundColor Green
        return $created
    }
    return @{ id = '00000000-0000-0000-0000-000000000000'; displayName = $DisplayName }
}

function Test-SkipGraphProperty ([string]$Key, [bool]$IsTopLevel) {
    if ($Key -match '^#microsoft\.graph\.') { return $true }
    if ($Key -match '@odata\.(context|id|editLink|associationLink|navigationLink)$') { return $true }
    if ($Key -in @('assignments', 'groupAssignments', 'deviceStatuses', 'userStatuses', 'deviceStatusOverview', 'userStatusOverview', 'deviceSettingStateSummaries', 'driverInventories')) { return $true }
    if ($Key -match '^(createdDateTime|lastModifiedDateTime|supportsScopeTags|version|settingCount|creationSource|priorityMetaData|inventorySyncStatus|deviceReporting|newUpdates)(\@odata\.type)?$') { return $true }
    if ($IsTopLevel -and $Key -eq 'id') { return $true }
    return $false
}

function ConvertTo-CleanGraphPayload ([object]$Node, [switch]$IsTopLevel) {
    if ($null -eq $Node) { return $null }

    if ($Node -is [System.Collections.IList]) {
        $arr = foreach ($item in $Node) {
            ConvertTo-CleanGraphPayload -Node $item
        }
        return , @($arr)
    }

    if ($Node -is [System.Collections.IDictionary]) {
        $clean = [ordered]@{}
        foreach ($entry in $Node.GetEnumerator()) {
            $k = [string]$entry.Key
            if (Test-SkipGraphProperty -Key $k -IsTopLevel $IsTopLevel.IsPresent) { continue }
            $clean[$k] = ConvertTo-CleanGraphPayload -Node $entry.Value
        }
        return [PSCustomObject]$clean
    }

    if ($Node -is [PSCustomObject]) {
        $clean = [ordered]@{}
        foreach ($p in $Node.PSObject.Properties) {
            $k = $p.Name
            if (Test-SkipGraphProperty -Key $k -IsTopLevel $IsTopLevel.IsPresent) { continue }
            $clean[$k] = ConvertTo-CleanGraphPayload -Node $p.Value
        }
        return [PSCustomObject]$clean
    }

    return $Node
}

function Import-PolicyFolder {
    param(
        [Parameter(Mandatory)][string]$FolderPath,
        [Parameter(Mandatory)][ValidateSet('SettingsCatalog', 'CompliancePolicies', 'DeviceConfiguration', 'UpdatePolicies', 'DriverUpdateProfiles')][string]$Category,
        [hashtable]$TokenReplacements = @{}
    )
    if (-not (Test-Path $FolderPath)) { return }

    $endpointMap = @{
        SettingsCatalog      = 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies'
        CompliancePolicies   = 'https://graph.microsoft.com/beta/deviceManagement/deviceCompliancePolicies'
        DeviceConfiguration  = 'https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations'
        UpdatePolicies       = 'https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations'
        DriverUpdateProfiles = 'https://graph.microsoft.com/beta/deviceManagement/windowsDriverUpdateProfiles'
    }
    $uri = $endpointMap[$Category]
    $nameProp = if ($Category -eq 'SettingsCatalog') { 'name' } else { 'displayName' }

    try {
        $existingItems = Invoke-GraphGetAll -Uri $uri
    } catch {
        $msg = "[$Category] Could not query endpoint $uri : $($_.Exception.Message)"
        Write-Warning $msg
        $Failures.Add($msg)
        return
    }

    $existingNames = @{}
    foreach ($item in $existingItems) {
        $n = Get-ItemPropertySafe $item $nameProp
        if ($n) { $existingNames[$n] = Get-ItemPropertySafe $item 'id' }
    }

    foreach ($file in (Get-ChildItem -Path $FolderPath -Filter '*.json' | Sort-Object Name)) {
        $rawText = Get-Content -Path $file.FullName -Raw
        foreach ($kv in $TokenReplacements.GetEnumerator()) {
            $rawText = $rawText.Replace($kv.Key, $kv.Value)
        }

        $parsed = $rawText | ConvertFrom-Json
        $policyTitle = $parsed.$nameProp

        if ($existingNames.ContainsKey($policyTitle)) {
            Write-Host "  [Skip Existing] $policyTitle" -ForegroundColor DarkGray
            continue
        }

        $payload = ConvertTo-CleanGraphPayload -Node $parsed -IsTopLevel

        # Compliance policies require ruleName on scheduledActionsForRule when POSTing
        if ($Category -eq 'CompliancePolicies' -and $payload.PSObject.Properties['scheduledActionsForRule']) {
            foreach ($rule in $payload.scheduledActionsForRule) {
                $rule.PSObject.Properties.Remove('id')
                if (-not $rule.ruleName) { $rule.ruleName = 'PasswordRequired' }
                foreach ($cfg in $rule.scheduledActionConfigurations) {
                    $cfg.PSObject.Properties.Remove('id')
                }
            }
        }

        if ($PSCmdlet.ShouldProcess($policyTitle, "Import $Category policy")) {
            try {
                $created = Invoke-GraphJson -Method POST -Uri $uri -Body $payload
                $cid = Get-ItemPropertySafe $created 'id'
                Write-Host "  [Imported] $policyTitle ($cid)" -ForegroundColor Green
            } catch {
                $msg = "[$Category] Failed '$policyTitle': $($_.Exception.Message)"
                Write-Warning "  $msg"
                $Failures.Add($msg)
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Main Execution
# ---------------------------------------------------------------------------
$requiredScopes = @(
    'DeviceManagementConfiguration.ReadWrite.All'
    'DeviceManagementManagedDevices.ReadWrite.All'
    'Group.ReadWrite.All'
)
if ($DeployAdminToolsScript) {
    $requiredScopes += 'DeviceManagementScripts.ReadWrite.All'
}
if ($DeployWindowsApp) {
    $requiredScopes += 'DeviceManagementApps.ReadWrite.All'
}
if ($DeployConditionalAccess) {
    $requiredScopes += 'Policy.Read.All'
    $requiredScopes += 'Policy.ReadWrite.ConditionalAccess'
}

$ctx = Get-MgContext
$missingScopes = if ($ctx) {
    $requiredScopes | Where-Object { $_ -notin $ctx.Scopes }
} else {
    $requiredScopes
}
if (-not $ctx -or $missingScopes) {
    Write-Host "Connecting to Microsoft Graph (requesting required scopes)..." -ForegroundColor Cyan
    Connect-MgGraph -Scopes $requiredScopes -NoWelcome
}

Write-Host "`n=== Step 1: Entra Security Groups & Intune Assignment Filters ===" -ForegroundColor Cyan
$grpPawAdmins  = Ensure-SecurityGroup $PawAdminsGroupName 'Cloud Admin accounts authorized to sign into Physical PAWs'
$grpPawDevices = Ensure-SecurityGroup $PawDevicesGroupName 'Physical Privileged Access Workstations (Production)'
$grpPawPilot   = Ensure-SecurityGroup $PawDevicesPilotGroupName 'Physical Privileged Access Workstations (Pilot Ring)'
$grpW365Users  = Ensure-SecurityGroup $W365UsersGroupName 'Standard productivity accounts assigned Windows 365 Cloud PCs'
$grpBreakGlass = Ensure-SecurityGroup $BreakGlassGroupName 'Emergency break-glass accounts excluded from Conditional Access'

$fltPaw  = Ensure-AssignmentFilter 'Filter-PAW-Devices' '(device.enrollmentProfileName -eq "PAW") or (device.deviceCategory -eq "PAW")' 'Matches physical Privileged Access Workstations'
$fltW365 = Ensure-AssignmentFilter 'Filter-W365-CloudPCs' '(device.model -startsWith "Cloud PC")' 'Matches Windows 365 Cloud PCs'

$pawAdminsId  = Get-ItemPropertySafe $grpPawAdmins 'id'
$pawAdminsSid = ConvertTo-EntraGroupSid -ObjectId $pawAdminsId
Write-Host "  Resolved $PawAdminsGroupName SID -> $pawAdminsSid" -ForegroundColor Cyan

if ($DeployPAW) {
    Write-Host "`n=== Step 2: Importing PAW v1.0 Baseline Policies ===" -ForegroundColor Cyan
    $pawIm = Join-Path $PawRoot 'IntuneManagement'
    $tokens = @{ '{{PAW_ADMINS_ENTRA_SID}}' = $pawAdminsSid }

    foreach ($cat in @('SettingsCatalog', 'CompliancePolicies', 'DeviceConfiguration', 'UpdatePolicies', 'DriverUpdateProfiles')) {
        Write-Host "-- Category: $cat --" -ForegroundColor DarkCyan
        Import-PolicyFolder -FolderPath (Join-Path $pawIm $cat) -Category $cat -TokenReplacements $tokens
    }
}

if ($DeployWindows365) {
    Write-Host "`n=== Step 3: Importing Windows 365 v1.1 Baseline Policies ===" -ForegroundColor Cyan
    $w365Im = Join-Path $W365Root 'IntuneManagement'
    foreach ($cat in @('SettingsCatalog', 'CompliancePolicies')) {
        Write-Host "-- Category: $cat --" -ForegroundColor DarkCyan
        Import-PolicyFolder -FolderPath (Join-Path $w365Im $cat) -Category $cat
    }
}

if ($DeployAdminToolsScript) {
    Write-Host "`n=== Step 4: Uploading PAW Admin Tooling Platform Script ===" -ForegroundColor Cyan
    $scriptPath = Join-Path $PSScriptRoot 'Install-PAWAdminTools.ps1'
    $scriptName = 'PAW - OIB - Provision PowerShell 7 and M365 Modules - v1.0'
    try {
        $existingScripts = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts'
        if ($existingScripts | Where-Object { (Get-ItemPropertySafe $_ 'displayName') -eq $scriptName }) {
            Write-Host "  [Skip Existing] $scriptName" -ForegroundColor DarkGray
        } elseif ($PSCmdlet.ShouldProcess($scriptName, 'Upload Intune Platform Script (SYSTEM, 64-bit)')) {
            $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((Get-Content $scriptPath -Raw)))
            $scriptBody = @{
                displayName           = $scriptName
                description           = 'Installs PowerShell 7 (x64) and M365 Admin modules in AllUsers (Program Files) so standard-user PAW admins can use them under AppLocker.'
                fileName              = 'Install-PAWAdminTools.ps1'
                scriptContent         = $b64
                runAsAccount          = 'system'
                enforceSignatureCheck = $false
                runAs32Bit            = $false
                roleScopeTagIds       = @('0')
            }
            $createdScript = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts' -Body $scriptBody
            Write-Host "  [Uploaded] $scriptName ($(Get-ItemPropertySafe $createdScript 'id'))" -ForegroundColor Green
        }
    } catch {
        $msg = "[PlatformScript] Failed '$scriptName': $($_.Exception.Message)"
        Write-Warning "  $msg"
        $Failures.Add($msg)
    }
}

if ($DeployWindowsApp) {
    Write-Host "`n=== Step 5: Provisioning Windows App (Store ID 9N1F85V9T8BN) for W365 Access ===" -ForegroundColor Cyan
    try {
        $existingApps = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps'
        $winApp = $existingApps | Where-Object {
            (Get-ItemPropertySafe $_ 'packageIdentifier') -eq '9N1F85V9T8BN' -or
            ((Get-ItemPropertySafe $_ '@odata.type') -eq '#microsoft.graph.winGetApp' -and (Get-ItemPropertySafe $_ 'displayName') -eq 'Windows App')
        } | Select-Object -First 1

        if ($winApp) {
            Write-Host "  [Skip Existing] Windows App ($(Get-ItemPropertySafe $winApp 'id'))" -ForegroundColor DarkGray
        } elseif ($PSCmdlet.ShouldProcess('Windows App (9N1F85V9T8BN)', 'Create Intune New Microsoft Store App')) {
            $appBody = @{
                '@odata.type'       = '#microsoft.graph.winGetApp'
                displayName         = 'Windows App'
                description         = 'Connects PAW administrators to their separate Windows 365 Cloud PC for day-to-day productivity.'
                publisher           = 'Microsoft Corporation'
                packageIdentifier   = '9N1F85V9T8BN'
                isFeatured          = $false
                installExperience   = @{
                    '@odata.type' = '#microsoft.graph.winGetAppInstallExperience'
                    runAsAccount  = 'system'
                }
                roleScopeTagIds     = @('0')
            }
            try {
                $createdApp = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps' -Body $appBody
            } catch {
                $appBody['repositoryType'] = 'microsoftStore'
                $createdApp = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps' -Body $appBody
            }
            Write-Host "  [Created App] Windows App ($(Get-ItemPropertySafe $createdApp 'id'))" -ForegroundColor Green
        }
    } catch {
        $msg = "[WindowsApp] Failed creating Windows App (9N1F85V9T8BN) via Graph: $($_.Exception.Message). You can also add 'Windows App' directly via Intune > Apps > Microsoft Store app (new)."
        Write-Warning "  $msg"
        $Failures.Add($msg)
    }
}

if ($DeployConditionalAccess) {
    Write-Host "`n=== Step 6: Creating Report-Only Conditional Access Policies ===" -ForegroundColor Cyan
    $caDir = Join-Path $PawRoot 'ConditionalAccess'
    try {
        $existingCa = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
        $caByName = @{}
        foreach ($p in $existingCa) {
            $dn = Get-ItemPropertySafe $p 'displayName'
            if ($dn) { $caByName[$dn] = Get-ItemPropertySafe $p 'id' }
        }

        $phishStrengthId = '00000000-0000-0000-0000-000000000004'
        try {
            $strengths = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies'
            $phishMatch = $strengths | Where-Object { (Get-ItemPropertySafe $_ 'displayName') -match 'Phishing-resistant' } | Select-Object -First 1
            if ($phishMatch) {
                $phishStrengthId = Get-ItemPropertySafe $phishMatch 'id'
            }
        } catch {
            Write-Verbose "Using default Phishing-resistant MFA Authentication Strength ID ($phishStrengthId)"
        }

        $caTokens = @{
            '{{SG_PAW_ADMINS_ID}}'                     = (Get-ItemPropertySafe $grpPawAdmins 'id')
            '{{SG_W365_USERS_ID}}'                     = (Get-ItemPropertySafe $grpW365Users 'id')
            '{{SG_BREAKGLASS_ADMINS_ID}}'              = (Get-ItemPropertySafe $grpBreakGlass 'id')
            '{{PHISHING_RESISTANT_AUTH_STRENGTH_ID}}'  = $phishStrengthId
        }

        foreach ($caFile in (Get-ChildItem -Path $caDir -Filter '*.json' | Sort-Object Name)) {
            $rawCa = Get-Content -Path $caFile.FullName -Raw
            foreach ($kv in $caTokens.GetEnumerator()) {
                $rawCa = $rawCa.Replace($kv.Key, $kv.Value)
            }
            $caObj = $rawCa | ConvertFrom-Json
            if ($caByName.ContainsKey($caObj.displayName)) {
                Write-Host "  [Skip Existing] $($caObj.displayName)" -ForegroundColor DarkGray
                continue
            }
            if ($PSCmdlet.ShouldProcess($caObj.displayName, 'Create Conditional Access Policy (Report-Only)')) {
                try {
                    $createdCa = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -Body $caObj
                    Write-Host "  [Created Report-Only CA] $($caObj.displayName) ($(Get-ItemPropertySafe $createdCa 'id'))" -ForegroundColor Green
                } catch {
                    $msg = "[ConditionalAccess] Failed '$($caObj.displayName)': $($_.Exception.Message)"
                    Write-Warning "  $msg"
                    $Failures.Add($msg)
                }
            }
        }
    } catch {
        $msg = "[ConditionalAccess] Could not query Conditional Access policies: $($_.Exception.Message)"
        Write-Warning "  $msg"
        $Failures.Add($msg)
    }
}

if ($Failures.Count -gt 0) {
    Write-Host "`nCompleted with $($Failures.Count) warning(s):" -ForegroundColor Yellow
    foreach ($f in $Failures) {
        Write-Host "  - $f" -ForegroundColor Yellow
    }
} else {
    Write-Host "`nDeployment run complete with 0 errors. Review imported policies and Pilot assignments in Intune before moving to Enforced." -ForegroundColor Cyan
}
