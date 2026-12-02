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
    ./PAW/Scripts/Deploy-PAWBaseline.ps1 -DeployPAW -DeployWindows365 -DeployAdminToolsScript -DeployWindowsApp -WhatIf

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

function Ensure-SecurityGroup ([string]$DisplayName, [string]$Description) {
    $escaped = $DisplayName.Replace("'", "''")
    $existing = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$escaped'&`$select=id,displayName"
    if ($existing.value.Count -gt 0) {
        Write-Host "  [Group Exists] $DisplayName ($($existing.value[0].id))" -ForegroundColor DarkGray
        return $existing.value[0]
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
        Write-Host "  [Group Created] $DisplayName ($($created.id))" -ForegroundColor Green
        return $created
    }
    return @{ id = '00000000-0000-0000-0000-000000000000'; displayName = $DisplayName }
}

function Ensure-AssignmentFilter ([string]$DisplayName, [string]$Rule, [string]$Description) {
    $existing = Invoke-GraphJson -Method GET -Uri 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters'
    $match = $existing.value | Where-Object { $_.displayName -eq $DisplayName } | Select-Object -First 1
    if ($match) {
        Write-Host "  [Filter Exists] $DisplayName ($($match.id))" -ForegroundColor DarkGray
        return $match
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, "Create Intune Assignment Filter: $Rule")) {
        $body = @{
            displayName = $DisplayName
            description = $Description
            platform    = 'windows10AndLater'
            rule        = $Rule
            roleScopeTags = @('0')
        }
        $created = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters' -Body $body
        Write-Host "  [Filter Created] $DisplayName ($($created.id))" -ForegroundColor Green
        return $created
    }
    return @{ id = '00000000-0000-0000-0000-000000000000'; displayName = $DisplayName }
}

function ConvertTo-CleanGraphPayload ([object]$Node, [switch]$IsTopLevel) {
    if ($null -eq $Node) { return $null }

    if ($Node -is [System.Collections.IList]) {
        $arr = foreach ($item in $Node) {
            ConvertTo-CleanGraphPayload -Node $item
        }
        return , @($arr)
    }

    if ($Node -is [PSCustomObject] -or $Node -is [System.Collections.IDictionary]) {
        $clean = [ordered]@{}
        $props = if ($Node -is [System.Collections.IDictionary]) { $Node.GetEnumerator() } else { $Node.PSObject.Properties }

        foreach ($p in $props) {
            $k = $p.Name ?? $p.Key
            $v = $p.Value

            # Strip Graph export metadata, navigation links, and read-only server properties
            if ($k -match '^#microsoft\.graph\.') { continue }
            if ($k -match '@odata\.(context|id|editLink|associationLink|navigationLink)$') { continue }
            if ($k -in @('assignments', 'groupAssignments', 'deviceStatuses', 'userStatuses', 'deviceStatusOverview', 'userStatusOverview', 'deviceSettingStateSummaries', 'driverInventories')) { continue }
            if ($k -match '^(createdDateTime|lastModifiedDateTime|supportsScopeTags|version|settingCount|creationSource|priorityMetaData|inventorySyncStatus|deviceReporting|newUpdates)(\@odata\.type)?$') { continue }
            if ($IsTopLevel -and $k -eq 'id') { continue }

            $clean[$k] = ConvertTo-CleanGraphPayload -Node $v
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

    $existingResp = Invoke-GraphJson -Method GET -Uri "$uri`?`$top=999"
    $existingNames = @{}
    foreach ($item in $existingResp.value) {
        $n = $item.$nameProp
        if ($n) { $existingNames[$n] = $item.id }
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
            $created = Invoke-GraphJson -Method POST -Uri $uri -Body $payload
            Write-Host "  [Imported] $policyTitle ($($created.id))" -ForegroundColor Green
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
if ($DeployWindowsApp -or $DeployAdminToolsScript) {
    $requiredScopes += 'DeviceManagementApps.ReadWrite.All'
}
if ($DeployConditionalAccess) {
    $requiredScopes += 'Policy.Read.All'
    $requiredScopes += 'Policy.ReadWrite.ConditionalAccess'
}

$ctx = Get-MgContext
if (-not $ctx) {
    Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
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

$pawAdminsSid = ConvertTo-EntraGroupSid -ObjectId $grpPawAdmins.id
Write-Host "  Resolved $PawAdminsGroupName SID -> $pawAdminsSid" -ForegroundColor Cyan

if ($DeployPAW) {
    Write-Host "`n=== Step 2: Importing PAW v1.0 Baseline Policies ===" -ForegroundColor Cyan
    $pawIm = Join-Path $PawRoot 'IntuneManagement'
    $tokens = @{ '{{PAW_ADMINS_ENTRA_SID}}' = $pawAdminsSid }

    foreach ($cat in @('SettingsCatalog', 'CompliancePolicies', 'DeviceConfiguration', 'UpdatePolicies', 'DriverUpdateProfiles')) {
        Import-PolicyFolder -FolderPath (Join-Path $pawIm $cat) -Category $cat -TokenReplacements $tokens
    }
}

if ($DeployWindows365) {
    Write-Host "`n=== Step 3: Importing Windows 365 v1.1 Baseline Policies ===" -ForegroundColor Cyan
    $w365Im = Join-Path $W365Root 'IntuneManagement'
    foreach ($cat in @('SettingsCatalog', 'CompliancePolicies')) {
        Import-PolicyFolder -FolderPath (Join-Path $w365Im $cat) -Category $cat
    }
}

if ($DeployAdminToolsScript) {
    Write-Host "`n=== Step 4: Uploading PAW Admin Tooling Platform Script ===" -ForegroundColor Cyan
    $scriptPath = Join-Path $PSScriptRoot 'Install-PAWAdminTools.ps1'
    $scriptName = 'PAW - OIB - Provision PowerShell 7 and M365 Modules - v1.0'
    $existingScripts = Invoke-GraphJson -Method GET -Uri 'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts'
    if ($existingScripts.value | Where-Object { $_.displayName -eq $scriptName }) {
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
        Write-Host "  [Uploaded] $scriptName ($($createdScript.id))" -ForegroundColor Green
    }
}

if ($DeployWindowsApp) {
    Write-Host "`n=== Step 5: Provisioning Windows App (Store ID 9N1F85V9T8BN) for W365 Access ===" -ForegroundColor Cyan
    $appsResp = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps?`$filter=isof('microsoft.graph.winGetApp')"
    $winApp = $appsResp.value | Where-Object { $_.packageIdentifier -eq '9N1F85V9T8BN' } | Select-Object -First 1
    if ($winApp) {
        Write-Host "  [Skip Existing] Windows App ($($winApp.id))" -ForegroundColor DarkGray
    } elseif ($PSCmdlet.ShouldProcess('Windows App (9N1F85V9T8BN)', 'Create Intune New Microsoft Store App')) {
        $appBody = @{
            '@odata.type'       = '#microsoft.graph.winGetApp'
            displayName         = 'Windows App'
            description         = 'Connects PAW administrators to their separate Windows 365 Cloud PC for day-to-day productivity.'
            publisher           = 'Microsoft Corporation'
            packageIdentifier   = '9N1F85V9T8BN'
            installExperience   = @{ runAsAccount = 'system' }
            roleScopeTagIds     = @('0')
        }
        $createdApp = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps' -Body $appBody
        Write-Host "  [Created App] Windows App ($($createdApp.id))" -ForegroundColor Green
    }
}

if ($DeployConditionalAccess) {
    Write-Host "`n=== Step 6: Creating Report-Only Conditional Access Policies ===" -ForegroundColor Cyan
    $caDir = Join-Path $PawRoot 'ConditionalAccess'
    $existingCa = Invoke-GraphJson -Method GET -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
    $caByName = @{}
    foreach ($p in $existingCa.value) { $caByName[$p.displayName] = $p.id }

    $caTokens = @{
        '{{SG_PAW_ADMINS_ID}}'       = $grpPawAdmins.id
        '{{SG_W365_USERS_ID}}'       = $grpW365Users.id
        '{{SG_BREAKGLASS_ADMINS_ID}}' = $grpBreakGlass.id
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
            $createdCa = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -Body $caObj
            Write-Host "  [Created Report-Only CA] $($caObj.displayName) ($($createdCa.id))" -ForegroundColor Green
        }
    }
}

Write-Host "`nDeployment run complete. Review imported policies and Pilot assignments in Intune before moving to Enforced." -ForegroundColor Cyan
