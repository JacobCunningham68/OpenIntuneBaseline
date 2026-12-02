<#
.SYNOPSIS
    Provisions PowerShell 7 and M365 Administration PowerShell modules machine-wide on Physical PAWs.

.DESCRIPTION
    Intended to be deployed via Microsoft Intune (Devices > Scripts and remediations > Platform scripts)
    with:
      - Run this script using the logged on credentials: No (SYSTEM)
      - Enforce script signature check: No (or sign with internal PKI)
      - Run script in 64-bit PowerShell Host: Yes

    Why SYSTEM / AllUsers scope is critical on a PAW:
    Cloud Admins run as standard local users on the PAW under strict AppLocker enforcement.
    Installing PowerShell 7 into 'C:\Program Files\PowerShell\7' and M365 modules into
    'C:\Program Files\PowerShell\Modules' (AllUsers scope) allows standard-user admins to import
    and use them cleanly while AppLocker blocks untrusted script execution in user-writable folders.
#>
[CmdletBinding()]
param(
    [switch]$IncludeFullGraphModule
)

$ErrorActionPreference = 'Stop'
$LogDir  = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
$LogFile = Join-Path $LogDir 'PAW-AdminTools.log'

if (-not (Test-Path $LogDir)) {
    New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
}

Start-Transcript -Path $LogFile -Append | Out-Null

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
    Write-Output "[$(Get-Date -Format o)] Starting PAW Admin Tooling provisioning..."

    # 1. Install or Update PowerShell 7 (x64 MSI with Microsoft Update enabled and WinRM/PSRP disabled)
    $pwshExe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    if (-not (Test-Path $pwshExe)) {
        Write-Output "Installing latest PowerShell 7 (x64)..."
        $releaseApi = 'https://api.github.com/repos/PowerShell/PowerShell/releases/latest'
        $release    = Invoke-RestMethod -Uri $releaseApi -UseBasicParsing
        $msiAsset   = $release.assets | Where-Object { $_.name -match '^PowerShell-\d+\.\d+\.\d+-win-x64\.msi$' } | Select-Object -First 1
        if (-not $msiAsset) {
            throw "Could not locate PowerShell x64 MSI asset from latest release."
        }

        $msiPath = Join-Path $env:TEMP $msiAsset.name
        Invoke-WebRequest -Uri $msiAsset.browser_download_url -OutFile $msiPath -UseBasicParsing

        # ENABLE_PSRP=0 ensures inbound PowerShell remoting stays disabled on the PAW
        # USE_MU=1 ENABLE_MU=1 opts PowerShell 7 into automatic patching via Windows Update for Business
        $msiArgs = @(
            '/i', "`"$msiPath`"",
            '/qn', '/norestart',
            'ADD_EXPLORER_CONTEXT_MENU_OPENPOWERSHELL=1',
            'ADD_FILE_CONTEXT_MENU_RUNPOWERSHELL=0',
            'ENABLE_PSRP=0',
            'REGISTER_MANIFEST=1',
            'USE_MU=1',
            'ENABLE_MU=1'
        )
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
        Remove-Item -Path $msiPath -Force -ErrorAction SilentlyContinue
        if ($proc.ExitCode -notin @(0, 3010)) {
            throw "PowerShell 7 MSI installation failed with exit code $($proc.ExitCode)."
        }
        Write-Output "PowerShell 7 installed successfully."
    } else {
        Write-Output "PowerShell 7 already present at $pwshExe."
    }

    # 2. Install / Update M365 Administration Modules into AllUsers (C:\Program Files\PowerShell\Modules)
    $modules = @(
        'Microsoft.Graph.Authentication'
        'Microsoft.Graph.Users'
        'Microsoft.Graph.Groups'
        'Microsoft.Graph.Identity.DirectoryManagement'
        'Microsoft.Graph.Identity.SignIns'
        'Microsoft.Graph.Identity.Governance'
        'Microsoft.Graph.DeviceManagement'
        'Microsoft.Graph.DeviceManagement.Administration'
        'Microsoft.Graph.DeviceManagement.Enrolment'
        'Microsoft.Entra'
        'ExchangeOnlineManagement'
        'MicrosoftTeams'
    )
    if ($IncludeFullGraphModule) {
        $modules += 'Microsoft.Graph'
    }

    $moduleListLiteral = ($modules | ForEach-Object { "'$_'" }) -join ', '
    $pwshBootstrap = @"
`$ErrorActionPreference = 'Stop'
Set-PSResourceRepository -Name 'PSGallery' -Trusted
`$targetModules = @($moduleListLiteral)
foreach (`$mod in `$targetModules) {
    `$installed = Get-InstalledPSResource -Name `$mod -Scope AllUsers -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not `$installed) {
        Write-Output "Installing `$mod (AllUsers)..."
        Install-PSResource -Name `$mod -Scope AllUsers -Repository PSGallery -TrustRepository -Quiet -AcceptLicense
    } else {
        Write-Output "Module `$mod (`$(`$installed.Version)) already installed in AllUsers."
    }
}
"@

    & $pwshExe -NoProfile -NonInteractive -Command $pwshBootstrap
    if ($LASTEXITCODE -ne 0) {
        throw "pwsh module provisioning returned non-zero exit code $LASTEXITCODE."
    }

    # 3. Configure read-only AllUsersAllHosts PAW banner profile in C:\Program Files\PowerShell\7\Profile.ps1
    $pawProfilePath = Join-Path $env:ProgramFiles 'PowerShell\7\Profile.ps1'
    $pawProfileContent = @'
# M365 Privileged Access Workstation (PAW) - Managed Admin Shell Profile
$Host.UI.RawUI.WindowTitle = "PAW Admin Shell (PS $($PSVersionTable.PSVersion)) - $env:USERNAME@$env:COMPUTERNAME"
Write-Host "[PAW] M365 Privileged Access Workstation Shell" -ForegroundColor Cyan
Write-Host "      Use Cloud Admin credentials ONLY here. Launch Windows App for day-to-day W365 work.`n" -ForegroundColor DarkGray
'@
    Set-Content -Path $pawProfilePath -Value $pawProfileContent -Encoding UTF8 -Force

    Write-Output "[$(Get-Date -Format o)] PAW Admin Tooling provisioning completed successfully."
    exit 0
} catch {
    Write-Error "PAW Admin Tooling provisioning failed: $_"
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
