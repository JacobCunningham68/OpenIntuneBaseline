# OpenIntuneBaseline - Privileged Access Workstation (PAW) v1.0

This folder provides a standalone **Microsoft 365 Clean-Source Privileged Access Workstation (PAW)** baseline built on **OpenIntuneBaseline Windows v4.0.1**, designed to pair with **Windows 365 Enterprise (`WINDOWS365` v1.1 + `WINDOWS` v4.0.1)** for day-to-day user productivity.

---

## 1. Operating Model (Two Identities, Two Environments)

| Environment | Hardware / Host | Signed-In Identity | Permitted Workloads |
| :--- | :--- | :--- | :--- |
| **Physical PAW Host** (`PAW/` v1.0) | Dedicated Windows 11 Enterprise physical laptop/desktop (TPM 2.0, UEFI Secure Boot, HVCI/VBS) | **Cloud Admin Account** (`admin@tenant`) with **WHfB (8+ digit PIN) or FIDO2 security key** (standard local user — zero human local admins) | • Hardened Microsoft Edge (allowlisted M365 & Azure admin portals + MS Learn only)<br>• PowerShell 7 + M365 Admin modules (`Microsoft.Graph`, `Microsoft.Entra`, `ExchangeOnlineManagement`, `MicrosoftTeams`)<br>• **Windows App** (to connect to W365) |
| **Windows 365 Cloud PC** (`WINDOWS/` v4.0.1 + `WINDOWS365/` v1.1) | Windows 365 Enterprise Cloud PC | **Standard Productivity Account** (`user@tenant`) signed into **Windows App** | • Outlook, Microsoft Teams (with audio/mic/webcam redirection), Office apps, OneDrive, general web browsing |

### Boundary Protections Between PAW and Windows 365
* **Clipboard**: `PAW -> W365` paste is permitted; **`W365 -> PAW` clipboard transfer is blocked** so untrusted content or links from email/Teams/web inside W365 cannot cross back onto the PAW.
* **Storage & USB**: Local drive, COM, LPT, and Plug-and-Play redirection into W365 are **blocked** (preventing W365 from accessing the PAW disk or capturing FIDO2 security keys plugged into the PAW). Physical USB mass storage, WPD/MTP phones, and optical media are **blocked** on the PAW while USB HID peripherals (FIDO2 keys, headsets, webcams, mice/keyboards) remain active.

---

## 2. Key Hardening Controls Over Standard OIB (`WINDOWS` v4.0.1)

1. **Zero Standing Local Admin + Tight LAPS**:
   * Retains OIB's `Replace` (`add_restrict`) local `Administrators` policy (`WLapsAdmin` only), automatically stripping Entra Global Administrators and Device Administrators out of local admin on the PAW.
   * Tightens Windows LAPS password rotation to **1 day** with a **1-hour post-authentication reset and forced logoff**.
2. **Console & Network Logon Isolation (`User Rights`)**:
   * `Allow log on locally` removes generic `Users` (`*S-1-5-32-545`) and restricts console sign-in strictly to `SG-PAW-Admins` (`S-1-12-1-...` SID injected automatically by `Deploy-PAWBaseline.ps1`) + local `Administrators` (`WLapsAdmin`), preventing admins from accidentally signing into the PAW console with their standard productivity account.
   * Inbound Remote Desktop (`AllowUsersToConnectRemotely = 0` + `Deny log on through Remote Desktop Services` includes `Users`) and local firewall rule merging (`AllowLocalPolicyMerge = False` across **Domain, Private, and Public** profiles) block unsolicited inbound connections on any network.
3. **Device-Scoped Admin-Only Microsoft Edge**:
   * `URLBlocklist = ["*"]` with an explicit `URLAllowlist` for M365/Entra/Intune/Defender/Purview/Exchange/Teams/Azure/Windows 365 portals, Microsoft auth/SSO endpoints, `http://localhost` / `http://127.0.0.1` (for interactive `Connect-MgGraph` / `Connect-ExchangeOnline` OAuth loopback), `powershellgallery.com`, and `learn.microsoft.com`.
   * Edge **Enhanced Security Mode = Strict**, Cloud Sync **Disabled**, Password Manager **Disabled**, InPrivate & Guest modes **Disabled**, all browser extensions **Blocked** (`*`), and an `M365 PAW Portals` managed favorites bar pre-populated.
4. **AppLocker Application & Script Control (`Audit Mode` + `Enforced`)**:
   * Restricts `.exe` and `.msi` execution to `%WINDIR%` and `%PROGRAMFILES%` (blocking binaries in `%USERPROFILE%`, `%LOCALAPPDATA%`, `Downloads`, and `%TEMP%`).
   * Restricts PowerShell/scripts to `%PROGRAMFILES%`, `%WINDIR%`, and `O=MICROSOFT CORPORATION` publisher-signed scripts while `Scripts/Install-PAWAdminTools.ps1` installs **PowerShell 7** and M365 modules machine-wide into `C:\Program Files\PowerShell\Modules` (`AllUsers`).
   * Allows signed MSIX/Appx packages so **Windows App** and **Company Portal** run cleanly while user Store/WinGet installs remain blocked.
5. **5-Minute Session Lock, No ARSO, Immediate BitLocker & MDE Risk Compliance**:
   * 5-minute (`300`s) inactivity lock, Automatic Restart Sign-On **Disabled**, zero-hour BitLocker compliance grace period, and an MDE **Machine Risk Score (`<= Low`)** compliance policy.

---

## 3. Intune Assignment & Filter Matrix

To ensure `PAW/` policies never conflict with standard `WINDOWS/` policies assigned to your Windows 365 Cloud PCs, use the Intune Assignment Filters created by `Deploy-PAWBaseline.ps1`:

| Policy Set | Target Group | Assignment Filter | Notes |
| :--- | :--- | :--- | :--- |
| **`PAW/` Device Policies (`- D -`), Compliance, WUfB, `Install-PAWAdminTools.ps1`, Windows App** | `SG-PAW-Devices` *(or `SG-PAW-Devices-Pilot`)* | **Include** `Filter-PAW-Devices` | Autopilot profile named `PAW` or Device Category `PAW`. Assign **either** `ASR (Audit)` **or** `ASR (Enforced)`, and **either** `AppLocker (Audit Mode)` **or** `AppLocker (Enforced)`—never both simultaneously. |
| **`PAW/` User Policies (`- U -`: Store, Copilot, Compliance)** | `SG-PAW-Admins` | **Include** `Filter-PAW-Devices` | Scoping with `Filter-PAW-Devices` ensures user-targeted policies only evaluate on PAW hardware. |
| **`WINDOWS/` v4.0.1 Policies** *(except BitLocker)* | `All Devices` / `SG-W365-Users` | **Include** `Filter-W365-CloudPCs` *(or **Exclude** `Filter-PAW-Devices`)* | Exclude `Win - OIB - ES - Encryption - D - BitLocker (OS Disk) - v3.7` and `Win - OIB - CP - Device Health - U - BitLocker - v4.0` from `Filter-W365-CloudPCs`. |
| **`WINDOWS365/` v1.1 Policies** | `All Cloud PCs` / `SG-W365-Users` | **Include** `Filter-W365-CloudPCs` | Enforces W365 connectivity, blocks W365->PAW clipboard & drive/PnP redirection, and allows audio/mic/webcam for Teams. |

---

## 4. Deployment & Rollout Steps

### Step 1: Preview with `-WhatIf`
```powershell
pwsh -File ./PAW/Scripts/Deploy-PAWBaseline.ps1 `
    -DeployPAW `
    -DeployWindows365 `
    -DeployAdminToolsScript `
    -DeployWindowsApp `
    -DeployConditionalAccess `
    -WhatIf
```

### Step 2: Import into Tenant
```powershell
pwsh -File ./PAW/Scripts/Deploy-PAWBaseline.ps1 `
    -DeployPAW `
    -DeployWindows365 `
    -DeployAdminToolsScript `
    -DeployWindowsApp `
    -DeployConditionalAccess
```

### Step 3: Populate Groups & Autopilot Profile
1. Add your emergency break-glass accounts to **`SG-BreakGlass-Admins`**.
2. Add your Cloud Admin accounts to **`SG-PAW-Admins`** and your standard day-to-day productivity accounts to **`SG-W365-Users`**.
3. Create a Windows Autopilot deployment profile named **`PAW`** (Microsoft Entra Joined, User account type = **Standard**, Pre-provisioning = **Allowed**).
4. Assign all `PAW/` policies (starting with `ASR Rules (Audit Mode)` and `AppLocker (Audit Mode)`) + `Install-PAWAdminTools.ps1` + `Windows App` to `SG-PAW-Devices-Pilot`.

### Step 4: Onboard a PAW & Validate W365 Workflow
1. Issue a **Temporary Access Pass (TAP)** for the Cloud Admin account (`admin@tenant`) and complete Autopilot OOBE via Web Sign-In, registering **Windows Hello for Business** (8+ digit PIN) and/or a **FIDO2 security key**.
2. Verify `pwsh` launches with `Microsoft.Graph`, `Microsoft.Entra`, `ExchangeOnlineManagement`, and `MicrosoftTeams` available under `C:\Program Files\PowerShell\Modules`, and verify Edge allows M365/Azure portals while blocking general websites.
3. Launch **Windows App**, sign in with the **standard productivity account (`user@tenant`)**, connect to the Windows 365 Cloud PC, and verify Teams audio/webcam work while copying text from W365 back to the PAW is blocked.
4. Once validated, switch pilot/production assignments from `(Audit Mode)` to **`ASR Rules (Enforced)`** and **`AppLocker (Enforced)`**, and switch the three `CA - PAW - *` Conditional Access policies from **Report-Only** to **On**.
