# OIB Privileged Access Workstation (PAW) Change Log

## PAW v1.0 - 2026-12-02 - M365 Clean-Source PAW Edition
Initial standalone PAW release derived from OpenIntuneBaseline Windows v4.0.1 for Microsoft 365 Cloud Administration paired with Windows 365 Cloud PCs.

### Added
* **Application Control (`PAW - OIB - DC - Application Control - D - AppLocker (Audit Mode / Enforced) - v1.0`)**: OMA-URI AppLocker policies locking EXE, MSI, and Script execution to `%WINDIR%`, `%PROGRAMFILES%`, and Microsoft-signed scripts while permitting signed MSIX apps (`Windows App`, `Company Portal`).
* **Removable Storage Lockdown (`PAW - OIB - SC - Device Security - D - Removable Storage - v1.0`)**: Blocks Read/Write/Execute on USB mass storage, WPD/MTP portable devices, CD/DVD, and Floppy drives while preserving USB HID FIDO2 security keys, headsets, and webcams.
* **MDE Threat Compliance (`PAW - OIB - CP - Defender - U - Machine Risk Score - v1.0`)**: Requires Microsoft Defender for Endpoint Machine Risk Score `<= Low` with immediate non-compliance.
* **Automation & Conditional Access**:
  * `PAW/Scripts/Install-PAWAdminTools.ps1`: SYSTEM provisioning script for PowerShell 7 (x64) and `AllUsers` M365 PowerShell modules.
  * `PAW/Scripts/Deploy-PAWBaseline.ps1`: Microsoft Graph deployment script for groups, Intune filters, Entra group SID injection, policies, Windows App, and Report-Only Conditional Access policies.
  * `PAW/ConditionalAccess/`: Three Conditional Access templates enforcing PAW + Phishing-Resistant MFA for admin portals, blocking admin sign-ins on non-PAW endpoints, and requiring compliant hosts for Windows 365.

### Hardened vs. Windows v4.0.1
* **Edge Admin-Only Browser**: Converted Edge policies to Device scope (`D`); set `URLBlocklist = ["*"]` + M365/Azure admin portal & OAuth `URLAllowlist`; enforced `EnhanceSecurityMode = Strict`; disabled Sync, Password Manager, InPrivate, Guest mode, Edge Workspaces, and all extensions (`*`).
* **Authentication & WHfB**: Minimum PIN length raised to `8`, PIN recovery disabled, FIDO2 security keys enabled (`EnableSecurityKeyForSignin = 1`), Automatic Restart Sign-On (ARSO) disabled.
* **User Rights & LAPS**: `Allow log on locally` restricted to `SG-PAW-Admins` Entra SID + local `Administrators` (blocking standard user console logon); inbound Remote Desktop disabled; 1-day LAPS rotation.
* **Firewall & Lock Timeout**: Disabled local firewall/IPsec rule merging across Domain and Private profiles (matching Public); shortened inactivity lock timeout to 5 minutes (`300`s); zero-hour BitLocker compliance grace period.
* **Removed Productivity Attack Surface**: Omitted Microsoft Office, Microsoft OneDrive, Cloud Kerberos Trust, Personal Data Encryption, and Windows Spotlight policies.
