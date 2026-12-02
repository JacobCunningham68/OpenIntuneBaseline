# OpenIntuneBaseline - Windows 365

## Intended Use-Case
The baseline has been designed for, and tested on the following:

### Device:
* Windows 11 Enterprise 24H2 / 26H2 Gallery Image
* W365 Provisioning Policy configuration:
    * License Type - Enterprise
    * Join Type - Microsoft Entra Joined
    * Network - Microsoft Hosted Network
    * Use Microsoft Entra single sign-on - Yes

### User:
* Cloud-Only or Hybrid Identity with Entra ID as IdP
* MFA configured via Conditional Access
* User is not an Administrator

### Licensing:
* M365 Business Premium or M365 E5/A5, or M365 E3/A3 + MDE P1/P2 
<br>**OR**:
    * Entra ID P1 or P2
    * Office 365 E3/E5, A3/A5 or F3
    * Intune P1
    * Defender for Business or Endpoint P1/P2
* An appropriate Windows 365 Enterprise SKU

Access to the W365 host has been tested using the Windows App via a client also running the Windows OIB.

> [!NOTE]
> The Windows 365 OIB is designed to work as **an addition** to the [Windows OIB](/WINDOWS) (v4.0.1+). Assign the W365 Cloud PC all Windows OIB v4.0.1 policies **with the exception of BitLocker** (since Cloud PC virtual disks are encrypted at the host storage layer rather than via guest OS BitLocker):
> * `Win - OIB - ES - Encryption - D - BitLocker (OS Disk) - v3.7`
> * `Win - OIB - CP - Device Health - U - BitLocker - v4.0`
>
> Use an Intune Assignment Filter such as `Filter-W365-CloudPCs` (`(device.model -startsWith "Cloud PC")`) to exclude those two BitLocker policies on Cloud PCs. When pairing Windows 365 as the day-to-day productivity desktop accessed from a physical **Privileged Access Workstation ([PAW](/PAW))**, sign into **Windows App** on the PAW using your **standard productivity account** (`user@tenant`), never your Cloud Admin account.

> [!WARNING]
> The Windows 365 OIB is not designed to protect corporate data if accessed via a **non-corporate** device.

---

## Importing the Baseline:
Please reference [Importing the Baseline](https://github.com/SkipToTheEndpoint/OpenIntuneBaseline/wiki#importing-the-baseline) for information.

---

## Baseline Security Posture
Primary information regarding adherence to security frameworks can be found in the main [README](https://github.com/SkipToTheEndpoint/OpenIntuneBaseline/wiki#security-framework-adherence).

The Windows 365 OIB has been created with the following Microsoft documentation as guidance:
* https://learn.microsoft.com/en-us/windows-365/enterprise/configure-single-sign-on
* https://learn.microsoft.com/en-us/windows-365/enterprise/security-guidelines
* https://learn.microsoft.com/en-us/windows-365/enterprise/manage-rdp-device-redirections
* https://learn.microsoft.com/en-us/windows-365/enterprise/rdp-shortpath-public-networks

### Included Settings (v1.1)
* Connectivity configuration (UDP/TCP Shortpath, High encryption, RPC security, disconnect on lock)
* Resource redirection: blocks **W365 -> Client (PAW)** clipboard transfer and blocks all drive, COM, LPT, and Plug-and-Play redirection (protecting PAW FIDO2 keys), while allowing **Client (PAW) -> W365** paste plus audio, microphone, and webcam redirection for Microsoft Teams
* W365-specific Device Health Compliance policy (`SecureBoot` + `CodeIntegrity`)

All policies are Settings Catalog and will show in Devices>Configuration Profiles.

For a complete list of settings, please consult [SETTINGSOUTPUT](https://github.com/SkipToTheEndpoint/OpenIntuneBaseline/blob/main/WINDOWS365/SETTINGSOUTPUT.md).

---