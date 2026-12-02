# OIB Windows 365 Change Log

# Windows 365 v1.1 - 2026-12-02 - PAW Productivity Companion Update
## Added / Updated
* **Win365 - OIB - Device Security - D - Resource Redirection - v1.1**:
  * Added explicit `Do not allow video capture redirection = Disabled` (`ts_camera_redirection_0`) alongside audio playback and audio recording redirection so webcams on physical PAW hosts work inside Windows 365 Microsoft Teams calls while drive, COM, LPT, PnP (FIDO2 keys), and W365->PAW clipboard transfers remain blocked.
* **PolicyManifest.json & UTF-8 Normalization**:
  * Added `WINDOWS365/PolicyManifest.json` and stamped deterministic `OIBID` tracking GUIDs across all Windows 365 policies.
  * Normalized all JSON exports from UTF-16 LE to UTF-8.
* **OIB v4.0.1 Alignment**:
  * Updated documentation in `WINDOWS365/README.md` for compatibility with OIB Windows v4.0.1 granular compliance policies and the Clean-Source PAW two-account workflow.

---

# Windows 365 v1.0 - 2024
Initial release of the Windows 365 baseline.

## Added
### Settings Catalog
**Win365 - OIB - Device Security - D - Connectivity Settings - v1.0**

**Win365 - OIB - Device Security - D - Resource Redirection - v1.0**

### Compliance
**Win365 - OIB - Compliance - U - Device Health - v1.0**
