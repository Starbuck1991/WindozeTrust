# Methodology (draft)
A trust index is a reproducible summary of observed evidence, not a probability that the device is safe or a certification of a manufacturer. Nationality is not a scoring criterion.

## Two independent audit domains
- **Device security against external threats**: boot integrity, bootloader lock, verity, SELinux, build and ADB configuration, patch recency and future detection of malware in third-party applications.
- **Privacy with respect to manufacturer-deployed software**: preinstalled package provenance, granted sensitive permissions and privileges, special access, local malware/spyware detection in preinstalled software, and network behavior attributed to applications.

Evidence can inform both domains without rerunning tests or double-counting it within a score. Current inventory and permission checks include the active user's applications and do not establish manufacturer attribution. System-package flags are not proof that the manufacturer authored or installed the package; third-party flags likewise do not prove later installation. Future analysis must establish provenance (where available) and distinguish manufacturer, bundled partners and user-installed apps. An unknown provenance remains unknown.

The JSON report tags checks by their primary domain. Separate scores and coverage are planned; no weights or aggregation are finalized. A secure boot chain cannot compensate for observed privacy abuse. A privacy finding does not automatically imply a vulnerability to outside attackers.

Record each test as pass, finding, inconclusive, not run or error, with evidence and limitations. Missing data must never count as a pass. Report coverage separately (completed applicable test weight / total applicable weight), and suppress a composite score when critical tests or adequate coverage are missing. Confirmed serious findings must not be hidden by averaging. Avoid double-counting signatures and overlapping evidence. Network destinations, sensitive permissions and unsigned/unrecognized packages alone are not proof of malware.

Version test definitions, weights and thresholds; calibrate against known clean and malicious samples under controlled conditions before publishing a score. Document device build, scenario, duration and rule versions. Never claim absence of spyware, including dormant code, compromised firmware or encrypted exfiltration.

## Basic ADB tests (basic-adb-v0.2)
The active Android user is queried automatically. Read-only tests cover boot state, bootloader lock, verity, SELinux, build type, signing tags, debuggability, ADB authorization configuration, patch age (provisional 90-day threshold based on PC UTC date), system/third-party inventory, selected granted permissions, privileged package flags, accessibility, notification listeners, keyboards, always-on VPN and device/profile owners.
Property values and package state are self-reported, not attested. Permission parsing is best effort; partial package/user coverage is unknown. A grant or configured service is not proof of actual use or malware. Inventory and permission enumeration are informational, not security passes. Warnings require review; unknown values are never passes. Device/profile owner listing does not cover every active administrator. Other users, AppOps and firmware internals are not covered. No composite score or malware verdict is emitted until the critical malware and network modules are implemented and validated.
