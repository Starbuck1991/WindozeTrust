# Methodology (draft)
A trust index is a reproducible summary of observed evidence, not a probability that the device is safe or a certification of a manufacturer. Nationality is not a scoring criterion.

Proposed weights, subject to validation:
- Known malware and spyware: 30%
- Preinstalled application analysis: 20%
- Network observations: 25%
- Sensitive permissions and privileges: 10%
- System integrity: 10%
- Patch recency: 5%

Record each test as pass, finding, inconclusive, not run or error, with evidence and limitations. Missing data must never count as a pass. Report coverage separately (completed applicable test weight / total applicable weight), and suppress a composite score when critical tests or adequate coverage are missing. Confirmed serious findings must not be hidden by averaging. Avoid double-counting signatures and overlapping evidence. Network destinations, sensitive permissions and unsigned/unrecognized packages alone are not proof of malware.

Version test definitions, weights and thresholds; calibrate against known clean and malicious samples under controlled conditions before publishing a score. Document device build, scenario, duration and rule versions. Never claim absence of spyware, including dormant code, compromised firmware or encrypted exfiltration.

## Basic ADB tests (basic-adb-v0.2)
The active Android user is queried automatically. Read-only tests cover boot state, bootloader lock, verity, SELinux, build type, signing tags, debuggability, ADB authorization configuration, patch age (provisional 90-day threshold based on PC UTC date), system/third-party inventory, selected granted permissions, privileged package flags, accessibility, notification listeners, keyboards, always-on VPN and device/profile owners.
Property values and package state are self-reported, not attested. Permission parsing is best effort; partial package/user coverage is unknown. A grant or configured service is not proof of actual use or malware. Inventory and permission enumeration are informational, not security passes. Warnings require review; unknown values are never passes. Device/profile owner listing does not cover every active administrator. Other users, AppOps and firmware internals are not covered. No composite score or malware verdict is emitted until the critical malware and network modules are implemented and validated.
