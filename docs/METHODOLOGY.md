# Methodology (provisional)
A trust index summarizes evidence, not the probability that a phone is safe or a certification of a manufacturer. Nationality is not a scoring criterion. See [analyzers and limitations](ANALYZERS.md).

## Independent indices (protection-privacy-simulation-v2)

Security measures protection against threats, not the absence of known malware. Privacy measures exposure to tracking and espionage by installed software. No combined score is produced. Package partition and system/third-party flags are evidence of placement, not proof of authorship or installation time.

| Security category | Points |
|---|---:|
| Vulnerability candidates | 20 |
| System integrity | 20 |
| Isolation, privileges and root | 15 |
| Patches and update policy | 10 |
| Installation protection | 10 |
| Data protection | 10 |
| Dynamic protection (simulated) | 10 |
| Debug and administration | 5 |
| Total | 100 |

| Privacy category | Points | Individual weights |
|---|---:|---|
| Granted permissions | 25 | Camera/mic 7, communications data 6, location 6, files/identifiers 6 |
| Code behavior | 25 | Collection 10, persistence 7, remote execution/loading 8 |
| Special access and privileges | 15 | Accessibility 6, notifications 4, keyboards/administration 5 |
| Tracking | 10 | Advertising 5, telemetry 5 |
| User control | 15 | Revocation restrictions 8, factory partition placement 7 |
| Dynamic network audit (simulated) | 10 | Network tests 10 |
| Total | 100 | |

The privacy weights reflect network observation as corroboration and a way to find behavior missed by static tools, not proof of transmitted personal data. The split within each category is provisional. Security weights are unchanged. The source of truth is the weighted definitions in audit.rs.

## Evaluation
Pass earns the test's weight; warning earns the weight minus its penalty (or zero when no graded penalty exists); unknown and informational tests earn zero and remain unmeasured. Correlated review indicators use a provisional half-weight penalty rounded up, not a finding of wrongdoing. CVE candidates use the highest severity penalty for applicable base-branch candidates; variants remain qualified. No score is normalized over available evidence.

The dynamic suite is not executed. Each index assumes 10 points, explicitly marked simulated. Real coverage excludes the simulated points. A provisional score is emitted if real evidence exists; it is incomplete when weighted or critical tests remain unknown. No favorable shield is permitted during simulation. A confirmed compromise, explicitly marked and supported by evidence, invalidates the affected index regardless of weight. This is a scoring contract for future validated findings, not an implemented exfiltration detector. A warning or domain connection alone must never be treated as confirmation.

## Evidence and limitations
Read-only ADB properties are self-reported, not independently attested. Inventory, permission grants, privilege flags, package identities, fixed runtime flags and enabled special accesses are correlated per application. Quark code patterns are not proof of execution; Exodus library matches are not proof of tracking activity; APKiD is complementary and unweighted. Missing packages, unsupported formats and timeouts are unknown. No antivirus scan is performed. OSV and CISA KEV identify candidate vulnerabilities; NVD enriches known CVE identifiers with CVSS, not independent firmware applicability. Root checks never execute su. Screen-lock checks do not read user secrets.

Future dynamic tests must be deterministic and use synthetic data, fixed conditions and expected results, with explicit limitations of encrypted traffic, attribution and observation windows. No PCAPdroid capture or phone modification is performed in the simulation. Physical-device calibration and validation of the scoring methodology are still necessary. Never claim absence of spyware from missing findings.
