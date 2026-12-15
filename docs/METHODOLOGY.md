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

Version 0.1 only collects observations; no score or malware verdict is implemented.
