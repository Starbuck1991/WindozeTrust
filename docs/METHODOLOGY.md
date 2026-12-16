# WindozeTrust — observed-risk-static-v1

Two independent 0–100 **observed risk** indices (0 lower, 100 higher), not a probability of a security/privacy compromise or certification. The JSON methodology ID changes from the previous simulation; old and new scores are not comparable. There is no combined index: a privacy exposure cannot be offset by secure boot. Scope is the active Android user, with system/third-party attribution shown separately; package flags and partition hints do not establish manufacturer authorship.

## Active weights (each domain totals 100)

| Security | Weight | Privacy | Weight |
| --- | ---: | --- | ---: |
| Boot chain, SELinux, root | 25 | Sensitive grants | 30 |
| CVE/KEV candidates, patch age | 25 | Reviewed Quark capabilities | 25 |
| Shared identity, elevated privileges | 15 | Active special access | 20 |
| Reviewed Quark capabilities | 15 | Exodus tracking libraries | 15 |
| Installation capability | 10 | Fixed sensitive permissions | 10 |
| Encryption, screen credential | 5 | | |
| Debug configuration | 5 | | |

All weights, subweights and relevance values are defined in audit.rs. Relevance is a heuristic policy, not a probability. Correlated boot/build properties use maximum severity; CVEs are deduplicated and use maximum candidate severity, with attenuated relevance for unconfirmed variants and old feeds. Patch age increases progressively after 90 days. ADB observations are declared by Android, not attested. Ordinary grants and normal system functions are low exposure rather than malicious activity. Active special access is independently assessed; failure to query one role does not invalidate another. No APK is executed.

## Risk, coverage and confidence

For each weighted check, record its observed fraction c (0–1) and risk severity r (0–1). Coverage = sum(weight × c). Risk = 100 × sum(weight × a × r) / sum(weight × a), where a = 1 for a positive observed risk indicator and a = c otherwise. Positive observations are not diluted by unobserved packages; incomplete absence of findings is discounted. Disabled checks are not part of either denominator. Strong evidence overrides averaging via a floor: boot/root/SELinux/encryption 60–75, recent severe CVE candidates 55–70, highly relevant contextual Quark 50. Risk is withheld below 25% weighted coverage unless a priority indicator is present. Confidence is a qualitative coverage label, not a statistical guarantee: high at >=90%, medium at >=60%, limited below that; boot/lock/SELinux/root/CVE must be known to raise security confidence. Bands: 0–19 low, 20–39 moderate, 40–59 elevated, 60–79 high, 80–100 very high. Compromise remains unconfirmed. Cancelled reports retain evidence; only priority findings can retain a provisional score.

Package coverage averages successful APK/split fractions, including unprocessed inventory; a missing system/third-party inventory limits coverage. Per-check denominators use only relevant observations. Missing data are not adverse findings or passes. UI and JSON report show coverage, confidence, strongest contributors, priority flags and underlying evidence.

## Quark

Quark 26.10.1 / DexTrace 26.9.1 and validated worker optimizations are unchanged. The embedded quark_risk_catalog.tsv was generated from the user's reviewed report and exact 282-rule ZIP (upstream revision 9dbe0d018555769e906f28a9725742f9f861981d). Each rule has ID, level, family, domains and SHA-256 of sorted compact UTF-8 JSON. Only identical reviewed definitions contribute; new or modified definitions remain inspectable as raw evidence and reduce interpretation coverage. Level 0 ordinary and level 1 contextual patterns produce no independent risk points. Level 2 indicates a sensitive capability, interpreted in context of granted permissions/privileges/configured roles; level 3 warrants priority attention with corroboration. Quark's 80/100% is pattern match completeness, not probability. Merge splits and related rule IDs per package/capability; use strongest relevant observation rather than counting rules. No assertion of execution or actual transfer.

## Exodus and disabled tests

Exodus matches static public tracker signatures against DEX class names with Androguard. Deduplicate SDK IDs per package; higher relevance for profiling, advertising or identification than crash reporting. No assumption of actual transmission. Partial DEX coverage preserves valid matches, reports errors and is not cached as complete. Process DEXs individually (128 MiB per DEX, 512 MiB cumulative uncompressed cap); nested APKs are not covered. Certificate extraction is informational, not cryptographic verification. APKiD adapters remain implemented but disabled in the active scan profile. Dynamic/network assessment is disabled with no simulated points; its implementation is retained. Update policy without reliable device-specific support data and uninstallability inferred solely from factory paths are disabled as scored tests. Factory paths remain informational.

Weights and thresholds are provisional. Validate and calibrate with known device configurations and controlled samples before interpreting these indices as reliable across devices; a low risk score never proves absence of spyware, dormant code or compromised firmware. No device metadata or APKs are uploaded.
