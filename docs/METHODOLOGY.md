# WindozeTrust — observed-risk-static-v2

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

All weights, subweights and relevance values are defined in audit.rs. Relevance is a heuristic policy, not a probability. Correlated boot/build properties use maximum severity; CVEs are deduplicated and use maximum candidate severity, with attenuated relevance for unconfirmed variants and old feeds. Patch age increases progressively after 90 days. Candidate CVE severity is scaled by the elapsed days since the later of the published OSV advisory date or declared correction patch level: 0–30 ×0.25, 31–60 ×0.50, 61–90 ×0.75, >90 ×1. Older catalogs without publication dates use the patch level as an explicitly labeled proxy. Matching base-branch KEV entries with an identified AOSP platform component are exempt from the grace; variant-only entries remain attenuated. Candidate CVEs have no automatic score floor; severe overdue candidates retain priority review. Neither publication nor patch level proves availability of a particular OEM OTA. ADB observations are declared by Android, not attested. Ordinary grants and normal system functions are low exposure rather than malicious activity. Active special access is independently assessed; failure to query one role does not invalidate another. No APK is executed.

## Risk, coverage and confidence

For each weighted check, record its observed fraction c (0–1) and risk severity r (0–1). Coverage = sum(weight × c). Risk = 100 × sum(weight × a × r) / sum(weight × a), where a = 1 for a positive observed risk indicator and a = c otherwise. Positive observations are not diluted by unobserved packages; incomplete absence of findings is discounted. Disabled checks are not part of either denominator. Strong evidence overrides averaging via a floor: boot/root/SELinux/encryption 60–75, highly relevant contextual Quark 50. Risk is withheld below 25% weighted coverage unless a priority indicator is present. Confidence is a qualitative coverage label, not a statistical guarantee: high at >=90%, medium at >=60%, limited below that; boot/lock/SELinux/root/CVE must be known to raise security confidence. Bands: 0–19 low, 20–39 moderate, 40–59 elevated, 60–79 high, 80–100 very high. Compromise remains unconfirmed. Cancelled reports retain evidence; only priority findings can retain a provisional score.

Package coverage averages successful APK/split fractions, including unprocessed inventory; a missing system/third-party inventory limits coverage. Per-check denominators use only relevant observations. Missing data are not adverse findings or passes. UI and JSON report show coverage, confidence, strongest contributors, priority flags and underlying evidence.

## Quark

Quark 26.10.1 / DexTrace 26.9.1 and validated worker optimizations are unchanged. The embedded quark_risk_catalog.tsv was generated from the user's reviewed report and exact 282-rule ZIP (upstream revision 9dbe0d018555769e906f28a9725742f9f861981d). Each rule has ID, level, family, domains and SHA-256 of sorted compact UTF-8 JSON. Only identical reviewed definitions contribute; new or modified definitions remain inspectable as raw evidence and reduce interpretation coverage. Level 0 ordinary and level 1 contextual patterns produce no independent risk points. Level 2 indicates a sensitive capability, interpreted in context of granted permissions/privileges/configured roles; level 3 warrants priority attention with corroboration. Quark's 80/100% is pattern match completeness, not probability. Merge splits and related rule IDs per package/capability; use strongest relevant observation rather than counting rules. No assertion of execution or actual transfer.

## Exodus and disabled tests

Exodus matches static public tracker signatures against DEX class names with Androguard. Deduplicate SDK IDs per package; higher relevance for profiling, advertising or identification than crash reporting. No assumption of actual transmission. Partial DEX coverage preserves valid matches, reports errors and is not cached as complete. Process DEXs individually (128 MiB per DEX, 512 MiB cumulative uncompressed cap); nested APKs are not covered. Certificate extraction is informational, not cryptographic verification. APKiD adapters remain implemented but disabled in the active scan profile. Dynamic/network assessment is disabled with no simulated points; its implementation is retained. Update policy without reliable device-specific support data remains disabled. Factory paths remain informational and do not determine uninstallability.

Weights and thresholds are provisional. Validate and calibrate with known device configurations and controlled samples before interpreting these indices as reliable across devices; a low risk score never proves absence of spyware, dormant code or compromised firmware. No device metadata or APKs are uploaded.

## Application control and recommendations

The audit reuses the package dump and makes four additional read-only Android queries: launcher and home activities, user restrictions, and device policy. It never uninstalls, disables, or launches an app. Package flags, current-user state, active roles, fixed grants and policy restrictions are used conservatively to distinguish ordinary visible third-party apps (likely uninstallable), ordinary visible system apps (likely disableable), protected/integrated packages, and unknown cases. Android's explicit DISABLED_USER state is recorded. Updated system packages retain system classification. The classification is an estimate, not verification of the manufacturer's Settings UI, and cannot establish a commercial preinstallation agreement.

For sensitive permission grants, privacy Quark findings and Exodus, individual observed risk is multiplied by 0.50 for likely uninstallable apps, 0.75 for likely disableable, and 1.0 for protected or unknown apps. The same maximum-severity aggregation is preserved. Security risk and fixed-permission/active-role checks are unchanged. The control-coverage percentage counts classified relevant apps separately from scan coverage. Privacy confidence is capped at medium below 90% control coverage, low below 60%; missing control information never earns a discount.

Recommendations are actionable and separate from the score. They identify packages with advertising, identification or profiling SDK matches, or contextual reviewed Quark capabilities of sufficient security/privacy severity. Ordinary permissions and crash-reporting SDKs alone do not trigger removal advice. Likely uninstallable apps are listed first, then likely disableable; active roles, protected or unknown packages are reviewed rather than recommended for removal. Disabled packages do not receive removal advice. Each recommendation includes the underlying evidence and inferred control reason; it is conditional on the user not needing the app. No claim of compromise or actual data transfer is made. 
