# Decision: reuse existing Android analysis engines

Accepted architecture: WindozeTrust orchestrates established local analyzers; it does not invent a malware heuristic. Rust/Tauri/React remain the application stack. Python is permitted as an application-managed, isolated runtime. No Docker, WSL, permanent service, paid API, APK upload or cloud scanning.

| Engine | Role | Windows integration gate |
|---|---|---|
| Quark-Engine | Android behavior rules, confidence and evidence | Private Python runtime, JSON CLI, rule snapshot; validate actual APK scan and dependencies |
| ClamAV | Known malware signatures | Official portable Windows x64 ZIP, clamscan and freshclam; verify release and signature updates |
| APKiD | Packer/obfuscator identification | Separate environment if required; upstream Windows instructions require yara-python-dex and a specific YARA version; validate before shipping |
| Exodus Standalone | Known tracker signatures | Upstream bundles Linux dexdump; evaluate native Android SDK dexdump compatibility or reuse upstream exodus-core with a compatible backend |

Sources:
- https://quark-engine.readthedocs.io/en/latest/install.html
- https://pypi.org/project/quark-engine/26.10.1/
- https://docs.clamav.net/faq/faq-win32.html
- https://docs.clamav.net/manual/Usage/SignatureManagement.html
- https://github.com/rednaga/APKiD
- https://github.com/Exodus-Privacy/exodus-standalone
- https://github.com/Exodus-Privacy/exodus-core

## Delivery order
1. Windows compatibility tests independent of the desktop build. Start with Quark and ClamAV. Verify analysis on a benign APK, expected JSON/exit status, malformed-file handling and timeouts. Initial Quark CLI smoke test uses Python 3.11 and a known release 26.10.1; this is a compatibility candidate, not an approved production lock.
2. Common acquisition: ADB package paths, base and split APKs, streaming SHA-256, local private temporary workspace and explicit unreadable/missing files. Record provenance separately from Android system/third-party flags. No APK execution or upload; clean up temporary files after analysis.
3. Isolated subprocess adapters with explicit executable paths, no shell interpolation, bounded runtime/output and limited concurrency. ClamAV detection exit status is not a process failure; unsupported input, stale/missing rules, partial scans and malformed reports are not clean results. Record engine versions, rule versions, hashes, timestamps and per-APK findings.
4. Reuse acquisition and scan results in both audit domains. Quark confidence, APKiD obfuscation and Exodus tracker matches are evidence, not proof of compromise. A credible malware signature requires context; no detection is not a guarantee of safety. Do not double-count overlapping findings. Keep scores null until coverage and scoring criteria have been validated.
5. Native packaging and update mechanism. Pin transitive dependencies and rule revisions, verify downloads, retain last known-good versions, and document licenses and source availability. Keep GPL/other licensed engines separate; review actual distribution obligations before bundling, including rules and signature data. No automatic installation of unverified executable assets.
6. CVE pipeline remains a separate task: Android Security Bulletins, NVD and CISA KEV, local cache, applicability uncertainty and vendor backports. No exploitation tests.

## Initial validation
The optional, independent Windows workflow checks whether Quark can install and launch and fetch its upstream rule set. It does not validate scanning correctness, runtime packaging, or license compatibility, and does not change the main desktop build. No real device data is used. Full end-to-end tests, ClamAV, APKiD and Exodus validation remain outstanding.

## Implemented experimental integration
Run `scripts/setup-analyzers.ps1` to prepare separate local environments and update the public databases. Python 3.11 and Git must already be available; Windows packaging is not yet self-contained. Supply the verified official ClamAV Windows ZIP extraction directory with `-ClamAVDirectory` and, when available, a trusted compatible yara-python-dex wheel with `-ApkidDexWheel`. `-UpdateOnly` refreshes public signatures without reinstalling environments. The script does not silently download arbitrary executables. Dependency versions are candidates, not fully locked; redistribution remains subject to license review.

The native bridge invokes each available analyzer without a host shell. Base/split APKs are acquired into temporary directories, hashed and removed. The Exodus bridge uses upstream exodus-core tracker matching with local Androguard DEX classes and a cached public database, avoiding upstream dexdump and per-APK network requests. APKiD is optional and its Windows dependencies are not validated. PCAPdroid CSV export must be captured with consent and selected in the interface; automatic VPN orchestration is pending. No APK, capture or finding is uploaded. All analyzer results are experimental until fixture and physical-device validation.

## Windows compatibility corrections
The first extended Windows run failed because exodus-core 1.3.15 explicitly rejects win32. The standalone adapter now reads the upstream public tracker catalog and matches its code_signature regexes against Androguard DEX classes. No exodus-core installation or dexdump is required. This is signature matching, not an internally designed malware heuristic. Windows CPython 3.11 x64 yara-python-dex 1.1.0 and ClamAV 1.5.5 official Windows ZIP are pinned with published SHA-256 digests. Compatibility CI now tests Quark, Exodus signature parsing, APKiD JSON and ClamAV match/clean exit codes. CI uses a harmless local fixture signature for ClamAV, not production signature updates, to avoid shared-runner CDN rate limits. Production freshclam updates and actual device scans still require verification. The older compatibility notes above are historical.

## Managed updater
The Rust backend embeds setup-analyzers.ps1 and update-analyzers.ps1. A per-store exclusive file lock prevents concurrent audits and updates. Manual preparation provisions the CI-pinned engine profile in an immutable slot (Python environments must not be relocated). Startup checks are limited to once every 24 hours and require an existing managed installation. Each signature source is staged separately and validated, then a state file atomically publishes its relative path. ClamAV uses FreshClam and a probe scan requiring official, fresh signatures; Quark uses its official Git repository plus JSON structure checks; Exodus uses its official HTTPS catalog plus JSON and regex validation. Published SHA-256 values authenticate the pinned installer assets against their recorded digests; catalog hashes are provenance records, not independent signatures. Active and previous signature snapshots are retained; unreferenced data slots older than one day are cleaned up. Old engine environments are retained. The candidate engine set must load the previous official ClamAV database before activation. No app data is sent to upstream sources. Updates of the engines are delivered by changing the profile/pins in a new validated app release; no self-update of WindozeTrust or CVE source is implemented. Prerequisites remain Python 3.11 x64 and Git for provisioning. The updater does not alter a custom analyzer folder.

## Current provisioning and export
The managed engine profile includes CPython 3.11.18 from python-build-standalone, verified against the upstream published SHA-256. It is installed only in the application-owned engine slot. Git is no longer needed: the official Quark-Rules repository revision is resolved through its public API and downloaded as a commit-addressed ZIP. The initial engine setup still requires network access. The production feed test runs actual FreshClam, OSV/KEV downloads, activation and the startup throttle. CDN restrictions may block FreshClam on shared CI runners; no bypass is attempted. Failed ClamAV updates preserve cooldown data and suppress retries for 24 hours, including manual retries. Older unreferenced signature snapshots are cleaned; active and previous snapshots are retained.

CVE source: https://google.github.io/osv.dev/data/ (Android data CC BY 4.0, Google/OSV); https://www.cisa.gov/known-exploited-vulnerabilities-catalog. Local candidate matching is limited to explicit Android branch and patch-date ranges; NVD CVSS enrichment, unsupported components/branches, manufacturer backports and binary verification remain outside coverage. No score is issued solely on this evidence.

The desktop updater emits real stage and detail events, including NVD year downloads, and a heartbeat with elapsed time. The bar counts completed phases, not estimated download percentage. Logs are bounded rather than retaining all FreshClam output. The managed analyzer path is fixed in the desktop app.
