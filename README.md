# WindozeTrust
Local, open-source Android security and privacy auditing tool for Doctor Windoze.

**Development status: 0.1.0 — provisional protection/privacy simulation.** Read-only ADB checks and local APK analyzers produce independent development scores. Each includes 10 assumed dynamic points; coverage is reported separately. Neither simulated score is a verified favorable verdict. No paid API, telemetry, cloud analysis, Docker, WSL or root is required.

## Stack
Rust + Tauri 2 · React 19 · TypeScript · Vite · Tailwind CSS 4 · Lucide.
The interface is an original implementation inspired by the workflow of [ScrcpyGUI](https://github.com/kil0bit-kb/scrcpy-gui) (MIT); no source code from that project has been copied.

## Windows prerequisites (for developers)
- Windows 10/11 x64, Git, Node.js 22 LTS, Rust stable (MSVC toolchain), Visual Studio C++ Build Tools with Desktop development with C++, and Microsoft Edge WebView2.
- [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/).
- ADB available on PATH or specify the absolute path to an existing adb.exe (e.g. scrcpy's ADB). [Android platform-tools](https://developer.android.com/tools/releases/platform-tools). USB debugging and RSA authorization required. ADB is not bundled yet.

## Build locally
```powershell
npm install
npm run desktop:dev
npm run desktop:build
```
For tests: generate icons first (`npm run icons`), then `cargo test --manifest-path src-tauri/Cargo.toml`.

## CI
Windows GitHub Actions compiles the desktop application, runs the initial parser tests and uploads the unsigned NSIS installer and executable as artifacts. The standalone executable requires WebView2 and an external ADB. No published release yet. Dependency lockfiles should be generated and committed after the first validated build; CI currently resolves dependencies.

## Analyzer preparation (experimental)
Run `scripts/setup-analyzers.ps1` from PowerShell with Windows 10/11 x64; Python and Git are not required. It prepares isolated Quark and Exodus environments and downloads public signature data. The script downloads the pinned Windows x64 yara-python-dex package and verifies its SHA-256 hash. Optional `-ApkidDexWheel` allows a trusted operator-provided copy. Exodus uses its public signatures with Androguard, not the Linux-only exodus-core package. Use `-UpdateOnly` to refresh the rule data without reinstalling Python packages. See [analyzer integration](docs/ANALYZERS.md). No APK or report is uploaded.

## Implemented
- Local APK acquisition (base and splits), SHA-256, system/third-party flags, declared installer and partition hints; Quark, APKiD and offline Exodus/Androguard adapters, with per-file findings and error reporting.
- Dynamic network analysis is deferred; the development score assumes 10 points in each domain, without installing PCAPdroid or performing a capture.
- Separate security and manufacturer-software privacy audit sections, with domain-tagged evidence in JSON. Independent score and verdict fields are displayed and exported for each domain; application-level evidence is correlated and provisional scoring is implemented; calibration remains pending.
- Five appearance themes (Ultraviolet, Astro, Carbon, Emerald, Bloodmoon) with light, dark and system modes; preferences are stored locally.
- Detect connected ADB devices, including unauthorized/offline status.
- Read-only basic checks: verified boot, bootloader, verity, SELinux, build configuration, patch age, package inventory, selected granted permissions, privileged flags, accessibility, notification listeners, keyboards, always-on VPN and device/profile owners.
- Local JSON report. No serial included intentionally, but installed application names can be sensitive.
- No changes to Android settings or installed applications.

## Roadmap
See [architecture](docs/ARCHITECTURE.md), [methodology](docs/METHODOLOGY.md) and the [selected analyzer integration plan](docs/ANALYZERS.md). Native engine packaging, dependency compatibility, real-device validation, automatic consent-based network capture, verified provenance, deeper permissions review and scoring remain pending. A lack of findings never proves absence of spyware.

## License
MIT. Third-party components retain their own licenses. Windows and WebView2 are platform dependencies, not part of this project's source license.

## Managed updates (experimental)
The desktop application has an Updates panel. Initial preparation is explicit and currently downloads an application-private, SHA-256-pinned Windows x64 CPython runtime. Thereafter it checks on startup at most once per 24 hours (or manually), using the embedded setup and update scripts. Engine versions change only with a new application build and CI-approved profile. Quark rules and Exodus public tracker data refresh independently. Candidate snapshots are validated before atomic publication via update-state.json; failed sources retain their previous pointers. The current and previous signature snapshots are retained; older unreferenced data slots are cleaned after one day. Old engine environments are retained. The managed store is separate from custom analyzer directories. Offline scans use the last published data; the UI exposes last success, attempt, revision and errors. The CVE feed imports Android OSV records and CISA KEV; NVD supplies CVSS enrichment for matching CVE identifiers. First-run runtime installation and real feed updates are exercised by the managed-production-feeds CI job; installer and physical-device tests remain outstanding.

## Report and contextual help
JSON exports the entire report in one click using the native clipboard and a unique UTF-8 file in Downloads (Documents if Downloads cannot be resolved). Both operations are attempted independently; the UI and operation log show their results and file path. Help icons explain every module and observed check. Android vulnerability candidates are derived from public OSV data (Android records, CC BY 4.0, Google/OSV) and CISA KEV, not a proof of exploitable firmware. No device metadata is sent to these feeds. The initial provisioning downloads a pinned application-private CPython 3.11.18 build, eliminating manual Python/Git installation. Quark rules are obtained as a revision-addressed official repository ZIP.

Methodology v2 uses fixed, independent 100-point security and privacy budgets, with 10 simulated dynamic points in each. See [methodology](docs/METHODOLOGY.md) for all weights, evidence rules and limitations. All new behavior requires physical-device validation.
