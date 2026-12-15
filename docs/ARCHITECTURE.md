# Architecture
## Current
React UI → allowlisted Tauri commands → Rust ADB adapter → authorized Android device.
Use direct process arguments; never concatenate a host shell command. Explicit device selection and timeouts. Export only requested local reports.

## Planned modules
- ADB resolver: discover existing installations, optionally install verified open-source ADB binaries with appropriate licensing.
- APK inventory: acquire readable installed APKs/splits, SHA-256, signing certificates, permissions, manifest and DEX inspection. Record unreadable packages as unknown.
- Static scanning: reuse Quark-Engine, ClamAV, APKiD and Exodus, subject to native Windows compatibility and license gates. See [analyzer decision and validation plan](ANALYZERS.md). Track rule provenance, date, hash and license. No remote APK upload.
- Network: evaluate PCAPdroid integration and Android VPN authorization; distinguish DNS/IP attribution from encrypted content. Capture window, idle/active scenario and traffic coverage must be explicit. VPN blind spots remain.
- Integrity: system-reported verified boot and SELinux properties are not independent attestation. Assess patch dates and permissions in context.
- Reporting: versioned evidence, coverage, scoring, HTML/JSON/CSV, reproducible protocol.
- Distribution: Windows x64, no permanent servers, no paid API. Lock dependencies and verify build assets; code signing optional and not assumed.

## Local privacy pipeline (experimental)
ADB inventory → per-package temporary APK acquisition → SHA-256 and local subprocess adapters → package evidence and domain-tagged report. PCAPdroid CSV import uses reported package names and connection destinations; hostname-only matching uses the local Exodus tracker signatures, not payload inspection. User-provided capture is not authenticated. No device changes or remote APK submission.

Native report export writes a unique UTF-8 JSON file in Downloads and copies identical content through the native clipboard, reporting partial failures. Contextual help is local and does not require network access.
