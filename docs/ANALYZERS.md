# WindozeTrust: protection and privacy — development simulation

The tool is not an antivirus. ClamAV has been removed from the runtime, provisioning, update catalogue and CI; existing old engine directories are not destructively deleted. The existing pinned Python environments, Quark, APKiD, Exodus, OSV, KEV and NVD remain local. Existing compatible APK result caches remain valid.

## Scoring and simulation

The security and privacy indices each have fixed 100-point budgets as defined in audit.rs. The dynamic suite is **not executed**. Security assumes 10/10 and privacy assumes 35/35, with status "simulated" rather than "pass". Real coverage excludes these points; evaluation coverage includes them. Numeric scores are provisional lower-bound development scores: unknown tests earn zero and remain unknown; incomplete real checks are never converted to passes. No simulated report gets a passed shield. Simulation completeness requires all static weighted tests to have a result and all security critical checks to be determinate. Cancelled or interrupted audits have no current score.

The security model assesses declared protection, CVEs, boot, SELinux, build, root, patch age, package UID sharing, combinations of privileges, installation authorizations, encryption, screen lock and debug settings. The privacy model correlates system/third-party identity, granted sensitive permissions, fixed runtime permission flags, declared privilege and UID, enabled special accesses, Quark rule descriptions/labels and Exodus tracker categories. APKiD remains unweighted complementary evidence. Risk indicators get provisional half-credit when complete and require review; they are not proof of abuse. Incomplete inventory or engine coverage leaves the corresponding tests unknown. Manufacturer support policy remains unknown until independently verified by model. UID sharing is not a full sandbox test; fixed flags and factory partition placement are not actual revocation/disable tests. Permission grants are not effective AppOps or observed accesses. No dynamic claim can be made from static evidence.

A future dedicated Android helper will execute deterministic synthetic-data tests with known expected outcomes. The previous passive PCAP implementation remains isolated for future development but is not invoked during this simulation. No PCAPdroid installation or capture is performed.

## Quark production optimization

Quark 26.10.1 uses DexTrace 26.9.1 explicitly. The exact graph traversal,
compact temporary invoke report and static parameter matching have been
validated on 14 APKs with all 282 rules. Controlled comparisons on
DuckDuckGo, Facebook and Instagram used the same Python hash seed
(20261215) and verified full normalized JSON and graph identity.

Each uncached APK gets a fresh isolated Quark process; no drained graph
or cache survives into the next APK. Quark scans run serially to limit
peak memory. The deadline scales with APK size (90–900 seconds).
APKiD and Exodus retain their persistent workers. A previous engine
slot can be adopted without reinstalling only if its Quark/DexTrace
versions match the pins. Quark result caches are invalidated by changes
to its embedded worker or optimization modules; other engine cache
identities are unchanged when their slot is preserved.

## Validation

CI runs the pinned real Quark/APKiD/Exodus fixture, exact Quark rule inventory checks, repeated worker equivalence and live catalogue updates. Rust unit tests cover score weights, separation of real versus simulated coverage, unknown handling and correlated evidence. Physical phone tests are still required.
