# Hardware component catalog

The schema-1 JSON catalog is independently downloadable from the public WindozeTrust repository. The Windows application checks on startup (if automatic updates are enabled, at most once per 24 hours) or on manual update. No Android device information is sent. GitHub's file metadata, byte length and Git blob digest are verified before parsing. The application validates field types, identifiers, provenance URLs, bounds and monotonic versions, then stores an atomic local snapshot with a SHA-256 digest. If downloading, parsing or validation fails, the last valid snapshot remains active. If no valid local snapshot exists, the bundled catalog is used. It is not a security engine.

Version format: YYYY-MM-DD.sequence. Every content change requires a new version. Never reuse a released version with different content. Source links are evidence, not commands. The app does not fetch arbitrary source URLs.

Weekly GitHub Actions refresh: import unambiguous ARM implementer/part IDs from util-linux lscpu-arm.c. The importer verifies the source blob and only publishes new IDs; upstream conflicting labels fail the refresh so they can be reviewed. Conditional model names are not imported automatically. Existing reviewed entries are never removed. Concurrent modifications cause the ordinary non-force push to fail rather than overwrite main.

Additional sources for review and future structured import:
- Linux DRM panel drivers and Device Tree bindings: https://github.com/torvalds/linux/tree/master/drivers/gpu/drm/panel and https://github.com/torvalds/linux/tree/master/Documentation/devicetree/bindings/display
- Linux touch drivers: https://github.com/torvalds/linux/tree/master/drivers/input/touchscreen
- libcamera sensor properties: https://github.com/raspberrypi/libcamera/blob/main/src/libcamera/sensor/camera_sensor_properties.cpp
- Actual component manufacturer sheets: see each component's source field.

The latter sources do not provide a complete, uniform database of exact panel technology, touch IC identity, or sensor nominal resolution. They are **not** imported automatically as verified specifications; a reviewer adds factual entries with a source and bumps the catalog version. Approved catalog changes are distributed automatically to existing compatible application installations.
