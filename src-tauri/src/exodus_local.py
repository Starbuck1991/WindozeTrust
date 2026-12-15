"""Offline bridge: upstream Exodus matcher, Androguard DEX/class and APK metadata.
No network access or APK execution. Unsupported/malformed inputs fail explicitly.
"""
import hashlib
import json
import sys
import zipfile
from collections import namedtuple
from pathlib import Path
from androguard.core.apk import APK
from androguard.core.dex import DEX
from exodus_core.analysis.static_analysis import StaticAnalysis

apk_path, tracker_path, out = map(Path, sys.argv[1:4])
db = json.loads(tracker_path.read_text(encoding="utf-8-sig"))["trackers"]
if not isinstance(db, dict) or not db:
    raise ValueError("Missing tracker signatures")
Tracker = namedtuple("Tracker", ["id", "name", "code_signature"])
analysis = StaticAnalysis(str(apk_path))
analysis.signatures = [Tracker(t["id"], t["name"], t["code_signature"]) for t in db.values()]
analysis._compile_signatures()
classes = set()
total = 0
with zipfile.ZipFile(apk_path) as z:
    for info in z.infolist():
        if info.filename.endswith(".apk"):
            raise ValueError("Nested APK not covered")
        if not (info.filename.startswith("classes") and info.filename.endswith(".dex") and "/" not in info.filename):
            continue
        total += info.file_size
        if total > 128 * 1024 * 1024:
            raise ValueError("DEX size limit")
        for clazz in DEX(z.read(info)).get_classes_names():
            classes.add(clazz.removeprefix("L").removesuffix(";").replace("/", "."))
            # Exodus' dexdump backend uses slash-separated names.
            classes.add(clazz.removeprefix("L").removesuffix(";"))
apk = APK(str(apk_path))
certs = sorted({hashlib.sha256(c.dump()).hexdigest() for c in apk.get_certificates()})
trackers = analysis.detect_trackers_in_list(classes)
out.write_text(json.dumps({
    "trackers": [{"id": t.id, "name": t.name} for t in trackers],
    "certificate_sha256": certs,
    "permissions": apk.get_permissions(),
}, ensure_ascii=False), encoding="utf-8")
