"""Offline matcher for public Exodus signatures, using Androguard DEX and APK metadata.
No network access or APK execution. Unsupported/malformed inputs fail explicitly.
"""
import hashlib
import json
import sys
import re
import zipfile
from pathlib import Path
from androguard.core.apk import APK
from androguard.core.dex import DEX

def load_rules(tracker_path):
    db=json.loads(Path(tracker_path).read_text(encoding="utf-8-sig"))["trackers"]
    if not isinstance(db,dict) or not db:
        raise ValueError("Missing tracker signatures")
    rules=[]
    for t in db.values():
        signature=t["code_signature"]
        if not isinstance(signature,str):
            raise ValueError("Invalid tracker signature")
        if len(signature)>3:
            rules.append((re.compile(signature),{"id":t["id"],"name":t["name"]}))
    return rules

def scan(apk_path,rules):
    apk_path=Path(apk_path)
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

    trackers=[entry for pattern,entry in rules if any(pattern.search(name) for name in classes)]
    return {
        "trackers": trackers,
        "class_count": len(classes),
        "certificate_sha256": certs,
        "permissions": apk.get_permissions(),
    }

if __name__=="__main__":
    apk_path,tracker_path,out=map(Path,sys.argv[1:4])
    out.write_text(json.dumps(scan(apk_path,load_rules(tracker_path)),ensure_ascii=False),encoding="utf-8")
