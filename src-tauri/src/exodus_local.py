"""Offline matcher for public Exodus signatures, using Androguard DEX and APK metadata.
No network access or APK execution. Unsupported/malformed inputs fail explicitly.
"""
import gc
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
    errors = []
    total = 0
    dex_total = 0
    dex_complete = 0
    nested = 0
    with zipfile.ZipFile(apk_path) as z:
        for info in z.infolist():
            if info.filename.lower().endswith(".apk"):
                nested += 1
                errors.append("APK anidado no cubierto: " + info.filename)
            if not (info.filename.startswith("classes") and info.filename.endswith(".dex") and "/" not in info.filename):
                continue
            dex_total += 1
            if info.file_size > 128 * 1024 * 1024 or total + info.file_size > 512 * 1024 * 1024:
                errors.append("Límite DEX: " + info.filename)
                continue
            total += info.file_size
            try:
                dex = DEX(z.read(info))
                try:
                    for clazz in dex.get_classes_names():
                        name = clazz.removeprefix("L").removesuffix(";")
                        classes.add(name.replace("/", "."))
                        classes.add(name)
                    dex_complete += 1
                finally:
                    del dex
            except Exception as exc:
                errors.append(f"{info.filename}: {str(exc)[:250]}")
            finally:
                # One DEX at a time; bound cumulative uncompressed data as
                # well as individual allocation, without the former 128 MiB
                # aggregate cliff for ordinary multi-DEX apps.
                dex_total += 1
            if info.file_size >= 8 * 1024 * 1024:
                    gc.collect()
    # Preserve real tracker matches even when another DEX or APK metadata
    # fails. The host marks partial results non-cacheable and not complete.
    trackers = [entry for pattern, entry in rules if any(pattern.search(name) for name in classes)]
    certs, permissions = [], []
    try:
        apk = APK(str(apk_path))
        permissions = apk.get_permissions()
        certs = sorted({hashlib.sha256(c.dump()).hexdigest() for c in apk.get_certificates()})
    except Exception as exc:
        # Metadata is informative and does not invalidate class matching.
        metadata_error = str(exc)[:250]
    else:
        metadata_error = None
    return {
        "trackers": trackers,
        "class_count": len(classes),
        "certificate_sha256": certs,
        "permissions": permissions,
        "coverage_errors": errors,
        "coverage_fraction": dex_complete / (dex_total + nested) if dex_total + nested else 1.0,
        "metadata_error": metadata_error,
    }

if __name__=="__main__":
    apk_path,tracker_path,out=map(Path,sys.argv[1:4])
    out.write_text(json.dumps(scan(apk_path,load_rules(tracker_path)),ensure_ascii=False),encoding="utf-8")
