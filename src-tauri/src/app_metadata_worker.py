"""Read manifest labels and raster icon resources without executing or installing APKs."""
import base64
import contextlib
import json
import os
import pathlib
import re
import struct
import sys
import zipfile
from androguard.core.axml import AXMLPrinter, ARSCParser

NS = "{http://schemas.android.com/apk/res/android}"
MAX_RESOURCE = 48 * 1024 * 1024

def read_entry(z, name, limit):
    info = z.getinfo(name)
    if info.file_size > limit:
        raise ValueError("Resource exceeds limit")
    return z.read(info)

def resource_id(value):
    if isinstance(value, str) and re.fullmatch(r"@(?:0x)?[0-9a-fA-F]{8}", value):
        return int(value[1:].removeprefix("0x"), 16)
    return None

def clean_name(value, package):
    if not isinstance(value, str):
        return None
    value = " ".join(value.split())
    if not value or value == package or value.startswith(("@", "?")) or len(value) > 200:
        return None
    return value

def choose_label(rows, package):
    candidates = []
    for locale, value in rows:
        label = clean_name(value, package)
        if not label:
            continue
        if locale == "es" or locale == "es-rES":
            rank = 0 if locale == "es-rES" else 1
        elif locale.startswith("es-"):
            rank = 2
        elif not locale.strip("\x00"):
            rank = 3
        else:
            continue
        candidates.append((rank, label, locale))
    if not candidates:
        return None, None
    _, label, locale = min(candidates)
    return label, locale.strip("\x00") or "default"

def png_icon(z, name):
    if not isinstance(name, str) or not name.lower().endswith(".png"):
        return None
    try:
        raw = read_entry(z, name, 24 * 1024)
        if raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
            return None
        w, h = struct.unpack(">II", raw[16:24])
        if not (1 <= w <= 256 and 1 <= h <= 256):
            return None
        return (abs(max(w, h) - 96), len(raw), base64.b64encode(raw).decode("ascii"))
    except (KeyError, ValueError, OSError, struct.error):
        return None

def inspect(request):
    package = request["package"]
    files = request["files"]
    label = icon = label_locale = None
    label_ref = icon_ref = None
    # Manifest of base APK (not a configuration or feature split).
    base = None
    for file in files:
        try:
            with zipfile.ZipFile(file) as z:
                manifest = AXMLPrinter(read_entry(z, "AndroidManifest.xml", 2*1024*1024)).get_xml_obj()
                if manifest is None or manifest.get("package") != package or manifest.get("split"):
                    continue
                app = manifest.find("application")
                if app is None:
                    continue
                base = file
                label_ref = app.get(NS+"label")
                icon_ref = app.get(NS+"icon") or app.get(NS+"roundIcon")
                if not label_ref or not icon_ref:
                    for entry in list(app.findall("activity")) + list(app.findall("activity-alias")):
                        if any(any(c.get(NS+"name") == "android.intent.category.LAUNCHER" for c in f.findall("category")) for f in entry.findall("intent-filter")):
                            label_ref = label_ref or entry.get(NS+"label")
                            icon_ref = icon_ref or entry.get(NS+"icon")
                            if label_ref and icon_ref:
                                break
                break
        except Exception:
            continue
    if base is None:
        return {}
    literal = clean_name(label_ref, package)
    if literal:
        label, label_locale = literal, "manifest"
    label_id, icon_id = resource_id(label_ref), resource_id(icon_ref)
    names = []
    icons = []
    for file in files:
        try:
            with zipfile.ZipFile(file) as z:
                manifest = AXMLPrinter(read_entry(z, "AndroidManifest.xml", 2*1024*1024)).get_xml_obj()
                if manifest is None or manifest.get("package") != package:
                    continue
                if label_id or icon_id:
                    arsc = ARSCParser(read_entry(z, "resources.arsc", MAX_RESOURCE))
                    if label_id and not literal:
                        try:
                            names.extend((cfg.get_language_and_region(), value) for cfg, value in arsc.get_resolved_res_configs(label_id))
                        except Exception:
                            pass
                    if icon_id:
                        try:
                            for _, value in arsc.get_resolved_res_configs(icon_id):
                                candidate = png_icon(z, value)
                                if candidate:
                                    icons.append(candidate)
                        except Exception:
                            pass
        except Exception:
            continue
    if not label:
        label, label_locale = choose_label(names, package)
    if icons:
        icon = min(icons)[2]
    return {"name": label, "locale": label_locale, "icon_png_base64": icon, "source": "apk_manifest_resources"}

def main():
    protocol = sys.stdout
    with open(os.devnull, "w", encoding="utf-8") as quiet:
        for line in sys.stdin:
            try:
                request = json.loads(line)
                files = json.loads(pathlib.Path(request["apk"]).read_text(encoding="utf-8"))
                with contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
                    result = inspect(files)
                pathlib.Path(request["output"]).write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
                reply = {"ok": True}
            except Exception:
                reply = {"ok": False, "error": "No se pudieron leer los recursos APK"}
            print("WT_RESULT " + json.dumps(reply), file=protocol, flush=True)

if __name__ == "__main__":
    main()
