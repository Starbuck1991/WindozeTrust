#!/usr/bin/env python3
"""Import unambiguous factual CPU IDs from util-linux; preserve reviewed components.
No third-party code is executed. New names are published only if the existing
mapping is unchanged; conflicts require human review."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import pathlib
import re
import urllib.request

URL = "https://api.github.com/repos/util-linux/util-linux/contents/sys-utils/lscpu-arm.c?ref=master"
CATALOG = pathlib.Path("src-tauri/src/hardware_catalog.json")


def fetch():
    request = urllib.request.Request(URL, headers={"User-Agent": "WindozeTrust-catalog", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as resp:
        meta = json.loads(resp.read(2_000_001))
    if meta.get("encoding") != "base64" or not 1 <= meta.get("size", 0) <= 1_000_000:
        raise ValueError("Invalid source metadata")
    raw = base64.b64decode(meta["content"])
    digest = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    if len(raw) != meta["size"] or digest != meta["sha"]:
        raise ValueError("Git blob integrity mismatch")
    return raw.decode("utf-8"), digest


def parse(text):
    tables = dict(re.findall(r"static const struct id_part\s+(\w+)\[\]\s*=\s*\{(.*?)^\};", text, re.S | re.M))
    impl = re.search(r"\bhw_implementer\[\]\s*=\s*\{(.*?)^\};", text, re.S | re.M)
    if not impl or "arm_part" not in tables:
        raise ValueError("Unrecognised source layout")
    result = {}
    # Only unconditional records. FL_FOLLOW_BIOS/KERNEL and ambiguous IDs
    # are not a sufficiently precise exact model assignment.
    for vendor, table in re.findall(r'\{\s*(0x[0-9a-fA-F]+),\s*(\w+),\s*"[^"]+"\s*\}', impl[1]):
        if table not in tables:
            raise ValueError(f"Missing table: {table}")
        for part, model in re.findall(r'\{\s*(0x[0-9a-fA-F]+),\s*"([^"\\]{1,180})"\s*\}', tables[table]):
            key = f"{int(vendor,16):#x}:{int(part,16):#x}"
            if key in result and result[key] != model:
                raise ValueError(f"Conflicting upstream ID: {key}")
            result[key] = model
    if len(result) < 70 or result.get("0x41:0xd05") != "Cortex-A55" or result.get("0x41:0xd0b") != "Cortex-A76":
        raise ValueError("Incomplete CPU map")
    return result


def import_catalog(catalog, mappings, blob, today):
    if catalog.get("schema") != 1:
        raise ValueError("Unknown schema")
    existing = catalog["arm_cores"]
    conflicts = {k: (v, mappings[k]) for k, v in existing.items() if k in mappings and mappings[k] != v}
    if conflicts:
        raise ValueError(f"Review conflicting names: {conflicts}")
    additions = {k: v for k, v in mappings.items() if k not in existing}
    if not additions:
        return False
    old_date, old_revision = catalog["version"].split(".")
    date = max(today.isoformat(), old_date)
    rev = int(old_revision) + 1 if date == old_date else 1
    catalog["version"] = f"{date}.{rev}"
    catalog["arm_cores"] = dict(sorted({**existing, **additions}.items()))
    catalog["cpu_source_blob"] = blob
    print(f"Added {len(additions)} CPU identifiers. Version {catalog['version']}")
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", type=pathlib.Path, default=CATALOG)
    parser.add_argument("--source-file", type=pathlib.Path, help="Local upstream fixture (no network)")
    args = parser.parse_args()
    if args.source_file:
        raw = args.source_file.read_bytes()
        source, blob = raw.decode("utf-8"), hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    else:
        source, blob = fetch()
    data = json.loads(args.catalog.read_text(encoding="utf-8"))
    if import_catalog(data, parse(source), blob, dt.datetime.now(dt.timezone.utc).date()):
        args.catalog.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        print("No new CPU identifiers; keeping the published version.")


if __name__ == "__main__":
    main()
