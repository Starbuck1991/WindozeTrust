"""One-time production-path regression against the controlled, verified reports.
The APK is treated as data only. The reference artifacts have finite retention.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

apk, rules, reference, output = map(lambda p: Path(p).resolve(), sys.argv[1:5])
timeout = int(sys.argv[5])
src = Path(__file__).resolve().parents[1] / "src-tauri" / "src"


def normalized(path):
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    for crime in report["crimes"]:
        for field in ("sequence", "register"):
            crime[field] = sorted(crime[field], key=lambda x: json.dumps(x, sort_keys=True))
    report["crimes"].sort(key=lambda crime: crime["rule"])
    return report


expected = normalized(reference)
inventory = sorted(p.name for p in rules.glob("*.json"))
assert len(inventory) == 282
assert [r["rule"] for r in expected["crimes"]] == inventory
env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
env["PYTHONHASHSEED"] = "20261215"
start = time.monotonic()
# Reproduce the application's temporary script installation and isolation flags.
with tempfile.TemporaryDirectory(prefix="windozetrust-batch-") as directory:
    work = Path(directory)
    for name in ("quark_worker.py", "quark_graph.py", "quark_memory.py", "quark_speed.py"):
        shutil.copyfile(src / name, work / name)
    request = json.dumps({"apk": str(apk), "output": str(output)}) + "\n"
    child = subprocess.run([sys.executable, "-P", "-s", "-u", str(work / "quark_worker.py"),
                            "Quark", str(rules), str(work / "exodus_local.py")],
                           input=request, env=env, encoding="utf-8", errors="replace",
                           capture_output=True, timeout=timeout)
    print(child.stdout)
    assert child.returncode == 0, child.stderr
    messages = [json.loads(line[len("WT_RESULT "):]) for line in child.stdout.splitlines()
                if line.startswith("WT_RESULT ")]
    assert messages == [{"ok": True}], messages
actual = normalized(output)
assert [r["rule"] for r in actual["crimes"]] == inventory
assert actual == expected, "Full normalized production JSON differs from controlled reference"
print(f"PASS: {len(inventory)} rules, full JSON identical, {time.monotonic()-start:.2f} seconds")
