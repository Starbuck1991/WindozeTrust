"""Exercise repeated real worker calls and compare with standalone CLI reports.
The APK fixture is never executed. No performance threshold on shared CI runners.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

root=pathlib.Path(sys.argv[1])
apk=pathlib.Path(sys.argv[2])
repo=pathlib.Path(__file__).resolve().parents[1]
script=repo/"src-tauri/src/analyzer_worker.py"
helper=repo/"src-tauri/src/exodus_local.py"

def run(args):
    p=subprocess.run([str(x) for x in args],capture_output=True,encoding="utf-8",errors="replace",timeout=120)
    if p.returncode:
        raise RuntimeError(f"{args[0]} returned {p.returncode}: {p.stderr[-1000:]}")
    return p.stdout

def normalize(mode,v):
    if mode=="Quark":
        for crime in v["crimes"]:
            for field in ("sequence", "register"):
                crime[field] = sorted(crime[field], key=lambda x: json.dumps(x, sort_keys=True))
        v["crimes"].sort(key=lambda x: x["rule"])
        return v
    if mode=="APKiD":
        return sorted(json.dumps(x.get("matches",{}),sort_keys=True) for x in v["files"])
    return {k:v[k] for k in ("trackers","class_count","certificate_sha256","permissions")}

with tempfile.TemporaryDirectory() as work:
    work=pathlib.Path(work)
    for mode,folder,config in [
        ("Quark","quark",root/"quark-rules/rules"),
        ("APKiD","apkid",work),
        ("Exodus","exodus",root/"trackers.json")]:
        exe=root/folder/"Scripts/python.exe"
        base=work/(mode+"-baseline.json")
        start=time.monotonic()
        if mode=="Quark":
            env={k:v for k,v in os.environ.items() if not k.upper().startswith("PYTHON")}
            env["PYTHONHASHSEED"]="20261215"
            # Identical interpreter/hash seed for unmodified Quark and optimized worker.
            flags=["-P","-s","-u"]
            for name in ("quark_graph","quark_memory","quark_speed"):
                subprocess.run([str(exe),*flags,str(script.with_name(name+".py"))], env=env, check=True, timeout=120)
            baseline_request=json.dumps({"apk":str(apk),"output":str(base)})+"\n"
            p=subprocess.run([str(exe),*flags,str(script),mode,str(config),str(helper)],
                             input=baseline_request,env=env,capture_output=True,encoding="utf-8",errors="replace",timeout=120)
            assert p.returncode==0 and base.is_file() and '"ok": true' in p.stdout, p.stdout+p.stderr
        elif mode=="APKiD":
            base.write_text(run([root/folder/"Scripts/apkid.exe","-j",apk]),encoding="utf-8")
        else:
            run([exe,"-I",helper,apk,config,base])
        expected=normalize(mode,json.loads(base.read_text(encoding="utf-8-sig")))
        baseline=time.monotonic()-start
        files=[work/f"{mode}-{n}.json" for n in range(3)]
        requests="".join(json.dumps({"apk":str(apk),"output":str(f)})+"\n" for f in files)
        start=time.monotonic()
        if mode=="Quark":
            messages=[]
            for n,f in enumerate(files):
                request=json.dumps({"apk":str(apk),"output":str(f)})+"\n"
                # Two requests on the first input verify that Quark serves only one.
                extra=work/"must-not-exist.json"
                if n==0:
                    request+=json.dumps({"apk":str(apk),"output":str(extra)})+"\n"
                p=subprocess.run([str(exe),*flags,str(script.with_name("quark_worker.py")),mode,str(config),str(helper)],
                                 input=request,env=env,capture_output=True,encoding="utf-8",errors="replace",timeout=180)
                assert p.returncode==0, p.stderr
                rows=[json.loads(line[len("WT_RESULT "):]) for line in p.stdout.splitlines() if line.startswith("WT_RESULT ")]
                assert len(rows)==1 and not extra.exists(), (rows,extra.exists())
                messages.extend(rows)
            inventory=sorted(p.name for p in config.glob("*.json"))
            assert [r["rule"] for r in expected["crimes"]]==inventory
        else:
            p=subprocess.run([str(exe),"-I","-u",str(script),mode,str(config),str(helper)],input=requests,capture_output=True,encoding="utf-8",errors="replace",timeout=180)
            if p.returncode:
                raise RuntimeError(f"{mode} worker exited {p.returncode}: {p.stderr[-1000:]}")
            messages=[json.loads(line[len("WT_RESULT "):]) for line in p.stdout.splitlines() if line.startswith("WT_RESULT ")]
        assert len(messages)==3 and all(m["ok"] for m in messages), (mode,messages)
        for f in files:
            actual=normalize(mode,json.loads(f.read_text(encoding="utf-8-sig")))
            assert actual==expected, f"{mode}: worker/standalone difference"
        print(f"{mode}: standalone {baseline:.2f} s; 3 worker requests {time.monotonic()-start:.2f} s")
