"""Persistent isolated analyzer worker. Uses the pinned packages' installed CLI
entry points; no new detection rules. One request at a time; the Rust host
kills/restarts the worker on deadline or cancellation. Never executes APKs.
"""
import contextlib
import gc
import importlib.metadata
import json
import os
import pathlib
import sys
import traceback

def main():
    mode,config,helper=sys.argv[1:4]
    protocol=sys.stdout
    # Keep console output separate from the JSON-lines protocol.
    with open(os.devnull,"w",encoding="utf-8") as quiet:
        with contextlib.redirect_stdout(quiet),contextlib.redirect_stderr(quiet):
            if mode=="Exodus":
                import importlib.util
                spec=importlib.util.spec_from_file_location("wt_exodus",helper)
                module=importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                rules=module.load_rules(config)
            else:
                name={"Quark":"quark","APKiD":"apkid"}[mode]
                entries=importlib.metadata.entry_points(group="console_scripts",name=name)
                if len(entries)!=1:
                    raise RuntimeError("CLI entry point unavailable")
                entry=next(iter(entries)).load()
        for line in sys.stdin:
            try:
                request=json.loads(line)
                apk=request["apk"]
                output=pathlib.Path(request["output"])
                output.unlink(missing_ok=True)
                with contextlib.redirect_stdout(quiet),contextlib.redirect_stderr(quiet):
                    if mode=="Exodus":
                        output.write_text(json.dumps(module.scan(apk,rules),ensure_ascii=False),encoding="utf-8")
                    else:
                        args=[name,"-a",apk,"-r",config,"-o",str(output)] if mode=="Quark" else [name,"-j",apk]
                        old=sys.argv
                        try:
                            sys.argv=args
                            if mode=="APKiD":
                                with output.open("w",encoding="utf-8") as out,contextlib.redirect_stdout(out):
                                    try:
                                        entry()
                                    except SystemExit as exc:
                                        if exc.code not in (0,None):
                                            raise RuntimeError("APKiD exit "+str(exc.code))
                            else:
                                try:
                                    entry()
                                except SystemExit as exc:
                                    if exc.code not in (0,None):
                                        raise RuntimeError("Quark exit "+str(exc.code))
                        finally:
                            sys.argv=old
                if not output.is_file() or output.stat().st_size>16*1024*1024:
                    raise ValueError("Missing or oversized analyzer output")
                # Do not signal success for malformed or incomplete JSON.
                data=json.loads(output.read_text(encoding="utf-8-sig"))
                field={"Quark":"crimes","APKiD":"files","Exodus":"trackers"}[mode]
                if not isinstance(data.get(field),list):
                    raise ValueError("Invalid analyzer output")
                result={"ok":True}
            except Exception as exc:
                result={"ok":False,"error":str(exc)[:1000]}
            finally:
                gc.collect()
            print("WT_RESULT "+json.dumps(result,ensure_ascii=True),file=protocol,flush=True)
if __name__=="__main__":
    main()
