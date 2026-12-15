"""Profile the installed Quark CLI on one APK; never execute APK code.
Preserve partial results and Python stacks after an external timeout."""
import argparse
import os
import threading
import traceback
import functools
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import time
import zipfile


def emit(path, event, **fields):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"event": event, "time": time.time(), **fields}) + "\n")
        f.flush()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def child(apk, rules, out, backend, optimize, memory_optimize, speed_optimize):
    log = out / "profile.jsonl"
    with (out / "stacks.log").open("w", encoding="utf-8") as stacks:
        # The Windows native timed stack dumper itself produced access
        # violations at 15-second boundaries. Sample Python frames under the
        # GIL instead; this does not install native exception handlers.
        stop = threading.Event()
        main_id = threading.get_ident()
        def sample():
            while not stop.wait(15):
                frame = sys._current_frames().get(main_id)
                if frame is not None:
                    stacks.write(f"\nSample at {time.time()}\n")
                    stacks.write("".join(traceback.format_stack(frame)))
                    stacks.flush()
                del frame
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        try:
            emit(log, "import_start")
            from quark.core.quark import Quark
            if optimize:
                from importlib.util import spec_from_file_location, module_from_spec
                spec = spec_from_file_location("wt_graph", Path(__file__).with_name("quark-graph-experiment.py"))
                optimization = module_from_spec(spec)
                spec.loader.exec_module(optimization)
                optimization.install()
                emit(log, "experimental_graph_search")
            if memory_optimize:
                spec = spec_from_file_location("wt_memory", Path(__file__).with_name("quark-memory-experiment.py"))
                memory = module_from_spec(spec)
                spec.loader.exec_module(memory)
                memory.install()
                emit(log, "experimental_memory")
            if speed_optimize:
                spec = spec_from_file_location("wt_speed", Path(__file__).with_name("quark-speed-experiment.py"))
                speed = module_from_spec(spec)
                spec.loader.exec_module(speed)
                speed.install()
                emit(log, "experimental_speed")
            entry = next(iter(importlib.metadata.entry_points(
                group="console_scripts", name="quark"))).load()
            emit(log, "import_done", quark=importlib.metadata.version("quark-engine"))
            state = {"rule": None, "stats": {}, "depth": {}}

            import psutil
            this_process = psutil.Process()
            def memory_stats():
                info = this_process.memory_info()
                return {"rss_bytes": info.rss, "kernel_peak_rss_bytes": getattr(info, "peak_wset", info.rss)}

            def graph_digest(backend):
                h = hashlib.sha256()
                count = 0
                def sig(method):
                    return (method.class_name, method.name, method.descriptor)
                def feed(value):
                    h.update(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode())
                    h.update(b"\n")
                for key, method in backend._method_by_sig.items():
                    feed(("method", key, sig(method), method.cache.external, method.cache.is_android_api))
                for caller, edges in backend._calls_by_caller.items():
                    feed(("caller", sig(caller)))
                    for callee, offset in edges:
                        feed((sig(callee), offset))
                        count += 1
                for callee, callers in backend._callers_by_callee.items():
                    feed(("callee", sig(callee), sorted(sig(caller) for caller in callers)))
                for caller, edges in backend._calls_by_caller_sig.items():
                    feed(("evidence", caller))
                    for edge in edges:
                        feed(edge)
                emit(log, "graph_fingerprint", sha256=h.hexdigest(), methods=len(backend._method_by_sig),
                     calls=count)

            def wrap_phase(cls, name):
                original = getattr(cls, name)
                phase = cls.__name__ + "." + name
                @functools.wraps(original)
                def wrapped(self, *args, **kwargs):
                    emit(log, "phase_start", phase=phase, **memory_stats())
                    start = time.perf_counter()
                    try:
                        result = original(self, *args, **kwargs)
                    except BaseException:
                        emit(log, "phase_error", phase=phase,
                             seconds=time.perf_counter()-start)
                        raise
                    emit(log, "phase_done", phase=phase,
                         seconds=time.perf_counter()-start, **memory_stats())
                    if cls.__name__ == "DexTraceImp" and name == "__init__":
                        graph_digest(self)
                    return result
                setattr(cls, name, wrapped)

            wrap_phase(Quark, "__init__")
            if backend == "dextrace":
                from quark.core.dextraceapkinfo import DexTraceImp
                for name in ("__init__", "_build_graph", "_register_abstract_methods",
                             "_register_no_caller_callee_methods"):
                    wrap_phase(DexTraceImp, name)

            def wrap_operation(name):
                original = getattr(Quark, name)
                @functools.wraps(original)
                def wrapped(self, *args, **kwargs):
                    if state["rule"] is None:
                        return original(self, *args, **kwargs)
                    stats = state["stats"].setdefault(name, {
                        "calls": 0, "outer_seconds": 0.0, "max_seconds": 0.0})
                    stats["calls"] += 1
                    depth = state["depth"].get(name, 0)
                    state["depth"][name] = depth+1
                    start = time.perf_counter() if depth == 0 else None
                    try:
                        result = original(self, *args, **kwargs)
                        if name == "find_api_usage" and result is not None:
                            stats["candidates"] = stats.get("candidates", 0)+len(result)
                        return result
                    finally:
                        state["depth"][name] = depth
                        if start is not None:
                            elapsed = time.perf_counter()-start
                            stats["outer_seconds"] += elapsed
                            stats["max_seconds"] = max(stats["max_seconds"], elapsed)
                setattr(Quark, name, wrapped)

            for name in ("find_api_usage", "find_intersection", "find_previous_method",
                         "check_sequence", "check_parameter", "_evaluate_method"):
                wrap_operation(name)
            original = Quark.run
            @functools.wraps(original)
            def run(self, rule):
                state.update(rule=rule.rule_filename, stats={}, depth={})
                emit(log, "rule_start", rule=rule.rule_filename, description=rule.crime)
                start = time.perf_counter()
                try:
                    result = original(self, rule)
                    emit(log, "rule_done", rule=rule.rule_filename,
                         seconds=time.perf_counter()-start,
                         confidence=sum(rule.check_item)*20,
                         stages=list(rule.check_item), operations=state["stats"])
                    return result
                finally:
                    state["rule"] = None
            Quark.run = run
            sys.argv = ["quark", "-a", str(apk), "-r", str(rules),
                        "--core-library", backend, "-o", str(out / "quark.json")]
            try:
                entry()
            except SystemExit as exc:
                if exc.code not in (0, None):
                    raise
            actual = sorted(r["rule"] for r in json.loads(
                (out / "quark.json").read_text(encoding="utf-8-sig"))["crimes"])
            expected = sorted(p.name for p in rules.rglob("*.json"))
            if not expected or actual != expected:
                raise RuntimeError("Quark rule inventory mismatch")
            emit(log, "complete", rules=len(actual), **memory_stats())
            return 0
        finally:
            stop.set()
            sampler.join(timeout=2)


def parent(apk, rules, out, timeout, backend, optimize, memory_optimize, speed_optimize, hash_seed):
    import psutil
    out.mkdir(parents=True, exist_ok=False)
    log = out / "profile.jsonl"
    resource_log = out / "resources.jsonl"
    with zipfile.ZipFile(apk) as z:
        dex = [{"name": i.filename, "bytes": i.file_size}
               for i in z.infolist() if i.filename.lower().endswith(".dex")]
    manifest = [{"name": p.relative_to(rules).as_posix(), "sha256": digest(p)}
                for p in sorted(rules.rglob("*.json"))]
    emit(log, "sample", apk=apk.name, sha256=digest(apk), bytes=apk.stat().st_size,
         dex=dex, rules=manifest, timeout_seconds=timeout, backend=backend, hash_seed=hash_seed)
    start = time.monotonic()
    status = "error"
    with (out / "console.log").open("w", encoding="utf-8") as console:
        command = [sys.executable, "-P", "-s", "-u", str(Path(__file__).resolve()),
                   str(apk), str(rules), str(out), "--child", "--backend", backend]
        if optimize:
            command.append("--optimize")
        if memory_optimize:
            command.append("--memory-optimize")
        if speed_optimize:
            command.append("--speed-optimize")
        # -I also ignores PYTHONHASHSEED. Remove Python environment overrides,
        # preserve the isolated import path with -P/-s, then fix only the hash seed.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
        env["PYTHONHASHSEED"] = str(hash_seed)
        process = subprocess.Popen(command, stdout=console, stderr=subprocess.STDOUT, env=env)
        try:
            monitored = psutil.Process(process.pid)
            while process.poll() is None:
                elapsed = time.monotonic()-start
                if elapsed >= timeout:
                    status = "timeout"
                    process.kill()
                    break
                try:
                    cpu = monitored.cpu_times()
                    info = monitored.memory_info()
                    emit(resource_log, "resource", elapsed=elapsed,
                         cpu_seconds=cpu.user+cpu.system,
                         rss_bytes=info.rss, kernel_peak_rss_bytes=getattr(info, "peak_wset", info.rss))
                except psutil.Error:
                    pass
                try:
                    process.wait(timeout=min(.25, max(.01, timeout-elapsed)))
                except subprocess.TimeoutExpired:
                    pass
            process.wait()
            if status != "timeout":
                status = "complete" if process.returncode == 0 else "error"
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    # Parent and child never append to the same file concurrently.
    # Merge complete records only after exit. Flag malformed events rather
    # than silently dropping them from successful analyses.
    rows = []
    malformed = []
    for path in (log, resource_log):
        if not path.exists():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                malformed.append({"file": path.name, "line": number})
    if malformed and status == "complete":
        status = "error"
    if not malformed:
        rows.sort(key=lambda r: r["time"])
        log.write_text("".join(json.dumps(r)+"\n" for r in rows), encoding="utf-8")
    done = [r for r in rows if r["event"] == "rule_done"]
    started = [r for r in rows if r["event"] == "rule_start"]
    active = started[-1] if len(started) > len(done) else None
    if status == "complete" and not any(r["event"] == "complete" for r in rows):
        status = "error"
    summary = {"status": status, "exit_code": process.returncode, "seconds": time.monotonic()-start,
               "peak_rss_bytes": max((max(r.get("rss_bytes",0), r.get("kernel_peak_rss_bytes",0)) for r in rows),default=0),
               "sampled_peak_rss_bytes": max((r.get("rss_bytes",0) for r in rows),default=0),
               "rules_completed": len(done), "rules_expected": len(manifest),
               "hash_seed": hash_seed, "malformed_records": malformed,
               "active_rule_at_stop": active,
               "slowest_rules": sorted(done, key=lambda x: x["seconds"], reverse=True)[:10],
               "last_phase": next((r for r in reversed(rows)
                                   if r["event"].startswith("phase_")), None)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if status == "error":
        print((out / "console.log").read_text(encoding="utf-8", errors="replace")[-4000:])
    return {"complete": 0, "timeout": 124, "error": 1}[status]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("rules", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--timeout", type=int, default=420)
    parser.add_argument("--backend", choices=("dextrace", "androguard"), default="dextrace")
    parser.add_argument("--optimize", action="store_true")
    parser.add_argument("--memory-optimize", action="store_true")
    parser.add_argument("--speed-optimize", action="store_true")
    parser.add_argument("--hash-seed", type=int, default=20261215)
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    apk, rules, out = (p.resolve() for p in (args.apk, args.rules, args.out))
    if args.memory_optimize and (not args.optimize or args.backend != "dextrace"):
        parser.error("Memory experiment requires optimized DexTrace")
    if args.speed_optimize and not args.memory_optimize:
        parser.error('Speed experiment requires the compact memory variant')
    if not 0 <= args.hash_seed <= 4294967295:
        parser.error("Hash seed out of range")
    if args.child:
        sys.exit(child(apk, rules, out, args.backend, args.optimize, args.memory_optimize, args.speed_optimize))
    if not apk.is_file() or not rules.is_dir() or args.timeout < 1:
        parser.error("APK, rule directory and positive timeout required")
    sys.exit(parent(apk, rules, out, args.timeout, args.backend, args.optimize, args.memory_optimize, args.speed_optimize, args.hash_seed))
