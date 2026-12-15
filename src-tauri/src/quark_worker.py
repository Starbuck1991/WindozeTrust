"""One APK per process: the pinned DexTrace graph report is drained in-place.
The worker uses the same JSON-line protocol as the persistent analyzers.
No APK code is executed; all rules and search limits are retained.
"""
import contextlib
import importlib.metadata
import importlib.util
import json
import os
import pathlib
import sys


def load_optimization(name):
    path = pathlib.Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.install()


def main():
    mode, config, _helper = sys.argv[1:4]
    protocol = sys.stdout
    line = sys.stdin.readline()
    if not line:
        return
    try:
        if mode != "Quark" or os.environ.get("PYTHONHASHSEED") != "20261215":
            raise RuntimeError("Invalid Quark worker configuration")
        request = json.loads(line)
        output = pathlib.Path(request["output"])
        output.unlink(missing_ok=True)
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            with contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
                for name in ("quark_graph", "quark_memory", "quark_speed"):
                    load_optimization(name)
                entries = importlib.metadata.entry_points(group="console_scripts", name="quark")
                if len(entries) != 1:
                    raise RuntimeError("Quark CLI entry point unavailable")
                entry = next(iter(entries)).load()
                sys.argv = ["quark", "-a", request["apk"], "-r", config,
                            "-o", str(output), "--core-library", "dextrace"]
                try:
                    entry()
                except SystemExit as exc:
                    if exc.code not in (0, None):
                        raise RuntimeError("Quark exit " + str(exc.code))
        if not output.is_file() or output.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("Missing or oversized analyzer output")
        data = json.loads(output.read_text(encoding="utf-8-sig"))
        if not isinstance(data.get("crimes"), list):
            raise ValueError("Invalid analyzer output")
        result = {"ok": True}
    except Exception as exc:
        result = {"ok": False, "error": str(exc)[:1000]}
    print("WT_RESULT " + json.dumps(result, ensure_ascii=True), file=protocol, flush=True)
    # The Rust host disposes this process after the response. Never reuse
    # a drained DexTrace report or retain any graph across APKs.


if __name__ == "__main__":
    main()
