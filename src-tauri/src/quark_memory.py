"""Memory optimization for pinned Quark/DexTrace, isolated one-APK worker.
Keep every invoke, endpoint and offset. Only the temporary graph report is
compacted; the bytecode disassembler and rule engine are unchanged.
"""
import importlib.metadata


def compact_calls(self, limit=None):
    methods = {}
    source = {}
    count = 0

    def endpoint(raw):
        result = methods.get(raw)
        if result is None:
            result = dict(zip(("class", "method", "proto"), raw))
            methods[raw] = result
        return result

    # Same iteration and resolution as DexTrace 26.9.1's original scanner.
    for method_idx, code_off in self._iter_all_methods_code_off():
        caller = self._get_method(method_idx)
        if not caller:
            continue
        caller = endpoint(caller)
        for _opcode, offset, callee_idx, _regs in self._iter_invokes(code_off):
            callee = self._get_method(callee_idx)
            if not callee:
                continue
            # Quark's pinned graph builder reads only endpoints and offset.
            yield {"caller": caller, "callee": endpoint(callee),
                   "offset": offset, "source": source}
            count += 1
            if limit and count >= limit:
                return


def drain_graph_report(self, report):
    """Release each temporary call as the unchanged graph builder reads it."""
    calls = report["dex"]["api_calls"]
    if not isinstance(calls, list):
        raise RuntimeError("Unexpected DexTrace call report")
    for idx, call in enumerate(calls):
        calls[idx] = None
        if isinstance(call, dict):
            yield call
    calls.clear()


def install():
    from dextrace.core.dex_api_extractor import DexApiExtractor
    from quark.core import dextraceapkinfo
    if (importlib.metadata.version("quark-engine"),
        importlib.metadata.version("dextrace")) != ("26.10.1", "26.9.1"):
        raise RuntimeError("Memory experiment requires the pinned versions")
    original_report = dextraceapkinfo.extract_api_calls
    original_scan = DexApiExtractor.extract_api_calls
    used = False

    def graph_report(*args, **kwargs):
        nonlocal used
        if used:
            raise RuntimeError("Memory experiment supports one graph per process")
        used = True
        # Change only the private scan producing Quark's temporary graph.
        DexApiExtractor.extract_api_calls = compact_calls
        try:
            return original_report(*args, **kwargs)
        finally:
            DexApiExtractor.extract_api_calls = original_scan

    dextraceapkinfo.extract_api_calls = graph_report
    dextraceapkinfo.DexTraceImp._extract_api_calls = drain_graph_report


def self_test():
    from dextrace.core.dex_api_extractor import DexApiExtractor

    class Fake:
        def _iter_all_methods_code_off(self):
            return [(1, 100), (2, 200), (3, 300)]

        def _get_method(self, idx):
            return {1: ("La;", "a", "()V"), 2: ("Lb;", "b", "(I)V")}.get(idx)

        def _iter_invokes(self, off):
            return [("invoke-static", 6, 2, ["v0"]),
                    ("invoke-direct", 2, 1, []),
                    ("invoke-static", 9, 3, []),
                    ("invoke-static", 6, 2, ["v1"])]

    for limit in (None, 1, 3, 20):
        expected = [c.to_dict() for c in DexApiExtractor.extract_api_calls(Fake(), limit)]
        actual = list(compact_calls(Fake(), limit))
        assert [(c["caller"], c["callee"], c["invoke"]["offset"]) for c in expected] == [
            (c["caller"], c["callee"], c["offset"]) for c in actual]
        report = {"dex": {"api_calls": actual.copy()}}
        assert list(drain_graph_report(None, report)) == actual
        assert report["dex"]["api_calls"] == []
    print("Compact scanner: endpoints, duplicates, order, missing methods and offsets preserved")


if __name__ == "__main__":
    self_test()
