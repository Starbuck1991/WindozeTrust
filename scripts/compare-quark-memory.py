"""Require complete identical rule results and graph before accepting RAM changes."""
import json
import sys
from pathlib import Path


def load(root):
    root = Path(root)
    rows = [json.loads(line) for line in (root / "profile.jsonl").read_text(encoding="utf-8").splitlines()]
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    sample = next(r for r in rows if r["event"] == "sample")
    graph = next((r for r in rows if r["event"] == "graph_fingerprint"), {})
    done = [r for r in rows if r["event"] == "rule_done"]
    by_rule = {r["rule"]: (r["stages"], r["confidence"]) for r in done}
    complete = summary["status"] == "complete" and len(done) == len(by_rule) == len(sample["rules"])
    report = json.loads((root / "quark.json").read_text(encoding="utf-8-sig")) if complete else {}
    # Wrapper lists are assembled from sets; preserve their contents, not incidental order.
    for crime in report.get("crimes", []):
        for field in ("sequence", "register"):
            crime[field] = sorted(crime[field], key=lambda x: json.dumps(x, sort_keys=True))
    if report:
        report["crimes"].sort(key=lambda x: x["rule"])
    return summary, sample, graph, by_rule, complete, report


a, sa, ga, ra, ca, ja = load(sys.argv[1])
b, sb, gb, rb, cb, jb = load(sys.argv[2])
same_input = sa["sha256"] == sb["sha256"] and sa["rules"] == sb["rules"]
same_graph = bool(ga and gb) and all(ga[k] == gb[k] for k in ("sha256", "methods", "calls"))
mismatches = sorted(k for k in ra.keys() | rb.keys() if ra.get(k) != rb.get(k))
same_report = bool(ja and jb) and ja == jb
base_peak, new_peak = a["peak_rss_bytes"], b["peak_rss_bytes"]
report = {
    "same_input": same_input, "same_graph": same_graph,
    "baseline_complete": ca, "compact_complete": cb,
    "baseline_rules": len(ra), "compact_rules": len(rb),
    "rule_mismatches": mismatches, "same_json_report": same_report,
    "baseline_peak_mib": round(base_peak / 2**20, 2),
    "compact_peak_mib": round(new_peak / 2**20, 2),
    "peak_reduction_percent": round((1 - new_peak / base_peak) * 100, 2) if base_peak else None,
    "target_below_2_gib": new_peak < 2**31,
    "baseline_seconds": a["seconds"], "compact_seconds": b["seconds"],
}
print(json.dumps(report, indent=2))
(Path(sys.argv[2]) / "memory-comparison.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
if not (same_input and same_graph and ca and cb and not mismatches and same_report and 0 < new_peak < base_peak):
    raise SystemExit(1)
