"""Verify the speed experiment retains the exact graph and previous rule results."""
import json
import sys
from pathlib import Path


def load(root):
    root = Path(root)
    rows = [json.loads(line) for line in (root / "profile.jsonl").read_text(encoding="utf-8").splitlines()]
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    sample = next(r for r in rows if r["event"] == "sample")
    graph = next(r for r in rows if r["event"] == "graph_fingerprint")
    rules = {r["rule"]: r for r in rows if r["event"] == "rule_done"}
    return summary, sample, graph, rules


a, sa, ga, ra = load(sys.argv[1])
b, sb, gb, rb = load(sys.argv[2])
same_input = sa["sha256"] == sb["sha256"] and sa["rules"] == sb["rules"]
same_graph = all(ga[k] == gb[k] for k in ("sha256", "methods", "calls"))
mismatch = sorted(k for k in ra.keys() & rb.keys()
                  if (ra[k]["stages"], ra[k]["confidence"]) !=
                     (rb[k]["stages"], rb[k]["confidence"]))
missing = sorted(ra.keys() - rb.keys())
report = {
    "same_input": same_input, "same_graph": same_graph,
    "baseline_rules": len(ra), "experimental_rules": len(rb),
    "missing_previous_rules": missing, "mismatches": mismatch,
    "baseline_seconds": a["seconds"], "experimental_seconds": b["seconds"],
    "baseline_peak_mib": round(a["peak_rss_bytes"]/2**20, 2),
    "experimental_peak_mib": round(b["peak_rss_bytes"]/2**20, 2),
    "target_rule_seconds": {
        rule: {"before": ra.get(rule, {}).get("seconds"),
               "after": rb.get(rule, {}).get("seconds")}
        for rule in ("00190.json", "00126.json", "00280.json")
    },
    "newly_completed": sorted(rb.keys() - ra.keys())
}
print(json.dumps(report, indent=2))
(Path(sys.argv[2]) / "speed-comparison.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
if not (same_input and same_graph and len(ra) == 279 and not missing and not mismatch
        and b["status"] == "complete" and len(rb) == b["rules_expected"]):
    raise SystemExit(1)
