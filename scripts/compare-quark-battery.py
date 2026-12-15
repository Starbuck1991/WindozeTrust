"""Compare a full optimized run with its original and optional optimized reference."""
import argparse
import json
import re
from pathlib import Path


def load(root):
    root = Path(root)
    rows, telemetry_fragments = [], []
    for number, line in enumerate((root / "profile.jsonl").read_text(encoding="utf-8").splitlines(), 1):
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            # Historical Windows profiles had competing appenders. Only
            # tolerate an unambiguous orphan RAM-sample suffix, never a rule.
            if re.fullmatch(r'\s*[a-z_]*rss_bytes":\s*\d+\s*}\s*', line):
                telemetry_fragments.append(number)
            else:
                raise
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    sample = next(r for r in rows if r["event"] == "sample")
    graph = next((r for r in rows if r["event"] == "graph_fingerprint"), None)
    rules = {}
    for r in rows:
        if r["event"] == "rule_done":
            if r["rule"] in rules:
                raise RuntimeError("Duplicate rule: "+r["rule"])
            rules[r["rule"]] = (r["stages"], r["confidence"])
    if len(rules) != summary["rules_completed"]:
        raise RuntimeError("Rule records do not match profile summary")
    return summary, sample, graph, rules, telemetry_fragments


def json_report(root):
    report = json.loads((Path(root) / "quark.json").read_text(encoding="utf-8-sig"))
    # Lists of evidence wrappers can be assembled from sets. Do not ignore
    # their contents or ordering within any individual wrapper.
    for crime in report["crimes"]:
        for field in ("sequence", "register"):
            crime[field] = sorted(crime[field], key=lambda x: json.dumps(x, sort_keys=True))
    report["crimes"].sort(key=lambda x: x["rule"])
    return report


p = argparse.ArgumentParser()
p.add_argument("baseline")
p.add_argument("candidate")
p.add_argument("--label", choices=("original", "optimized-reference"), required=True)
p.add_argument("--full", action="store_true")
args = p.parse_args()
a, sa, ga, ra, ta = load(args.baseline)
b, sb, gb, rb, tb = load(args.candidate)
same_input = sa["sha256"] == sb["sha256"] and sa["rules"] == sb["rules"]
common = ra.keys() & rb.keys()
missing = sorted(ra.keys() - rb.keys())
mismatches = sorted(k for k in common if ra[k] != rb[k])
complete = b["status"] == "complete" and len(rb) == b["rules_expected"] == len(sb["rules"])
same_graph = None
same_json = None
if args.full:
    same_graph = bool(ga and gb) and all(ga[k] == gb[k] for k in ("sha256", "methods", "calls"))
    same_json = bool(complete and a["status"] == "complete") and json_report(args.baseline) == json_report(args.candidate)
valid = bool(same_input and common and not missing and not mismatches and complete
             and (not args.full or (same_graph and same_json and len(ra) == len(rb))))
report = {
    "reference": args.label, "verified": valid, "same_input": same_input,
    "baseline_telemetry_fragment_lines": ta, "candidate_telemetry_fragment_lines": tb,
    "baseline_status": a["status"], "candidate_status": b["status"],
    "baseline_rules": len(ra), "candidate_rules": len(rb), "expected_rules": b["rules_expected"],
    "compared": len(common), "mismatches": mismatches, "missing_previous_rules": missing,
    "same_graph": same_graph, "same_json_report": same_json,
    "baseline_seconds": a["seconds"], "candidate_seconds": b["seconds"],
    "baseline_peak_mib": round(a["peak_rss_bytes"]/2**20, 2),
    "candidate_peak_mib": round(b["peak_rss_bytes"]/2**20, 2),
    "baseline_peak_kind": "kernel_peak" if "sampled_peak_rss_bytes" in a else "sampled",
}
print(json.dumps(report, indent=2))
(Path(args.candidate) / ("comparison-"+args.label+".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
if not valid:
    raise SystemExit(1)
