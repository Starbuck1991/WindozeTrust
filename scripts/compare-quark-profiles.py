"""Compare every completed baseline rule with the experimental run."""
import json
import sys
from pathlib import Path


def load(path):
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    result = {}
    for e in events:
        if e["event"] == "rule_done":
            rule = e["rule"]
            if rule in result:
                raise ValueError("Duplicate rule: "+rule)
            result[rule] = e
    sample = next(e for e in events if e["event"] == "sample")
    return result, sample


old, sample = load(Path(sys.argv[1]) / "profile.jsonl")
new, actual = load(Path(sys.argv[2]) / "profile.jsonl")
assert sample["sha256"] == actual["sha256"], "APK changed"
assert sample["rules"] == actual["rules"], "Rule snapshot changed"
common = old.keys() & new.keys()
mismatch = [key for key in sorted(common)
            if old[key]["stages"] != new[key]["stages"] or
            old[key]["confidence"] != new[key]["confidence"]]
missing = sorted(old.keys() - new.keys())
report = {"baseline_completed": len(old), "experimental_completed": len(new),
          "compared": len(common), "mismatch": mismatch,
          "previously_completed_missing": missing,
          "previous_rule_seconds": sum(old[k]["seconds"] for k in common),
          "experimental_rule_seconds": sum(new[k]["seconds"] for k in common)}
print(json.dumps(report, indent=2))
(Path(sys.argv[2]) / "equivalence.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
if mismatch or missing or not common:
    raise SystemExit(1)
