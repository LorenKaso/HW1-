"""Compare the Phase 7 Semgrep before/after scans (same rules, same extracted EspoCRM 9.0.0 copy).

Run from the HW1 folder:  python -I phase7-remediation/sast-retest/compare.py
Reads semgrep-before.json and semgrep-after.json next to this file.
"""
import collections
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PATCHED = {
    "application/Espo/Core/WebSocket/Pusher.php": "L1",
    "application/Espo/Tools/EmailTemplate/Formatter.php": "L10",
    "client/res/templates/admin/template-manager/edit.tpl": "L7",
}


def load(name):
    data = json.loads((HERE / name).read_text(encoding="utf-8"))
    # Semgrep CE without login redacts extra.lines ("requires login"), so the code column is left out.
    hits = [(r["check_id"].split(".")[-1], r["path"].removeprefix("espocrm/"), r["start"]["line"])
            for r in data["results"]]
    return data.get("version"), hits


v_before, before = load("semgrep-before.json")
v_after, after = load("semgrep-after.json")
print(f"Semgrep {v_before} (before) / {v_after} (after), Phase 3 custom rules, same extracted copy of edc39c2")
print(f"Total findings: before {len(before)}, after {len(after)}, difference {len(after) - len(before)}")

sev = lambda hits: collections.Counter(h[0] for h in hits)
print("\nPer rule (before -> after):")
for rule in sorted(set(sev(before)) | set(sev(after))):
    print(f"  {rule:<36} {sev(before)[rule]:>4} -> {sev(after)[rule]:>4}")

print("\nHits in the three patched files:")
for path, finding in PATCHED.items():
    print(f"\n  {path}  ({finding})")
    for label, hits in (("before", before), ("after ", after)):
        rows = [h for h in hits if h[1] == path]
        if not rows:
            print(f"    {label}: none")
        for rule, _, line in rows:
            print(f"    {label}: {rule} :{line}")

outside = lambda hits: sorted(h for h in hits if h[1] not in PATCHED)
same = outside(before) == outside(after)
print(f"\nHits outside the patched files identical before and after: {'yes' if same else 'NO'}")
