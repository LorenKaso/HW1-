"""Phase 6: derive the comparison sets from matrix.csv, check the totals, draw the chart.

SAST is counted by distinct file:line location (R3): Semgrep's 499 results sit at 480 locations
because the INFO audit rule re-matches some lines that other rules also matched.

Run from anywhere:  python -I phase6-compare/make_chart.py
Every number quoted in comparison.md is printed here, so the report cannot drift from the matrix.
"""
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATRIX = HERE / "matrix.csv"
OUT = HERE / "detection-overlap.png"

with MATRIX.open(encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))

ids = [r["finding_id"] for r in rows]
llm = {r["finding_id"] for r in rows if r["llm"] == "Yes"}
llm_safe = {r["finding_id"] for r in rows if r["llm"] == "Mentioned rated safe"}
sast = {r["finding_id"] for r in rows if r["sast"] == "Yes"}
dast = {r["finding_id"] for r in rows if r["dast"] == "Yes"}
manual_safe = {r["finding_id"] for r in rows if "tested, safe" in r["dast_manual"]}
sast_locs = sum(int(r["sast_locations"]) for r in rows)
sast_warn = sum(int(r["sast_warning_locations"]) for r in rows)
dismissed = {r["finding_id"] for r in rows if "dismissed in triage" in r["initial_assessment_p2_4"]}
attached = {r["finding_id"] for r in rows if "not given an S-ID" in r["initial_assessment_p2_4"]}
promoted = sast - dismissed - attached
hits_of = lambda s: sum(int(r["sast_locations"]) for r in rows if r["finding_id"] in s)
RAW_HITS, RAW_LOCATIONS = 499, 480  # semgrep-custom.json: 499 results at 480 distinct file:line

a_claims = sorted(r["finding_id"] for r in rows if "A:claimed" in r["llm_runs"])
b_claims = sorted(r["finding_id"] for r in rows if "B:claimed" in r["llm_runs"])

def only(s, *others):
    out = set(s)
    for o in others:
        out -= o
    return out

sets = {
    "LLM only": only(llm, sast, dast),
    "SAST only": only(sast, llm, dast),
    "DAST only": only(dast, llm, sast),
    "LLM + SAST": (llm & sast) - dast,
    "LLM + DAST": (llm & dast) - sast,
    "SAST + DAST": (sast & dast) - llm,
    "All three": llm & sast & dast,
    "None": set(ids) - llm - sast - dast,
}

order = {fid: i for i, fid in enumerate(ids)}
fmt = lambda s: ", ".join(sorted(s, key=order.get)) or "-"

# --- consistency checks (numbers quoted in comparison.md) ---------------------
checks = {
    "rows == 24": len(rows) == 24,
    "unique ids": len(set(ids)) == len(ids),
    "SAST rows == 17": len(sast) == 17,
    "SAST locations == 19 (16 ERROR + 3 WARNING)": sast_locs == 19 and sast_warn == 3,
    "promoted (S-IDs): 11 locations / 10 rows": hits_of(promoted) == 11 and len(promoted) == 10,
    "dismissed ERROR: 7 locations / 6 rows": hits_of(dismissed) == 7 and len(dismissed) == 6,
    "attached audit hit: 1 location / 1 row (L8)": attached == {"L8"} and hits_of(attached) == 1,
    "tally-only audit locations == 461": RAW_LOCATIONS - sast_locs == 461,
    "LLM claims == 9 rows": len(llm) == 9,
    "A claims 7, B claims 8": len(a_claims) == 7 and len(b_claims) == 8,
    "LLM mentioned-safe == 4": len(llm_safe) == 4,
    "DAST rows == 2": len(dast) == 2,
    "manual tested-safe == 4": len(manual_safe) == 4,
    "sets partition all rows": sum(len(s) for s in sets.values()) == len(rows),
    "final classification still open": all(r["final_classification"] == "FILL FROM PHASE 5" for r in rows),
}
failed = [k for k, ok in checks.items() if not ok]

print(f"Rows: {len(rows)}")
print(f"LLM  claimed {len(llm)} rows; mentioned but rated safe {len(llm_safe)} ({fmt(llm_safe)})")
print(f"     run A claimed {len(a_claims)}: {fmt(a_claims)}")
print(f"     run B claimed {len(b_claims)}: {fmt(b_claims)}")
print(f"SAST {RAW_HITS} hits at {RAW_LOCATIONS} locations; {len(sast)} rows / {sast_locs} locations "
      f"({sast_locs - sast_warn} ERROR + {sast_warn} WARNING); tally-only {RAW_LOCATIONS - sast_locs} locations")
print(f"     promoted {len(promoted)} rows / {hits_of(promoted)} loc; dismissed {len(dismissed)} rows / "
      f"{hits_of(dismissed)} loc ({fmt(dismissed)}); attached audit hit {fmt(attached)}")
print(f"DAST {len(dast)} rows flagged by ZAP ({fmt(dast)}); manual tests rated safe: {fmt(manual_safe)}")
print()
for name, s in sets.items():
    print(f"{name:<12} {len(s):>2}  {fmt(s)}")
print()
for k, ok in checks.items():
    print(f"[{'ok' if ok else 'FAIL'}] {k}")
if failed:
    sys.exit(1)

# --- chart --------------------------------------------------------------------
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1.25, 1]})

# Left: who detected each of the 22 unique issues
labels = [k for k in sets if sets[k]]
vals = [len(sets[k]) for k in labels]
bars = ax1.barh(labels[::-1], vals[::-1], color="#4C72B0")
ax1.bar_label(bars, padding=3)
ax1.set_title(f"Which approaches detected each unique issue ({len(rows)} rows)")
ax1.set_xlabel("Unique issues")
ax1.set_xlim(0, max(vals) + 2)
ax1.spines[["top", "right"]].set_visible(False)

# Right: detected vs looked-at-and-rated-safe, per approach
approaches = ["LLM", "SAST", "DAST"]
detected = [len(llm), len(sast), len(dast)]
safe = [len(llm_safe), 0, len(manual_safe)]
x = range(len(approaches))
b1 = ax2.bar(x, detected, color="#4C72B0", label="Reported as possible vulnerability")
b2 = ax2.bar(x, safe, bottom=detected, color="#C7CED6",
             label="Examined, rated safe (LLM) / tested safe (manual DAST)")
ax2.bar_label(b1, label_type="center", color="white")
ax2.bar_label(b2, labels=[str(v) if v else "" for v in safe], label_type="center")
ax2.set_xticks(list(x), approaches)
ax2.set_ylabel("Unique issues")
ax2.set_title("Detections per approach (before Phase 5)")
ax2.legend(loc="upper right", fontsize=8, frameon=False)
ax2.set_ylim(0, max(d + s for d, s in zip(detected, safe)) + 4)
ax2.spines[["top", "right"]].set_visible(False)

fig.suptitle("EspoCRM 9.0.0 – injection and XSS findings, Phase 2–4 detection (final classification pending Phase 5)",
             fontsize=10)
fig.tight_layout()
fig.savefig(OUT, dpi=150)
print(f"\nChart written to {OUT}")
