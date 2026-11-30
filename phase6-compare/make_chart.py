"""Phase 6: derive the comparison sets from matrix.csv, check them against Phase 5, draw the chart.

Run from anywhere:  python -I phase6-compare/make_chart.py
The numbers quoted in comparison.md are printed here, so the report cannot drift from the matrix.
The script stops if matrix.csv disagrees with phase5-verify/findings.csv.
"""
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATRIX = HERE / "matrix.csv"
PHASE5 = HERE.parent / "phase5-verify" / "findings.csv"
OUT = HERE / "detection-overlap.png"
APPROACHES = {"LLM": "llm", "SAST": "sast", "DAST": "dast"}
CLASSES = ["Confirmed", "False positive", "Unconfirmed"]


def load(path):
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


rows = load(MATRIX)
phase5 = load(PHASE5)
ids = [r["finding_id"] for r in rows]
order = {fid: i for i, fid in enumerate(ids)}
fmt = lambda s: ", ".join(sorted(s, key=order.get)) or "-"
cls = {r["finding_id"]: r["final_classification"] for r in rows}
det = {name: {r["finding_id"] for r in rows if r[col] == "Yes"} for name, col in APPROACHES.items()}


def p5_class(text):
    return next((c for c in CLASSES if text.startswith(c)), text)


def only(*names):
    """Rows detected by exactly these approaches."""
    return {i for i in ids if {n for n in det if i in det[n]} == set(names)}


sets = {
    "LLM only": only("LLM"),
    "SAST only": only("SAST"),
    "DAST only": only("DAST"),
    "LLM + SAST": only("LLM", "SAST"),
    "LLM + DAST": only("LLM", "DAST"),
    "SAST + DAST": only("SAST", "DAST"),
    "All three": only("LLM", "SAST", "DAST"),
}
by_class = {c: {i for i in ids if cls[i] == c} for c in CLASSES}
table = {name: {c: len(s & by_class[c]) for c in CLASSES} for name, s in det.items()}
two_plus = {i for i in ids if sum(i in s for s in det.values()) >= 2}

# Stricter alternative view (sensitivity): LLM counts only claimed issues, DAST only ZAP alerts
strict_llm = {r["finding_id"] for r in rows if "claimed" in r["llm_runs"]}
strict_dast = {r["finding_id"] for r in rows if r["dast_zap"] == "Yes"}
a_claims = {r["finding_id"] for r in rows if "A:claimed" in r["llm_runs"]}
b_claims = {r["finding_id"] for r in rows if "B:claimed" in r["llm_runs"]}
a_safe = {r["finding_id"] for r in rows if "A:rated-likely-FP" in r["llm_runs"]}
b_safe = {r["finding_id"] for r in rows if "B:rated-likely-FP" in r["llm_runs"]}


def split(s):
    return ", ".join(f"{c}: {len(s & by_class[c])} ({fmt(s & by_class[c])})" for c in CLASSES)


print(f"Rows: {len(rows)}   " + "  ".join(f"{c}: {len(by_class[c])} ({fmt(by_class[c])})" for c in CLASSES))
for name, s in det.items():
    print(f"{name:<5} {len(s):>2} rows -> {split(s)}")
print()
for name, s in sets.items():
    print(f"{name:<12} {len(s):>2}  {fmt(s)}")
print(f"\nDetected by 2+ approaches: {len(two_plus)} ({fmt(two_plus)})")
print(f"Strict view - LLM claimed: {len(strict_llm)} -> {split(strict_llm)}")
print(f"Strict view - ZAP alerts:  {len(strict_dast)} -> {split(strict_dast)}")
print(f"Run A claimed {len(a_claims)} -> {split(a_claims)}")
print(f"Run B claimed {len(b_claims)} -> {split(b_claims)}")
print(f"Run A rated likely FP {len(a_safe)} -> {split(a_safe)}")
print(f"Run B rated likely FP {len(b_safe)} -> {split(b_safe)}")

p5 = {r["finding_id"]: p5_class(r["final_classification"]) for r in phase5}
checks = {
    "same finding IDs as Phase 5": set(ids) == set(p5) and len(ids) == len(set(ids)) == len(phase5),
    "same classifications as Phase 5": cls == p5,
    "13 rows: 0 confirmed, 7 FP, 6 unconfirmed": [len(rows)] + [len(by_class[c]) for c in CLASSES] == [13, 0, 7, 6],
    "2+ set matches Phase 5 (10 two-of-three findings)":
        two_plus == {"L1", "L4", "L5", "L6", "L7", "L8", "L9", "L10", "L11", "L12"},
    "two_of_three column consistent": all((r["two_of_three"] == "yes") == (r["finding_id"] in two_plus) for r in rows),
    "sets partition all rows": sum(len(s) for s in sets.values()) == len(rows),
}
print()
for k, ok in checks.items():
    print(f"[{'ok' if ok else 'FAIL'}] {k}")
if not all(checks.values()):
    sys.exit(1)

# --- chart --------------------------------------------------------------------
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1, 1.15]})

names = list(det)
colors = {"Confirmed": "#C44E52", "False positive": "#C7CED6", "Unconfirmed": "#4C72B0"}
bottom = [0] * len(names)
for c in CLASSES:
    vals = [table[n][c] for n in names]
    bars = ax1.bar(names, vals, bottom=bottom, color=colors[c], label=f"{c} ({len(by_class[c])})")
    ax1.bar_label(bars, labels=[str(v) if v else "" for v in vals], label_type="center",
                  color="white" if c == "Unconfirmed" else "black")
    bottom = [b + v for b, v in zip(bottom, vals)]
ax1.set_title("Final classification of what each approach reported")
ax1.set_ylabel("Unique findings")
ax1.set_ylim(0, max(bottom) + 4)
ax1.legend(loc="upper right", fontsize=8, frameon=False)
ax1.spines[["top", "right"]].set_visible(False)

labels = list(sets)
vals = [len(sets[k]) for k in labels]
bars = ax2.barh(labels[::-1], vals[::-1], color="#55708F")
ax2.bar_label(bars, padding=3)
ax2.set_title(f"Overlap: who reported each of the {len(rows)} unique findings")
ax2.set_xlabel("Unique findings")
ax2.set_xlim(0, max(vals) + 2)
ax2.spines[["top", "right"]].set_visible(False)

fig.suptitle("EspoCRM 9.0.0 – injection and XSS findings after independent verification (0 confirmed)", fontsize=10)
fig.tight_layout()
fig.savefig(OUT, dpi=150)
print(f"\nChart written to {OUT.name}")
