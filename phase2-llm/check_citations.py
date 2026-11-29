"""Check every file:line citation in an LLM response against the pinned EspoCRM commit.

Usage (from the HW1 folder):
    python phase2-llm/check_citations.py phase2-llm/responses/A-run1.md > phase2-llm/responses/A-run1.citations.csv

A citation is "<name>.<php|js|tpl|json|html>:<line>" or ":<from>-<to>", with or without a leading path.
Short names (e.g. "Pusher.php:414") are resolved against inputs/file-list.txt.
Output columns: cited, resolved_path, status, code_at_line
  status = ok | not_in_excerpt | line_out_of_range | file_not_in_bundle | ambiguous_name
  not_in_excerpt: the line exists in the repository but was omitted from the excerpt the model was given,
  so the model could not have seen it.
"""
import csv
import re
import subprocess
import sys
from pathlib import Path

COMMIT = "edc39c229c67cfe2198bed98a229a3719aeb01b2"
ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT / "espocrm"
FILE_LIST = Path(__file__).resolve().parent / "inputs" / "file-list.txt"

CITE = re.compile(r"([\w./-]+\.(?:php|js|tpl|json|html)):(\d+)(?:\s*[-–]\s*(\d+))?")


def load_file(path, cache={}):
    if path not in cache:
        out = subprocess.run(["git", "-C", str(REPO), "show", f"{COMMIT}:{path}"],
                             capture_output=True, text=True, encoding="utf-8")
        cache[path] = out.stdout.splitlines() if out.returncode == 0 else None
    return cache[path]


def resolve(name, paths):
    name = name.lstrip("./")
    exact = [p for p in paths if p == name or p.endswith("/" + name)]
    if len(exact) == 1:
        return exact[0], None
    if len(exact) > 1:
        return None, "ambiguous_name"
    return None, "file_not_in_bundle"


def main():
    text = Path(sys.argv[1]).read_text(encoding="utf-8")
    excerpts = {}
    paths = []
    for entry in FILE_LIST.read_text(encoding="utf-8").splitlines():
        parts = entry.split()
        if not parts:
            continue
        paths.append(parts[0])
        if len(parts) > 1:
            excerpts[parts[0]] = [tuple(map(int, r.split("-"))) for r in parts[1].split(",")]
    writer = csv.writer(sys.stdout)
    writer.writerow(["cited", "resolved_path", "status", "code_at_line"])
    seen = set()
    for m in CITE.finditer(text):
        cited = m.group(0)
        if cited in seen:
            continue
        seen.add(cited)
        path, problem = resolve(m.group(1), paths)
        if problem:
            writer.writerow([cited, "", problem, ""])
            continue
        lines = load_file(path)
        first = int(m.group(2))
        last = int(m.group(3) or first)
        if lines is None or last > len(lines) or first < 1:
            writer.writerow([cited, path, "line_out_of_range", ""])
            continue
        if path in excerpts and not all(
                any(lo <= n <= hi for lo, hi in excerpts[path]) for n in range(first, last + 1)):
            writer.writerow([cited, path, "not_in_excerpt", lines[first - 1].strip()[:160]])
            continue
        writer.writerow([cited, path, "ok", lines[first - 1].strip()[:160]])


if __name__ == "__main__":
    main()
