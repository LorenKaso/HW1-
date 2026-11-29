"""Check that every code snippet quoted in an LLM response exists in the code the model was given.

Usage (from the HW1 folder):
    python phase2-llm/check_snippets.py phase2-llm/responses/A-run1.md > phase2-llm/responses/A-run1.snippets.csv

The reference is prompts/bundle.md (exactly what the model saw, including the excerpt of
BaseQueryComposer.php), so a quote from an omitted line counts as not found.
Each fenced code block in the response is compared line by line after trimming leading/trailing
whitespace. Lines that are only "..." or empty are ignored (the model may elide code).

Output columns: block, first_line_of_snippet, status, file, first_line_no, unmatched_lines
  status = exact       all lines found, contiguous, in one file
           in_order    all lines found in order in one file, with gaps (elided code)
           partial     some lines found in one file, others not (unmatched_lines lists them)
           not_found   no line of the block matches any bundle file
"""
import csv
import re
import sys
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent / "prompts" / "bundle.md"
FILE_HDR = re.compile(r"^===== FILE: (\S+)")
CODE_LINE = re.compile(r"^\s*(\d+) \| (.*)$")


def load_bundle():
    files, current = {}, None
    for line in BUNDLE.read_text(encoding="utf-8").splitlines():
        m = FILE_HDR.match(line)
        if m:
            current = m.group(1)
            files[current] = []
            continue
        if line.startswith("===== END FILE"):
            current = None
            continue
        if current:
            c = CODE_LINE.match(line)
            if c and c.group(2).strip():  # blank source lines are ignored, as in the snippets
                files[current].append((int(c.group(1)), c.group(2).strip()))
    return files


def code_blocks(text):
    blocks, inside, buf = [], False, []
    for line in text.splitlines():
        if line.strip().startswith("```"):
            if inside:
                blocks.append(buf)
                buf = []
            inside = not inside
            continue
        if inside:
            buf.append(line)
    return blocks


def meaningful(block):
    return [l.strip() for l in block if l.strip() and l.strip() not in ("...", "…", "// ...", "# ...")]


def match_in_file(lines, code):
    """Returns (matched_count, first_lineno, contiguous, unmatched).

    A complete contiguous match anywhere in the file is preferred, so a line that occurs more than once
    (for example a repeated method call) does not make an exact quote look like a gapped one.
    Otherwise a greedy in-order match is used.
    """
    texts = [t for _, t in code]
    n = len(lines)
    for i in range(len(texts) - n + 1):
        if texts[i:i + n] == lines:
            return n, code[i][0], True, []
    pos, first, prev_idx, contiguous, unmatched, matched = 0, None, None, True, [], 0
    for want in lines:
        idx = next((i for i in range(pos, len(code)) if code[i][1] == want), None)
        if idx is None:
            unmatched.append(want)
            continue
        if first is None:
            first = code[idx][0]
        if prev_idx is not None and idx != prev_idx + 1:
            contiguous = False
        prev_idx, pos, matched = idx, idx + 1, matched + 1
    return matched, first, contiguous, unmatched


def main():
    files = load_bundle()
    blocks = code_blocks(Path(sys.argv[1]).read_text(encoding="utf-8"))
    w = csv.writer(sys.stdout)
    w.writerow(["block", "first_line_of_snippet", "status", "file", "first_line_no", "unmatched_lines"])
    for n, block in enumerate(blocks, 1):
        lines = meaningful(block)
        if not lines:
            continue
        best = max(((match_in_file(lines, code), path) for path, code in files.items()),
                   key=lambda r: (r[0][0], r[0][2]))
        (matched, first, contiguous, unmatched), path = best
        if matched == 0:
            status, path, first = "not_found", "", ""
        elif unmatched:
            status = "partial"
        else:
            status = "exact" if contiguous else "in_order"
        w.writerow([n, lines[0][:100], status, path, first, " || ".join(u[:80] for u in unmatched)])


if __name__ == "__main__":
    main()
