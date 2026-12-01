#!/usr/bin/env python3
"""Package the submission ZIP (assignment §10, "Submission Format").

    python report/build_report.py        # first, so the PDF is current
    python report/make_submission.py     # -> dist/HW1_EspoCRM_Submission.zip

The ZIP keeps the repository layout, so every path cited in the report (phase4-dast/raw/...,
phase5-verify/raw/...) opens directly. It adds two generated items:
  SUBMISSION_README.md                      index of the package
  phase7-remediation/patched-files/...      the three source files with the patch applied
Left out: the EspoCRM source, .git, TODO.md, the assignment PDF, all .py/.sh scripts and the .md working notes.
"""
import pathlib
import subprocess
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMIT = "edc39c229c67cfe2198bed98a229a3719aeb01b2"
OUT = ROOT / "dist" / "HW1_EspoCRM_Submission.zip"
INCLUDE = ["report", "phase0-proposal", "phase1-recon", "phase2-llm", "phase3-sast",
           "phase4-dast", "phase5-verify", "phase6-compare", "phase7-remediation"]
SKIP_NAMES = {"__pycache__", "_print.pdf", ".DS_Store", "Thumbs.db"}
SKIP_SUFFIXES = {".py", ".sh"}                      # no scripts in the package
KEEP_MD = {"prompts", "responses"}                  # evidence .md files; other .md notes mention the scripts
CONSOLE = "phase3-sast/raw-custom/semgrep-console.txt"  # first line is the shell command that was typed
PATCH = ROOT / "phase7-remediation" / "espocrm-remediation.patch"
PATCHED = ["application/Espo/Core/WebSocket/Pusher.php",
           "application/Espo/Tools/EmailTemplate/Formatter.php",
           "client/res/templates/admin/template-manager/edit.tpl"]

INDEX = """# HW1 – LLM-Assisted Detection and Verification of Injection and XSS – submission package

Target: EspoCRM 9.0.0, tag 9.0.0, commit edc39c229c67cfe2198bed98a229a3719aeb01b2.

## The report
- `report/Final_Report.pdf`: **the report** (§11 template; Appendix J maps every template item).
- `report/Final_Report.html`: the same report as HTML (open it from inside this folder so the images load).

## Separate files referenced by the report (too large to print in full)
| What | File |
|---|---|
| ZAP scan report (complete, OWASP ZAP 2.17.0) | `phase4-dast/raw/2026-11-29-ZAP-Report-localhost.html` |
| ZAP spider coverage (208 URLs) | `phase4-dast/raw/spider-urls.csv` |
| Exact LLM prompt, Experiment A (as attached to the chat) | `phase2-llm/prompts/prompt-A.md` |
| Exact LLM prompt, Experiment B (as attached to the chat) | `phase2-llm/prompts/prompt-B.md` |
| Prompt parts: instructions / context B / source bundle / file list | `phase2-llm/prompts/shared.md`, `context-B.md`, `bundle.md`, `phase2-llm/inputs/file-list.txt` |
| LLM responses (unedited) | `phase2-llm/responses/A-run1.md`, `B-run1.md` |
| Semgrep results (complete): JSON / SARIF / text / console | `phase3-sast/raw-custom/semgrep-custom.json`, `.sarif`, `.txt`, `semgrep-console.txt` |
| Semgrep custom rules | `phase3-sast/custom-rules/` |
| Semgrep re-test after the fixes | `phase7-remediation/sast-retest/` |
| Verification evidence (requests/responses, browser runs, screenshots) | `phase5-verify/raw/` |
| Remediation patch (against tag 9.0.0) | `phase7-remediation/espocrm-remediation.patch` |
| Modified source files (patch applied) | `phase7-remediation/patched-files/` |
| Deployment (Docker Compose) | `phase4-dast/compose.yaml` |

## Other material
Proposal, Phase 1 recon, results tables (`findings.csv`) and screenshots, in one folder per phase.

## Reproduction
See report Appendix H. The EspoCRM source is not included. Fetch it with
`git clone https://github.com/espocrm/espocrm.git espocrm && git -C espocrm checkout {commit}`.
"""


def patched_files():
    """Apply the patch to the pinned originals in a temp folder and return {path: bytes}."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        for p in PATCHED:
            data = subprocess.run(["git", "-C", str(ROOT / "espocrm"), "show", "%s:%s" % (COMMIT, p)],
                                  check=True, capture_output=True).stdout
            (tmp / p).parent.mkdir(parents=True, exist_ok=True)
            (tmp / p).write_bytes(data)
        # patch via stdin: git on Windows cannot open the non-ASCII repository path given as an argument
        # (CRLF -> LF: with core.autocrlf the checked-out patch has CRLF, the git originals have LF)
        patch = PATCH.read_bytes().replace(b"\r\n", b"\n")
        r = subprocess.run(["git", "apply", "-"], cwd=tmp, input=patch, capture_output=True)
        if r.returncode:
            raise SystemExit("git apply failed: " + r.stderr.decode(errors="replace"))
        return {p: (tmp / p).read_bytes() for p in PATCHED}


def main():
    if not (ROOT / "report" / "Final_Report.pdf").exists():
        raise SystemExit("report/Final_Report.pdf missing: run python report/build_report.py first")
    OUT.parent.mkdir(exist_ok=True)
    n = 0
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("SUBMISSION_README.md", INDEX.replace("{commit}", COMMIT))
        for item in INCLUDE:
            src = ROOT / item
            files = [src] if src.is_file() else sorted(f for f in src.rglob("*") if f.is_file())
            for f in files:
                rel = f.relative_to(ROOT)
                if SKIP_NAMES & set(rel.parts) or f.suffix in SKIP_SUFFIXES:
                    continue
                if rel.parts[0] == "report" and rel.parts[1:2] == ("src",):
                    continue                        # report sources are only useful with the builder
                if f.suffix == ".md" and rel.parts[0] != "report" and not (KEEP_MD & set(rel.parts)):
                    continue
                if rel.as_posix() == CONSOLE:
                    lines = f.read_text(encoding="utf-8").splitlines(keepends=True)
                    z.writestr(CONSOLE, "".join(lines[1:]))
                else:
                    z.write(f, rel.as_posix())
                n += 1
        for p, data in patched_files().items():
            z.writestr("phase7-remediation/patched-files/" + p, data)
            n += 1
    print("wrote %s (%d files, %.1f MB)" % (OUT.relative_to(ROOT), n + 1, OUT.stat().st_size / 1e6))


if __name__ == "__main__":
    main()
