# Phase 2 – LLM-based vulnerability discovery: files and how to reproduce

## Folder layout

The scripts expect this layout. Keep it when the files are copied or unpacked.

```text
HW1/
├── espocrm/                     git checkout of https://github.com/espocrm/espocrm at commit
│                                edc39c229c67cfe2198bed98a229a3719aeb01b2 (tag 9.0.0), unmodified
└── phase2-llm/
    ├── inputs/file-list.txt     the 32 source files sent to the model (one excerpt with line ranges)
    ├── prompts/
    │   ├── shared.md            instructions used in both experiments
    │   ├── context-B.md         Phase 1 context, added in Experiment B only
    │   ├── bundle.md            the source files with original line numbers (generated)
    │   ├── prompt-A.md          Experiment A prompt = shared.md + bundle.md (generated)
    │   └── prompt-B.md          Experiment B prompt = shared.md + context-B.md + bundle.md (generated)
    ├── responses/
    │   ├── A-run1.md, B-run1.md                 raw LLM responses, unedited
    │   ├── *-run1.findings.csv                  findings extracted per run
    │   ├── *-run1.citations.csv                 output of check_citations.py
    │   ├── *-run1.snippets.csv                  output of check_snippets.py
    │   └── ambiguous-citations-resolved.csv     manual resolution of short file names
    ├── findings.csv             consolidated findings L1–L12 with initial assessment
    ├── comparison.md            Experiment A vs B
    ├── llm-config.md            model, settings and run details
    ├── build_prompts.sh         builds bundle.md and the two prompts
    ├── check_citations.py       checks file:line citations in a response
    └── check_snippets.py        checks quoted code blocks in a response
```

## Requirements

- Git, Bash, Python 3.8+ (standard library only).
- The EspoCRM checkout at `HW1/espocrm`, at the pinned commit:

  ```bash
  git clone https://github.com/espocrm/espocrm.git espocrm
  git -C espocrm checkout edc39c229c67cfe2198bed98a229a3719aeb01b2
  ```

  The scripts read the code with `git show <commit>:<path>`, so the working tree is never modified.

## Commands (run from the HW1 folder)

```bash
bash phase2-llm/build_prompts.sh                       # rebuild bundle.md, prompt-A.md, prompt-B.md

python phase2-llm/check_citations.py phase2-llm/responses/A-run1.md > phase2-llm/responses/A-run1.citations.csv
python phase2-llm/check_citations.py phase2-llm/responses/B-run1.md > phase2-llm/responses/B-run1.citations.csv

python phase2-llm/check_snippets.py  phase2-llm/responses/A-run1.md > phase2-llm/responses/A-run1.snippets.csv
python phase2-llm/check_snippets.py  phase2-llm/responses/B-run1.md > phase2-llm/responses/B-run1.snippets.csv
```

## What the checks show, and what they do not

- `check_citations.py`: each cited `file:line` exists at the pinned commit and was visible to the model
  (not in an omitted part of the excerpt). Short names that match two files are reported as
  `ambiguous_name`; the five such cases were resolved by hand in `ambiguous-citations-resolved.csv`, and all
  five point to the correct line. Citations written without `file:line` form (for example "Checker 116-120")
  are not parsed.
- `check_snippets.py`: each quoted code block appears, unchanged, in the code the model was given.
- Neither check shows that a finding is correct. Findings are only classified here; verification is Phase 5.

## How the experiments were run

See `llm-config.md`: Claude Opus 5.5 on claude.ai, effort medium, one new incognito chat per experiment,
the prompt attached as a file with the same one-line message.
