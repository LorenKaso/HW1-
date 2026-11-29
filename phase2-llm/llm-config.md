# LLM configuration (report §4.1)

Configuration of the two runs. Both used the same model, client, settings and message.

| Item | Experiment A | Experiment B |
|---|---|---|
| LLM provider | Anthropic | Anthropic |
| Model (exact name as shown in the model picker) | Claude Opus 5.5 | Claude Opus 5.5 |
| Version / release | Claude Opus 5.5 (API model string `claude-opus-5-5`; reliable knowledge cutoff end of June 2026) | Claude Opus 5.5 (API model string `claude-opus-5-5`; reliable knowledge cutoff end of June 2026) |
| Client (claude.ai web / Claude Code / API) | claude.ai web | claude.ai web |
| Date and time of run | 2026-11-26, 17:46 Asia/Jerusalem (UTC+02:00) | 2026-11-26, 17:53 Asia/Jerusalem (UTC+02:00) |
| Relevant settings (extended thinking on/off, effort) | Effort: medium (set by the user in the client) | Effort: medium (set by the user in the client) |
| New incognito chat, no project, no memory | yes | yes |
| Prompt file attached | prompts/prompt-A.md | prompts/prompt-B.md |
| Message typed with the file | The attached file contains your complete instructions and the source code to review. Read the whole file and follow the instructions in it. | The attached file contains your complete instructions and the source code to review. Read the whole file and follow the instructions in it. |
| Answer cut off and continued? | no | no |
| Raw response saved as | responses/A-run1.md | responses/B-run1.md |
| Differences between A and B other than the context block | none | none (run started 7 minutes after A; same model, client and message) |

## How the runs were done (to reproduce)
1. Rebuild only if an input changed: `bash phase2-llm/build_prompts.sh` (checks commit edc39c2).
2. Experiment A: new incognito chat, choose the model, attach `prompts/prompt-A.md`, type the fixed message
   (see below), send. Save the full answer verbatim to `responses/A-run1.md`.
3. Experiment B: a second new incognito chat, same model and settings, attach `prompts/prompt-B.md`, type the
   same fixed message, send. Save the full answer to `responses/B-run1.md`.
4. If an answer stops in the middle, type exactly `continue` in the same chat and append the rest to the same
   file. Record it in the table.
5. `python phase2-llm/check_citations.py phase2-llm/responses/A-run1.md > phase2-llm/responses/A-run1.citations.csv`
   (same for B).

Fixed message (identical in both chats):

    The attached file contains your complete instructions and the source code to review. Read the whole file and follow the instructions in it.
