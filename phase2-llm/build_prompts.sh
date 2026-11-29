#!/usr/bin/env bash
# Builds the Phase 2 prompts from the pinned EspoCRM commit.
#   prompts/bundle.md    – the source files, each line prefixed with its line number
#   prompts/prompt-A.md  – shared instructions + bundle               (Experiment A, limited context)
#   prompts/prompt-B.md  – shared instructions + context-B + bundle   (Experiment B, extended context)
# Run from the HW1 folder:  bash phase2-llm/build_prompts.sh
set -euo pipefail

REPO=espocrm
COMMIT=edc39c229c67cfe2198bed98a229a3719aeb01b2
DIR=phase2-llm
OUT=$DIR/prompts

head=$(git -C "$REPO" rev-parse HEAD)
if [ "$head" != "$COMMIT" ]; then
  echo "espocrm is at $head, expected $COMMIT" >&2
  exit 1
fi

# file-list.txt: one "path" per line, or "path ranges" for an excerpt, e.g.
#   application/Espo/ORM/QueryComposer/BaseQueryComposer.php 1-205,223-231,617-699
# Excerpts keep the original line numbers and mark every omitted block.
{
  echo "# Source files (EspoCRM commit $COMMIT)"
  while read -r path ranges; do
    [ -z "$path" ] && continue
    echo
    if [ -z "${ranges:-}" ]; then
      echo "===== FILE: $path ====="
      git -C "$REPO" show "$COMMIT:$path" | awk '{ printf "%5d | %s\n", NR, $0 }'
    else
      echo "===== FILE: $path (EXCERPT: lines $ranges; other lines omitted) ====="
      git -C "$REPO" show "$COMMIT:$path" | awk -v r="$ranges" '
        BEGIN { n = split(r, parts, ","); for (i = 1; i <= n; i++) { split(parts[i], ab, "-"); lo[i] = ab[1]; hi[i] = ab[2] } }
        {
          keep = 0
          for (i = 1; i <= n; i++) if (NR >= lo[i] && NR <= hi[i]) keep = 1
          if (keep) {
            if (gap_start) { printf "      | ... lines %d-%d omitted ...\n", gap_start, NR - 1; gap_start = 0 }
            printf "%5d | %s\n", NR, $0
          } else if (!gap_start) gap_start = NR
        }
        END { if (gap_start) printf "      | ... lines %d-%d omitted ...\n", gap_start, NR }'
    fi
    echo "===== END FILE: $path ====="
  done < "$DIR/inputs/file-list.txt"
} > "$OUT/bundle.md"

{
  cat "$OUT/shared.md"
  echo
  cat "$OUT/bundle.md"
} > "$OUT/prompt-A.md"

{
  cat "$OUT/shared.md"
  echo
  echo "## Additional application context (from reconnaissance)"
  echo
  cat "$OUT/context-B.md"
  echo
  cat "$OUT/bundle.md"
} > "$OUT/prompt-B.md"

wc -c "$OUT"/prompt-A.md "$OUT"/prompt-B.md
