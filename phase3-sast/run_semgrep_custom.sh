#!/usr/bin/env bash
set -euo pipefail
REPO=espocrm
COMMIT=edc39c229c67cfe2198bed98a229a3719aeb01b2
IMAGE=semgrep/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1
DIR=phase3-sast
OUT=$DIR/raw-custom
head=$(git -C "$REPO" rev-parse HEAD)
if [ "$head" != "$COMMIT" ]; then echo "espocrm is at $head, expected $COMMIT" >&2; exit 1; fi
mkdir -p "$OUT"
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$(pwd -W 2>/dev/null || pwd):/src" -w "/src/$REPO" "$IMAGE" \
  semgrep scan --config "/src/$DIR/custom-rules" --metrics=off \
    --exclude tests --exclude client/lib \
    --json --output "/src/$OUT/semgrep-custom.json" \
    --sarif-output="/src/$OUT/semgrep-custom.sarif" \
    --text-output="/src/$OUT/semgrep-custom.txt"
wc -c "$OUT"/semgrep-custom.json "$OUT"/semgrep-custom.sarif "$OUT"/semgrep-custom.txt