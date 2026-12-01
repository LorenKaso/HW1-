#!/usr/bin/env bash
# Phase 7 SAST re-test: run the Phase 3 custom Semgrep rules on EspoCRM 9.0.0 before and after the
# Phase 7 patch, on the same extracted copy, so the only difference between the two scans is the patch.
# Usage (from the HW1 folder, Git Bash + Docker):  bash phase7-remediation/sast-retest/run_retest.sh <workdir>
# <workdir> is a scratch folder outside the repository; the espocrm submodule itself is never modified.
set -euo pipefail
WORK=${1:?usage: run_retest.sh <scratch-dir>}
COMMIT=edc39c229c67cfe2198bed98a229a3719aeb01b2
IMAGE=semgrep/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1
HW1=$(pwd)
OUT=$HW1/phase7-remediation/sast-retest
RULES=$(pwd -W 2>/dev/null || pwd)/phase3-sast/custom-rules

rm -rf "$WORK" && mkdir -p "$WORK/espocrm"
git -C espocrm archive "$COMMIT" | tar -x -C "$WORK/espocrm"
cd "$WORK/espocrm"
git init -q && git add -A && git -c user.name=retest -c user.email=retest@localhost commit -qm "EspoCRM $COMMIT"
WORKW=$(cd "$WORK" && (pwd -W 2>/dev/null || pwd))

scan() {  # $1 = output name
  MSYS_NO_PATHCONV=1 docker run --rm -v "$WORKW:/src" -v "$RULES:/rules:ro" -w /src/espocrm "$IMAGE" \
    semgrep scan --config /rules --metrics=off --disable-version-check --exclude tests --exclude client/lib \
      --json --output "/src/$1.json" --text-output="/src/$1.txt"
}

scan semgrep-before                                              # unpatched 9.0.0
git apply "$HW1/phase7-remediation/espocrm-remediation.patch"    # Phase 7 fixes
git diff --stat
# Commit the patch in this scratch copy: scanning a tree with uncommitted changes hung twice on this
# host (Docker Desktop bind mount), while the clean-tree scans completed.
git -c user.name=retest -c user.email=retest@localhost commit -qam "Phase 7 patch"
scan semgrep-after                                               # patched

cp "$WORK/semgrep-before.json" "$WORK/semgrep-after.json" "$WORK/semgrep-after.txt" "$OUT/"
cd "$HW1" && PYTHONIOENCODING=utf-8 python -I phase7-remediation/sast-retest/compare.py > phase7-remediation/sast-retest/retest-summary.txt
cat phase7-remediation/sast-retest/retest-summary.txt
