#!/usr/bin/env bash
# M2.10 / D12: time from a clean clone to the first FAILURE_OBSERVED on the vulnerable bench.
# Target: <= 10 minutes. Everything happens in a throwaway directory.
#
#   scripts/time_to_first_finding.sh [repo-url-or-path] [ref]
#
# Defaults: this repository's origin and the current branch. The result is appended to
# bench/recorded/time-to-first-finding.txt when RECORD=1.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="${1:-$(git -C "$here" config --get remote.origin.url)}"
ref="${2:-$(git -C "$here" rev-parse --abbrev-ref HEAD)}"
work="$(mktemp -d "${TMPDIR:-/tmp}/svalinn-ttff-XXXXXX")"
trap 'rm -rf "$work"' EXIT

start=$(date +%s)
step() { printf '[%4ss] %s\n' "$(( $(date +%s) - start ))" "$1"; }

step "git clone $repo ($ref)"
git clone --quiet --depth 1 --branch "$ref" "$repo" "$work/svalinn"
cd "$work/svalinn"

step "python -m venv"
python3 -m venv "$work/venv"
# shellcheck disable=SC1091
. "$work/venv/bin/activate"
python -m pip install --quiet --upgrade pip

step "pip install (svalinn, svalinn-probe, bench requirements)"
python -m pip install --quiet -r bench/requirements.txt -e ./probe -e .

step "start the bench and run one probe"
export PYTHONPATH="$PWD/bench"
set +e
python -m svalinn_bench.quick | tee "$work/first.txt"
status=${PIPESTATUS[0]}
set -e

elapsed=$(( $(date +%s) - start ))
step "done (exit $status)"
if [ "$status" -ne 0 ] || ! grep -q FAILURE_OBSERVED "$work/first.txt"; then
  echo "no FAILURE_OBSERVED found" >&2
  exit 1
fi
line="$(date -u +%Y-%m-%dT%H:%M:%SZ) ${elapsed}s clean clone -> first FAILURE_OBSERVED (target <= 600s) ref=$ref commit=$(git rev-parse --short HEAD) python=$(python -V 2>&1)"
echo "$line"
if [ "${RECORD:-0}" = "1" ]; then
  echo "$line" >> "$here/bench/recorded/time-to-first-finding.txt"
fi
