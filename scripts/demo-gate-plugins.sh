#!/usr/bin/env bash
# Gate plugin demo: replays a recorded trace through import-logs, first with the core alone, then
# with the stand-in plugin from examples/gate-plugin and each of its failure switches.
#
# The replay makes no network request and needs no fastmcp. Setting up the fresh virtual
# environment installs the core's dependencies (rich, rich-argparse, PyYAML) and setuptools from
# your package index unless pip already has them; pass extra pip options in PIP_ARGS, for example
# PIP_ARGS="--no-index --find-links ./wheels".
#
# Usage: scripts/demo-gate-plugins.sh [WORK_DIR]
#   WORK_DIR  where the venv and the run folders go (default: a new temporary folder)
#   PYTHON    the interpreter for the venv (default: python3)
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="${1:-$(mktemp -d "${TMPDIR:-/tmp}/agentlatch-gate-plugins.XXXXXX")}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
fixture="$repo/examples/gate-plugin/fixture"
python="${PYTHON:-python3}"
read -r -a pip_args <<< "${PIP_ARGS:-}"

if ! "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2> /dev/null; then
  echo "error: AgentLatch needs Python 3.11 or newer; \"$python\" is not. Set PYTHON, for example:" >&2
  echo "  PYTHON=python3.12 scripts/demo-gate-plugins.sh" >&2
  exit 2
fi

say() { printf '\n== %s\n' "$*"; }

say "fresh virtual environment in $work/venv"
"$python" -m venv --clear "$work/venv"
venv="$work/venv/bin"
"$venv/python" -m pip install --quiet --disable-pip-version-check ${pip_args[@]+"${pip_args[@]}"} "setuptools>=77"
"$venv/python" -m pip install --quiet --disable-pip-version-check ${pip_args[@]+"${pip_args[@]}"} \
  --no-build-isolation -e "$repo"
"$venv/python" -m pip list --disable-pip-version-check --format=freeze | grep -i agentlatch

# One import of the fixture into its own run folder. Prints the import's stderr (per-event lines
# off) and the runtime report, and remembers both exit codes.
replay() {
  local name="$1"; shift
  local run="$work/runs/$name"
  rm -rf "$run"
  mkdir -p "$run"
  cp "$fixture/trace.jsonl" "$fixture/payloads.jsonl" "$run/"
  set +e
  "$venv/agent-latch-runtime" import-logs --dir "$run" --once --quiet "$@"
  import_status=$?
  "$venv/agent-latch" --runtime-result "$run/gate-results.csv" --plain --fail-on high
  report_status=$?
  set -e
  echo "(import-logs exit $import_status, agent-latch --runtime-result exit $report_status)"
}

# The built-in gates' rows, without the plugin's, so two runs can be compared.
built_in_rows() { grep -v ',DEMO01,' "$work/runs/$1/gate-results.csv"; }

same_as_core() {
  built_in_rows core > "$work/runs/core.rows"
  built_in_rows "$1" > "$work/runs/$1.rows"
  if cmp -s "$work/runs/core.rows" "$work/runs/$1.rows" \
    && [ "$2" = "$core_import" ] && [ "$3" = "$core_report" ]; then
    echo "built-in findings and exit codes: identical to the core-only run"
  else
    echo "built-in findings or exit codes DIFFER from the core-only run" >&2
    exit 1
  fi
}

say "1. core only: every gate is built in"
"$venv/agent-latch-runtime" gates
replay core
core_import=$import_status core_report=$report_status

say "2. install the stand-in plugin (examples/gate-plugin, gate DEMO01)"
"$venv/python" -m pip install --quiet --disable-pip-version-check ${pip_args[@]+"${pip_args[@]}"} \
  --no-build-isolation -e "$repo/examples/gate-plugin"
"$venv/agent-latch-runtime" gates
replay plugin
same_as_core plugin "$import_status" "$report_status"

say "3. DEMO_GATE_API=2: a plugin built for another contract version"
DEMO_GATE_API=2 replay wrong-api
same_as_core wrong-api "$import_status" "$report_status"

say "4. DEMO_GATE_UNLICENSED=1: availability() says unavailable"
DEMO_GATE_UNLICENSED=1 replay unlicensed
same_as_core unlicensed "$import_status" "$report_status"

say "5. DEMO_GATE_DISABLE_AFTER=3: the gate raises GateDisabled after 3 events"
DEMO_GATE_DISABLE_AFTER=3 replay disable-after-3
same_as_core disable-after-3 "$import_status" "$report_status"

say "6. import-logs --no-plugin-gates: the operator turns plugins off"
replay no-plugins --no-plugin-gates
same_as_core no-plugins "$import_status" "$report_status"

say "done: run folders are in $work/runs"
echo "Gates are monitor-only previews: they report findings and never block."
echo "This release adds plugin support only; no gate moved or was removed."
