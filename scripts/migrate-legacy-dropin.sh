#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 /path/to/runtime.conf 'legacy ExecStart command'" >&2
  exit 2
fi

dropin="$1"
legacy_exec="ExecStart=$2"
legacy_pythonpath='Environment=PYTHONPATH=/opt/vibebar-probe/current/src'

[[ -f "$dropin" ]] || exit 0

has_exec=false
has_pythonpath=false
grep -Fqx "$legacy_exec" "$dropin" && has_exec=true
grep -Fqx "$legacy_pythonpath" "$dropin" && has_pythonpath=true

if [[ "$has_exec" == true && "$has_pythonpath" == true ]]; then
  temporary="$(mktemp)"
  trap 'rm -f "$temporary"' EXIT
  awk -v exec="$legacy_exec" -v pythonpath="$legacy_pythonpath" '
    $0 == "ExecStart=" { next }
    $0 == exec { next }
    $0 == pythonpath { next }
    { print }
  ' "$dropin" > "$temporary"
  install -m 0644 "$temporary" "$dropin"
  echo "Migrated legacy source runtime override: $dropin"
  exit 0
fi

if [[ "$has_exec" == true || "$has_pythonpath" == true ]] \
  || grep -Eq '^[[:space:]]*(ExecStart=.*vibebar_probe\.cli|Environment=PYTHONPATH=/opt/vibebar-probe/current/src)[[:space:]]*$' "$dropin"; then
  echo "unrecognized legacy Probe runtime override; refusing to rewrite $dropin" >&2
  exit 1
fi
