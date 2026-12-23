#!/usr/bin/env bash
set -euo pipefail

root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
migrator="$root/scripts/migrate-legacy-dropin.sh"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT

default_dropin="$temporary/default-runtime.conf"
cat > "$default_dropin" <<'EOF'
[Service]
Environment=PYTHONPATH=/opt/vibebar-probe/current/src
Environment=VIBEBAR_PROBE_ALLOW_HTTP=1
ExecStart=
ExecStart=/usr/bin/python3 -m vibebar_probe.cli run
SystemCallFilter=
SystemCallFilter=@system-service fchown
SystemCallFilter=~@resources
EOF
"$migrator" "$default_dropin" "/usr/bin/python3 -m vibebar_probe.cli run"
! grep -Fq 'PYTHONPATH=/opt/vibebar-probe/current/src' "$default_dropin"
! grep -Fq 'ExecStart=' "$default_dropin"
grep -Fxq 'Environment=VIBEBAR_PROBE_ALLOW_HTTP=1' "$default_dropin"
grep -Fxq 'SystemCallFilter=@system-service fchown' "$default_dropin"

template_dropin="$temporary/template-runtime.conf"
cat > "$template_dropin" <<'EOF'
[Service]
Environment=PYTHONPATH=/opt/vibebar-probe/current/src
ExecStart=
ExecStart=/usr/bin/python3 -m vibebar_probe.cli --profile %i run
EOF
"$migrator" "$template_dropin" "/usr/bin/python3 -m vibebar_probe.cli --profile %i run"
! grep -Fq 'PYTHONPATH=' "$template_dropin"
! grep -Fq 'ExecStart=' "$template_dropin"

partial_dropin="$temporary/partial-runtime.conf"
printf '%s\n' '[Service]' 'ExecStart=/usr/bin/python3 -m vibebar_probe.cli run' > "$partial_dropin"
cp "$partial_dropin" "$partial_dropin.before"
if "$migrator" "$partial_dropin" "/usr/bin/python3 -m vibebar_probe.cli run"; then
  echo "partial legacy override was accepted" >&2
  exit 1
fi
cmp "$partial_dropin.before" "$partial_dropin"

custom_dropin="$temporary/custom-runtime.conf"
printf '%s\n' '[Service]' 'Environment=EXAMPLE=1' > "$custom_dropin"
cp "$custom_dropin" "$custom_dropin.before"
"$migrator" "$custom_dropin" "/usr/bin/python3 -m vibebar_probe.cli run"
cmp "$custom_dropin.before" "$custom_dropin"

warn_function="$(sed -n '/^warn_legacy_rollback() {/,/^}/p' "$root/scripts/update.sh")"
legacy_warning="$(bash -c "$warn_function"$'\n''warn_legacy_rollback "$1"' _ 0.2.1 2>&1)"
[[ "$legacy_warning" == *"After v2 cutover"* ]]
current_warning="$(bash -c "$warn_function"$'\n''warn_legacy_rollback "$1"' _ 0.3.0 2>&1)"
[[ -z "$current_warning" ]]
