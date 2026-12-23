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

observed_function="$(sed -n '/^migrate_observed_home_dropin() {/,/^}/p' "$root/scripts/update.sh")"
[[ -n "$observed_function" ]]

observed_dropin="$temporary/10-observed-home.conf"
cat > "$observed_dropin" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/example/.codex/sessions
BindReadOnlyPaths=-/home/example/.codex/archived_sessions
BindReadOnlyPaths=-/home/example/.claude/projects
BindReadOnlyPaths=-/home/example/.config/claude/projects
BindReadOnlyPaths=-/home/example/.gemini/antigravity/conversations
BindReadOnlyPaths=-/home/example/.gemini/antigravity-cli/conversations
BindReadOnlyPaths=-/home/example/.gemini/antigravity-ide/conversations
BindReadOnlyPaths=-/home/example/.grok/sessions
EOF
bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$observed_dropin"
grep -Fxq 'BindReadOnlyPaths=-/home/example/.grok/agent-host/sessions' "$observed_dropin"

# Second run is idempotent and does not duplicate the mount.
cp "$observed_dropin" "$observed_dropin.after"
bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$observed_dropin"
cmp "$observed_dropin.after" "$observed_dropin"
[[ "$(grep -Fxc 'BindReadOnlyPaths=-/home/example/.grok/agent-host/sessions' "$observed_dropin")" -eq 1 ]]

# Unrecognized custom drop-in is refused without rewriting.
custom_observed="$temporary/custom-observed-home.conf"
cat > "$custom_observed" <<'EOF'
[Service]
BindReadOnlyPaths=-/srv/custom/location
EOF
cp "$custom_observed" "$custom_observed.before"
if bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$custom_observed"; then
  echo "unrecognized observed-home drop-in was accepted" >&2
  exit 1
fi
cmp "$custom_observed.before" "$custom_observed"

# Mixed home prefixes are refused without rewriting.
mixed_observed="$temporary/mixed-observed-home.conf"
cat > "$mixed_observed" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/alice/.grok/sessions
BindReadOnlyPaths=-/home/bob/.codex/sessions
EOF
cp "$mixed_observed" "$mixed_observed.before"
if bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$mixed_observed"; then
  echo "mixed observed-home drop-in was accepted" >&2
  exit 1
fi
cmp "$mixed_observed.before" "$mixed_observed"

# Injected install failure inside an `if !` call (where errexit is disabled)
# must return non-zero, print no success message, and trigger rollback to backup.
fail_observed="$temporary/fail-observed-home.conf"
cat > "$fail_observed" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/example/.grok/sessions
EOF
cp -p "$fail_observed" "$fail_observed.backup"
fail_stdout="$temporary/fail.stdout"
set +e
bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''
install() {
  printf "# corrupted\n" > "$4"
  return 1
}
if ! migrate_observed_home_dropin "$1"; then
  cp -p "$2" "$1"
  exit 42
fi
exit 0
' _ "$fail_observed" "$fail_observed.backup" > "$fail_stdout" 2>&1
fail_rc=$?
set -e
[[ "$fail_rc" -eq 42 ]]
cmp "$fail_observed.backup" "$fail_observed"
! grep -Fq 'Updated observed-home drop-in:' "$fail_stdout"
