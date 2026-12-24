#!/usr/bin/env bash
set -euo pipefail

root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
migrator="$root/scripts/migrate-legacy-dropin.sh"
temporary="$(CDPATH= cd -- "$(mktemp -d)" && pwd -P)"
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

observed_function="$(sed -n -e '/^warn_custom_observed_home_dropin() {/,/^}/p' \
  -e '/^observed_home_dropin_needs_migration() {/,/^}/p' \
  -e '/^migrate_observed_home_dropin() {/,/^}/p' "$root/scripts/update.sh")"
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

# Unrecognized custom drop-in is skipped without rewriting.
custom_observed="$temporary/custom-observed-home.conf"
cat > "$custom_observed" <<'EOF'
[Service]
BindReadOnlyPaths=-/srv/custom/location
EOF
cp "$custom_observed" "$custom_observed.before"
bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$custom_observed"
cmp "$custom_observed.before" "$custom_observed"

# Mixed home prefixes are skipped without rewriting.
mixed_observed="$temporary/mixed-observed-home.conf"
cat > "$mixed_observed" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/alice/.grok/sessions
BindReadOnlyPaths=-/home/bob/.codex/sessions
EOF
cp "$mixed_observed" "$mixed_observed.before"
bash -c "set -euo pipefail"$'\n'"$observed_function"$'\n''migrate_observed_home_dropin "$1"' _ "$mixed_observed"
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

# End-to-end updater tests in a sandboxed root:
# 1. Re-running the same release bundle when an older updater already updated
#    current + units without adding /.grok/agent-host/sessions to 10-observed-home.conf
#    must NOT exit early as "already current"; it must migrate the drop-in and restart.
# 2. A subsequent run when already migrated exits early as "already current".
# 3. Installed vibebar-probe-update delegates to the verified bundle update.sh.
sandbox="$temporary/sandbox"
fake_bin="$sandbox/bin"
bundle="$sandbox/bundle"
mkdir -p \
  "$fake_bin" \
  "$bundle/systemd" \
  "$sandbox/opt/vibebar-probe/releases" \
  "$sandbox/etc/systemd/system/vibebar-probe.service.d" \
  "$sandbox/etc/systemd/system/vibebar-probe@.service.d" \
  "$sandbox/etc/vibebar-probe" \
  "$sandbox/var/lib/vibebar-probe" \
  "$sandbox/usr/local/sbin"

cat > "$bundle/vibebar-probe" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) echo "0.3.0" ;;
  self-test) exit 0 ;;
  *) exit 0 ;;
esac
EOF
chmod 0755 "$bundle/vibebar-probe"
printf '0.3.0\n' > "$bundle/VERSION"
printf 'AGPL-3.0-only\n' > "$bundle/LICENSE"
cp "$root/scripts/migrate-legacy-dropin.sh" "$bundle/migrate-legacy-dropin.sh"
cp "$root/deploy/systemd/vibebar-probe.service" "$bundle/systemd/vibebar-probe.service"
cp "$root/deploy/systemd/vibebar-probe@.service" "$bundle/systemd/vibebar-probe@.service"

# Rewrite absolute host paths and root check in a copy of scripts/update.sh for sandbox execution.
sed \
  -e "s|\[\[ \${EUID:-\$(id -u)} -eq 0 \]\]|true|g" \
  -e "s|/opt/vibebar-probe|$sandbox/opt/vibebar-probe|g" \
  -e "s|/etc/systemd/system|$sandbox/etc/systemd/system|g" \
  -e "s|/etc/vibebar-probe|$sandbox/etc/vibebar-probe|g" \
  -e "s|/var/lib/vibebar-probe|$sandbox/var/lib/vibebar-probe|g" \
  -e "s|/usr/local/sbin/vibebar-probe-update|$sandbox/usr/local/sbin/vibebar-probe-update|g" \
  "$root/scripts/update.sh" > "$bundle/update.sh"
chmod 0755 "$bundle/update.sh"
(
  cd "$bundle"
  sha256sum \
    vibebar-probe \
    LICENSE \
    update.sh \
    migrate-legacy-dropin.sh \
    systemd/vibebar-probe.service \
    systemd/vibebar-probe@.service > SHA256SUMS
)

# Fake systemctl, sleep, and GNU-compatible mv -Tf.
systemctl_log="$sandbox/systemctl.log"
cat > "$fake_bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "$systemctl_log"
case "\${1:-}" in
  list-units)
    echo "vibebar-probe.service loaded active running VibeBar Probe"
    ;;
  is-active)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
chmod 0755 "$fake_bin/systemctl"

cat > "$fake_bin/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "$fake_bin/sleep"

cat > "$fake_bin/mv" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-Tf" ]]; then
  shift
  rm -f "$2"
  exec /bin/mv "$1" "$2"
fi
exec /bin/mv "$@"
EOF
chmod 0755 "$fake_bin/mv"

# Pre-populate state as if an old 0.3.0 updater already installed the new release & units,
# but did NOT migrate 10-observed-home.conf.
bin_hash="$(sha256sum "$bundle/vibebar-probe" | awk '{print $1}')"
rel_dir="$sandbox/opt/vibebar-probe/releases/0.3.0-${bin_hash:0:12}"
mkdir -p "$rel_dir"
cp "$bundle/vibebar-probe" "$rel_dir/vibebar-probe"
ln -s "$rel_dir" "$sandbox/opt/vibebar-probe/current"
cp "$bundle/systemd/vibebar-probe.service" "$sandbox/etc/systemd/system/vibebar-probe.service"
cp "$bundle/systemd/vibebar-probe@.service" "$sandbox/etc/systemd/system/vibebar-probe@.service"
cat > "$sandbox/etc/systemd/system/vibebar-probe.service.d/10-observed-home.conf" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/example/.codex/sessions
BindReadOnlyPaths=-/home/example/.grok/sessions
EOF

# Re-running the same bundle must repair the missing drop-in mount and reload/restart.
: > "$systemctl_log"
rerun_out="$sandbox/rerun.out"
PATH="$fake_bin:$PATH" bash "$bundle/update.sh" --bundle "$bundle" > "$rerun_out" 2>&1
grep -Fxq 'BindReadOnlyPaths=-/home/example/.grok/agent-host/sessions' \
  "$sandbox/etc/systemd/system/vibebar-probe.service.d/10-observed-home.conf"
grep -Fq 'daemon-reload' "$systemctl_log"
grep -Fq 'start vibebar-probe.service' "$systemctl_log"
! grep -Fq 'is already current' "$rerun_out"

# Running a second time now that the drop-in is migrated must exit early without restarting.
: > "$systemctl_log"
second_out="$sandbox/second.out"
PATH="$fake_bin:$PATH" bash "$bundle/update.sh" --bundle "$bundle" > "$second_out" 2>&1
grep -Fq 'VibeBar Probe 0.3.0 is already current' "$second_out"
! grep -Fq 'start vibebar-probe.service' "$systemctl_log"

test_same_release_skips_unrecognized_observed_home_dropin() {
  local dropin="$sandbox/etc/systemd/system/vibebar-probe.service.d/10-observed-home.conf"
  local output="$sandbox/custom-rerun.out"
  cat > "$dropin" <<'EOF'
[Service]
BindReadOnlyPaths=-/home/example/.grok/sessions
Environment=EXAMPLE=1
EOF
  cp "$dropin" "$sandbox/custom-dropin.expected"
  : > "$systemctl_log"
  if ! PATH="$fake_bin:$PATH" bash "$bundle/update.sh" --bundle "$bundle" > "$output" 2>&1; then
    cat "$output" >&2
    return 1
  fi
  grep -Fq 'VibeBar Probe 0.3.0 is already current' "$output"
  [[ "$(grep -Fc 'BindReadOnlyPaths=-<observed-home>/.grok/agent-host/sessions' "$output")" == 1 ]]
  [[ ! -s "$systemctl_log" ]]
  cmp "$dropin" "$sandbox/custom-dropin.expected"
}
test_same_release_skips_unrecognized_observed_home_dropin

# Installed vibebar-probe-update must delegate to the bundle's verified update.sh.
delegate_bundle="$sandbox/delegate-bundle"
cp -R "$bundle" "$delegate_bundle"
cat > "$delegate_bundle/update.sh" <<'EOF'
#!/usr/bin/env bash
echo "DELEGATED_TO_BUNDLE_UPDATE_SH:$*"
exit 0
EOF
chmod 0755 "$delegate_bundle/update.sh"
(
  cd "$delegate_bundle"
  sha256sum \
    vibebar-probe \
    LICENSE \
    update.sh \
    migrate-legacy-dropin.sh \
    systemd/vibebar-probe.service \
    systemd/vibebar-probe@.service > SHA256SUMS
)
delegate_out="$sandbox/delegate.out"
PATH="$fake_bin:$PATH" bash "$sandbox/usr/local/sbin/vibebar-probe-update" --bundle "$delegate_bundle" > "$delegate_out" 2>&1
grep -Fq "DELEGATED_TO_BUNDLE_UPDATE_SH:--bundle $delegate_bundle" "$delegate_out"
