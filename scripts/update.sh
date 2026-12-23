#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: sudo ./update.sh [--bundle DIR]

Install the verified release bundle into /opt/vibebar-probe/releases, switch
the current symlink atomically, restart active Probe units, and roll back if a
unit does not stay active. Mutable config and state are never stored in the
release directory.
EOF
}

bundle_dir=""
while (($#)); do
  case "$1" in
    --bundle)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      bundle_dir="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "update must run as root" >&2; exit 1; }
for command in awk cp grep install mktemp sha256sum stat systemctl tar; do
  command -v "$command" >/dev/null || { echo "required command not found: $command" >&2; exit 1; }
done

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
script_path="$script_dir/$(basename -- "$0")"
bundle_dir="${bundle_dir:-$script_dir}"
bundle_dir="$(CDPATH= cd -- "$bundle_dir" && pwd -P)"
binary="$bundle_dir/vibebar-probe"
version_file="$bundle_dir/VERSION"
checksums="$bundle_dir/SHA256SUMS"
bundle_update="$bundle_dir/update.sh"
[[ -f "$binary" && ! -L "$binary" ]] || { echo "bundle binary is missing or is a symlink" >&2; exit 1; }
[[ -f "$version_file" && -f "$checksums" ]] || { echo "bundle metadata is incomplete" >&2; exit 1; }
for file in LICENSE update.sh migrate-legacy-dropin.sh \
  systemd/vibebar-probe.service systemd/vibebar-probe@.service; do
  [[ -f "$bundle_dir/$file" && ! -L "$bundle_dir/$file" ]] || {
    echo "bundle is missing regular file $file" >&2
    exit 1
  }
done

expected_updater="$(awk '$2 == "update.sh" { print $1 }' "$checksums")"
[[ "$expected_updater" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid SHA256SUMS" >&2; exit 1; }
(
  cd "$bundle_dir"
  sha256sum -c SHA256SUMS >/dev/null
)
if [[ "$script_path" != "$bundle_update" && "${VIBEBAR_PROBE_UPDATE_DELEGATED:-0}" != "1" ]]; then
  exec env VIBEBAR_PROBE_UPDATE_DELEGATED=1 bash "$bundle_update" --bundle "$bundle_dir"
fi

version="$(tr -d '\r\n' < "$version_file")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || {
  echo "invalid bundle version" >&2
  exit 1
}
warn_legacy_rollback() {
  case "$1" in
    0.0.*|0.1.*|0.2.*)
      echo "Warning: Probe $1 resumes v1 uploads. After v2 cutover, readers ignore those uploads from the replacement hour onward. Keep a v2-capable release on migrated machines." >&2
      ;;
  esac
}
migrate_observed_home_dropin() {
  local dropin="$1"
  [[ -f "$dropin" ]] || return 0

  local observe_home=""
  local has_target=false
  local saw_section=false
  local line path prefix rest
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      ""|\#*)
        continue
        ;;
      "[Service]")
        saw_section=true
        continue
        ;;
      BindReadOnlyPaths=*)
        [[ "$saw_section" == true ]] || {
          echo "unrecognized observed-home drop-in; refusing to rewrite $dropin" >&2
          return 1
        }
        path="${line#BindReadOnlyPaths=}"
        path="${path#-}"
        prefix=""
        for rest in \
          /.codex/sessions \
          /.codex/archived_sessions \
          /.claude/projects \
          /.config/claude/projects \
          /.gemini/antigravity/conversations \
          /.gemini/antigravity-cli/conversations \
          /.gemini/antigravity-ide/conversations \
          /.grok/sessions \
          /.grok/agent-host/sessions; do
          if [[ "$path" == *"$rest" ]]; then
            prefix="${path%"$rest"}"
            if [[ "$rest" == "/.grok/agent-host/sessions" ]]; then
              has_target=true
            fi
            break
          fi
        done
        if [[ -z "$prefix" || ! "$prefix" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
          echo "unrecognized observed-home drop-in; refusing to rewrite $dropin" >&2
          return 1
        fi
        if [[ -n "$observe_home" && "$observe_home" != "$prefix" ]]; then
          echo "unrecognized observed-home drop-in; refusing to rewrite $dropin" >&2
          return 1
        fi
        observe_home="$prefix"
        ;;
      *)
        echo "unrecognized observed-home drop-in; refusing to rewrite $dropin" >&2
        return 1
        ;;
    esac
  done < "$dropin"

  if [[ -z "$observe_home" ]]; then
    echo "unrecognized observed-home drop-in; refusing to rewrite $dropin" >&2
    return 1
  fi
  if [[ "$has_target" == true ]]; then
    return 0
  fi

  local temporary
  temporary="$(mktemp)" || return 1
  if ! awk '{print}' "$dropin" > "$temporary" \
     || ! printf 'BindReadOnlyPaths=-%s/.grok/agent-host/sessions\n' "$observe_home" >> "$temporary" \
     || ! install -m 0644 "$temporary" "$dropin"; then
    rm -f "$temporary"
    return 1
  fi
  rm -f "$temporary" || true
  echo "Updated observed-home drop-in: $dropin"
}
observed_home_dropin_needs_migration() {
  local dropin="$1"
  [[ -f "$dropin" ]] || return 1

  local observe_home=""
  local has_target=false
  local saw_section=false
  local line path prefix rest
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      ""|\#*)
        continue
        ;;
      "[Service]")
        saw_section=true
        continue
        ;;
      BindReadOnlyPaths=*)
        [[ "$saw_section" == true ]] || return 0
        path="${line#BindReadOnlyPaths=}"
        path="${path#-}"
        prefix=""
        for rest in \
          /.codex/sessions \
          /.codex/archived_sessions \
          /.claude/projects \
          /.config/claude/projects \
          /.gemini/antigravity/conversations \
          /.gemini/antigravity-cli/conversations \
          /.gemini/antigravity-ide/conversations \
          /.grok/sessions \
          /.grok/agent-host/sessions; do
          if [[ "$path" == *"$rest" ]]; then
            prefix="${path%"$rest"}"
            if [[ "$rest" == "/.grok/agent-host/sessions" ]]; then
              has_target=true
            fi
            break
          fi
        done
        if [[ -z "$prefix" || ! "$prefix" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
          return 0
        fi
        if [[ -n "$observe_home" && "$observe_home" != "$prefix" ]]; then
          return 0
        fi
        observe_home="$prefix"
        ;;
      *)
        return 0
        ;;
    esac
  done < "$dropin"

  [[ -n "$observe_home" && "$has_target" == true ]] && return 1
  return 0
}
warn_legacy_rollback "$version"
expected="$(awk '$2 == "vibebar-probe" { print $1 }' "$checksums")"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid SHA256SUMS" >&2; exit 1; }
actual="$(sha256sum "$binary" | awk '{print $1}')"
[[ "$actual" == "$expected" ]] || { echo "binary checksum mismatch" >&2; exit 1; }

install_root=/opt/vibebar-probe
release_dir="$install_root/releases/${version}-${actual:0:12}"
current_link="$install_root/current"
install -d -m 0755 "$install_root/releases"
if [[ -e "$release_dir" ]]; then
  installed="$(sha256sum "$release_dir/vibebar-probe" | awk '{print $1}')"
  [[ "$installed" == "$actual" ]] || { echo "existing immutable release has the wrong digest" >&2; exit 1; }
else
  install -d -m 0755 "$release_dir"
  install -m 0755 "$binary" "$release_dir/vibebar-probe"
fi

reported_version="$($release_dir/vibebar-probe version)"
[[ "$reported_version" == "$version" ]] || {
  echo "binary version $reported_version does not match bundle version $version" >&2
  exit 1
}
"$release_dir/vibebar-probe" self-test >/dev/null

default_runtime=/etc/systemd/system/vibebar-probe.service.d/runtime.conf
template_runtime=/etc/systemd/system/vibebar-probe@.service.d/runtime.conf
default_observed=/etc/systemd/system/vibebar-probe.service.d/10-observed-home.conf
template_observed=/etc/systemd/system/vibebar-probe@.service.d/10-observed-home.conf

if [[ -e "$current_link" && ! -L "$current_link" ]]; then
  echo "$current_link exists but is not a symlink; refusing to overwrite it" >&2
  exit 1
fi
previous=""
if [[ -L "$current_link" ]]; then
  previous="$(readlink "$current_link")"
  if [[ "$previous" == "$release_dir" ]] \
     && ! observed_home_dropin_needs_migration "$default_observed" \
     && ! observed_home_dropin_needs_migration "$template_observed"; then
    echo "VibeBar Probe $version is already current"
    exit 0
  fi
fi

active_units=()
while IFS= read -r unit; do
  [[ -n "$unit" ]] && active_units+=("$unit")
done < <(
  systemctl list-units --type=service --state=active 'vibebar-probe*.service' \
    --no-legend --plain | awk '{print $1}'
)
for unit in "${active_units[@]}"; do
  systemctl stop "$unit"
done

backup_root="$install_root/backups"
install -d -m 0700 "$backup_root"
unit_backup="$backup_root/units-$(date -u +%Y%m%dT%H%M%SZ)-${version}"
install -d -m 0700 "$unit_backup"
had_default_unit=false
had_template_unit=false
had_default_runtime=false
had_template_runtime=false
had_default_observed=false
had_template_observed=false
if [[ -f /etc/systemd/system/vibebar-probe.service ]]; then
  cp -p /etc/systemd/system/vibebar-probe.service "$unit_backup/"
  had_default_unit=true
fi
if [[ -f /etc/systemd/system/vibebar-probe@.service ]]; then
  cp -p /etc/systemd/system/vibebar-probe@.service "$unit_backup/"
  had_template_unit=true
fi
if [[ -f "$default_runtime" ]]; then
  cp -p "$default_runtime" "$unit_backup/default-runtime.conf"
  had_default_runtime=true
fi
if [[ -f "$template_runtime" ]]; then
  cp -p "$template_runtime" "$unit_backup/template-runtime.conf"
  had_template_runtime=true
fi
if [[ -f "$default_observed" ]]; then
  cp -p "$default_observed" "$unit_backup/default-observed-home.conf"
  had_default_observed=true
fi
if [[ -f "$template_observed" ]]; then
  cp -p "$template_observed" "$unit_backup/template-observed-home.conf"
  had_template_observed=true
fi
restore_unit_files() {
  if [[ "$had_default_unit" == true ]]; then
    install -m 0644 "$unit_backup/vibebar-probe.service" /etc/systemd/system/vibebar-probe.service
  else
    unlink /etc/systemd/system/vibebar-probe.service 2>/dev/null || true
  fi
  if [[ "$had_template_unit" == true ]]; then
    install -m 0644 "$unit_backup/vibebar-probe@.service" /etc/systemd/system/vibebar-probe@.service
  else
    unlink /etc/systemd/system/vibebar-probe@.service 2>/dev/null || true
  fi
  if [[ "$had_default_runtime" == true ]]; then
    cp -p "$unit_backup/default-runtime.conf" "$default_runtime"
  fi
  if [[ "$had_template_runtime" == true ]]; then
    cp -p "$unit_backup/template-runtime.conf" "$template_runtime"
  fi
  if [[ "$had_default_observed" == true ]]; then
    cp -p "$unit_backup/default-observed-home.conf" "$default_observed"
  fi
  if [[ "$had_template_observed" == true ]]; then
    cp -p "$unit_backup/template-observed-home.conf" "$template_observed"
  fi
  systemctl daemon-reload
}
if [[ -d /var/lib/vibebar-probe ]]; then
  backup="$backup_root/state-$(date -u +%Y%m%dT%H%M%SZ)-${version}.tar.gz"
  if ! tar -C /var/lib/vibebar-probe -czf "$backup" .; then
    for unit in "${active_units[@]}"; do systemctl start "$unit" || true; done
    echo "state backup failed; previous release restarted" >&2
    exit 1
  fi
  chmod 0600 "$backup"
fi

if ! install -m 0644 "$bundle_dir/systemd/vibebar-probe.service" \
       /etc/systemd/system/vibebar-probe.service \
   || ! install -m 0644 "$bundle_dir/systemd/vibebar-probe@.service" \
       /etc/systemd/system/vibebar-probe@.service \
   || ! "$bundle_dir/migrate-legacy-dropin.sh" \
        "$default_runtime" "/usr/bin/python3 -m vibebar_probe.cli run" \
   || ! "$bundle_dir/migrate-legacy-dropin.sh" \
        "$template_runtime" "/usr/bin/python3 -m vibebar_probe.cli --profile %i run" \
   || ! migrate_observed_home_dropin "$default_observed" \
   || ! migrate_observed_home_dropin "$template_observed" \
   || ! systemctl daemon-reload; then
  restore_unit_files || true
  for unit in "${active_units[@]}"; do systemctl start "$unit" || true; done
  echo "systemd unit update failed; previous release restarted" >&2
  exit 1
fi

new_link="$install_root/.current.new.$$"
ln -s "$release_dir" "$new_link"
mv -Tf "$new_link" "$current_link"

if ((${#active_units[@]} == 0)) && [[ -f /etc/vibebar-probe/config.json ]]; then
  active_units=(vibebar-probe.service)
fi

healthy=true
for unit in "${active_units[@]}"; do
  systemctl start "$unit" || healthy=false
done
if [[ "$healthy" == true ]]; then
  sleep 5
  for unit in "${active_units[@]}"; do
    systemctl is-active --quiet "$unit" || healthy=false
  done
fi

if [[ "$healthy" != true ]]; then
  for unit in "${active_units[@]}"; do systemctl stop "$unit" || true; done
  restore_unit_files || true
  if [[ -n "$previous" ]]; then
    previous_version="$("$previous/vibebar-probe" version 2>/dev/null || true)"
    warn_legacy_rollback "$previous_version"
    rollback_link="$install_root/.current.rollback.$$"
    ln -s "$previous" "$rollback_link"
    mv -Tf "$rollback_link" "$current_link"
    for unit in "${active_units[@]}"; do systemctl start "$unit" || true; done
    echo "Probe $version failed readiness; rolled back to $previous" >&2
  else
    unlink "$current_link"
    echo "Probe $version failed readiness; no previous release existed" >&2
  fi
  exit 1
fi

install -m 0755 "$bundle_dir/update.sh" /usr/local/sbin/vibebar-probe-update
echo "VibeBar Probe $version installed at $release_dir"
if ((${#active_units[@]})); then
  printf 'Active units:'
  printf ' %s' "${active_units[@]}"
  printf '\n'
else
  echo "No Probe unit was active; enroll before starting the service"
fi
