#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [--bundle DIR] [--observe-user USER | --observe-home PATH]

Install a VibeBar Probe release bundle and hardened systemd units. The default
observed home is /root. Enrollment is intentionally a separate step so a
one-time code never appears in installer arguments or logs.
EOF
}

bundle_dir=""
observe_user=""
observe_home=""
while (($#)); do
  case "$1" in
    --bundle)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      bundle_dir="$2"; shift 2 ;;
    --observe-user)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      observe_user="$2"; shift 2 ;;
    --observe-home)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      observe_home="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "install must run as root" >&2; exit 1; }
[[ -z "$observe_user" || -z "$observe_home" ]] || {
  echo "choose either --observe-user or --observe-home" >&2
  exit 2
}
if [[ -n "$observe_user" ]]; then
  observe_home="$(getent passwd "$observe_user" | awk -F: '{print $6}')"
  [[ -n "$observe_home" ]] || { echo "unknown observed user: $observe_user" >&2; exit 1; }
fi
observe_home="${observe_home:-/root}"
observe_home="$(readlink -f -- "$observe_home")"
[[ -d "$observe_home" && "$observe_home" =~ ^/[A-Za-z0-9._/-]+$ ]] || {
  echo "observed home must be an existing absolute path without whitespace" >&2
  exit 1
}

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
bundle_dir="${bundle_dir:-$script_dir}"
bundle_dir="$(CDPATH= cd -- "$bundle_dir" && pwd -P)"
for file in vibebar-probe VERSION SHA256SUMS install.sh update.sh \
  systemd/vibebar-probe.service systemd/vibebar-probe@.service; do
  [[ -f "$bundle_dir/$file" ]] || { echo "bundle is missing $file" >&2; exit 1; }
done

install -d -m 0700 /etc/vibebar-probe /var/lib/vibebar-probe
install -d -m 0755 /usr/local/sbin
install -m 0755 "$bundle_dir/update.sh" /usr/local/sbin/vibebar-probe-update
install -m 0644 "$bundle_dir/systemd/vibebar-probe.service" \
  /etc/systemd/system/vibebar-probe.service
install -m 0644 "$bundle_dir/systemd/vibebar-probe@.service" \
  /etc/systemd/system/vibebar-probe@.service

for unit in vibebar-probe.service vibebar-probe@.service; do
  dropin="/etc/systemd/system/${unit}.d"
  install -d -m 0755 "$dropin"
  temporary="$(mktemp)"
  {
    echo '[Service]'
    for relative in \
      .codex/sessions \
      .codex/archived_sessions \
      .claude/projects \
      .config/claude/projects \
      .gemini/antigravity/conversations \
      .gemini/antigravity-cli/conversations \
      .gemini/antigravity-ide/conversations \
      .grok/sessions; do
      printf 'BindReadOnlyPaths=-%s/%s\n' "$observe_home" "$relative"
    done
  } > "$temporary"
  install -m 0644 "$temporary" "$dropin/10-observed-home.conf"
  rm -f "$temporary"
done

systemctl daemon-reload
"$bundle_dir/update.sh" --bundle "$bundle_dir"

cat <<EOF

Installation complete. No inbound port was opened.

1. In the Vibe Bar control center, create a one-time Probe code.
2. Enroll this machine. The command prompts for the one-time code without
   putting it in shell history:

   /opt/vibebar-probe/current/vibebar-probe enroll \\
     --control-url https://vibebar.aqor.io \\
     --home-directory $observe_home \\
     --alias "$(hostname)"

3. Start and verify:

   systemctl enable --now vibebar-probe.service
   systemctl status --no-pager vibebar-probe.service
   /opt/vibebar-probe/current/vibebar-probe status

Future verified bundles update with:

   /usr/local/sbin/vibebar-probe-update --bundle /path/to/extracted-bundle
EOF
