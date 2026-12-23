#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 /path/to/vibebar-probe linux-x86_64" >&2
  exit 2
fi

root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
binary="$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P)/$(basename -- "$1")"
platform="$2"
[[ -x "$binary" && -f "$binary" ]] || { echo "release binary is not executable" >&2; exit 1; }
[[ "$platform" =~ ^linux-(x86_64|aarch64)$ ]] || { echo "unsupported platform" >&2; exit 1; }

version="$($binary version)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || {
  echo "binary reported an invalid version" >&2
  exit 1
}
"$binary" self-test >/dev/null

dist="$root/dist"
bundle_name="vibebar-probe-${version}-${platform}"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
bundle="$staging/$bundle_name"
install -d "$bundle/systemd" "$dist"
install -m 0755 "$binary" "$bundle/vibebar-probe"
install -m 0644 "$root/LICENSE" "$bundle/LICENSE"
install -m 0755 "$root/scripts/install.sh" "$bundle/install.sh"
install -m 0755 "$root/scripts/update.sh" "$bundle/update.sh"
install -m 0755 "$root/scripts/migrate-legacy-dropin.sh" "$bundle/migrate-legacy-dropin.sh"
install -m 0644 "$root/deploy/systemd/vibebar-probe.service" "$bundle/systemd/"
install -m 0644 "$root/deploy/systemd/vibebar-probe@.service" "$bundle/systemd/"
printf '%s\n' "$version" > "$bundle/VERSION"
git -C "$root" rev-parse HEAD > "$bundle/SOURCE_REVISION"
printf 'ingest-v1\nsync-v2\n' > "$bundle/PROTOCOL_RANGE"
(
  cd "$bundle"
  sha256sum \
    vibebar-probe \
    LICENSE \
    install.sh \
    update.sh \
    migrate-legacy-dropin.sh \
    systemd/vibebar-probe.service \
    systemd/vibebar-probe@.service > SHA256SUMS
)

archive="$dist/${bundle_name}.tar.gz"
tar -C "$staging" -czf "$archive" "$bundle_name"
(
  cd "$dist"
  sha256sum "$(basename -- "$archive")" > "$(basename -- "$archive").sha256"
)
echo "$archive"
