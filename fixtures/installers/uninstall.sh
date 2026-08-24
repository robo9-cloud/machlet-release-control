#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C
umask 077

channel='preview'
install_root="${XDG_DATA_HOME:-${HOME}/.local/share}/machlet-installer"
bin_dir="${HOME}/.local/bin"

usage() {
  cat <<'EOF'
usage: uninstall.sh [--channel preview|stable] [--install-root PATH] [--bin-dir PATH]

Remove installer-owned Machlet binaries, metadata, and completion files for
one channel. VM state, images, configuration, credentials, and logs are always
preserved. Remove those separately only after inspecting `machlet get`.
EOF
}
fail() { printf 'machlet uninstaller: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --channel) channel="${2:-}"; shift 2 ;;
    --install-root) install_root="${2:-}"; shift 2 ;;
    --bin-dir) bin_dir="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument $1" ;;
  esac
done
[[ "${channel}" == preview || "${channel}" == stable ]] || fail 'channel must be preview or stable'
[[ -n "${HOME:-}" && "${install_root}" == /* && "${bin_dir}" == /* ]] || fail 'paths must be absolute'

metadata="${install_root}/channels/${channel}.json"
[[ -f "${metadata}" && ! -L "${metadata}" ]] || fail "the ${channel} channel is not installed"
python3 - "${metadata}" "${channel}" "${install_root}" <<'PY'
import json, pathlib, sys
metadata, channel, root = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
try:
    document = json.loads(metadata.read_text(encoding="utf-8"))
except (OSError, UnicodeError, ValueError) as error:
    raise SystemExit(f"machlet uninstaller: channel metadata is invalid: {error}")
if document.get("schema_version") != 1 or document.get("product") != "machlet" or document.get("channel") != channel:
    raise SystemExit("machlet uninstaller: channel metadata does not prove ownership")
home = pathlib.Path.home().resolve()
if root in {pathlib.Path("/"), home} or root.parent == root:
    raise SystemExit("machlet uninstaller: refusing unsafe install root")
target = (root / "installations" / channel).resolve()
if target.parent != (root / "installations").resolve():
    raise SystemExit("machlet uninstaller: channel path escapes the install root")
PY

remove_link_if_owned() {
  local link="$1"
  if [[ -L "${link}" ]]; then
    local target
    target="$(python3 - "${link}" <<'PY'
import pathlib, sys
print(pathlib.Path(sys.argv[1]).resolve())
PY
)"
    case "${target}" in
      "${install_root}/installations/${channel}/"*) rm -- "${link}" ;;
      *) fail "refusing to remove launcher not owned by the ${channel} installation" ;;
    esac
  elif [[ -e "${link}" ]]; then
    fail "refusing to remove non-symlink launcher ${link}"
  fi
}

remove_link_if_owned "${bin_dir}/machlet-${channel}"
active_channel=''
if [[ -f "${install_root}/active-channel" ]]; then
  active_channel="$(<"${install_root}/active-channel")"
fi
if [[ "${active_channel}" == "${channel}" ]]; then
  remove_link_if_owned "${bin_dir}/machlet"
  rm -- "${install_root}/active-channel"
fi
if [[ -L "${install_root}/channels/${channel}.current" ]]; then
  rm -- "${install_root}/channels/${channel}.current"
fi
rm -- "${metadata}"
python3 - "${install_root}" "${channel}" <<'PY'
import pathlib, shutil, sys
root, channel = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2]
target = root / "installations" / channel
if target.exists(): shutil.rmtree(target)
for candidate in (root / "installations", root / "channels", root):
    try: candidate.rmdir()
    except OSError: pass
PY

printf 'Removed Machlet %s channel product files.\n' "${channel}"
printf 'VM state, images, configuration, credentials, and logs were preserved.\n'
