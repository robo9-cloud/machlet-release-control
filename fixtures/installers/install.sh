#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C
umask 077

readonly sigstore_issuer='https://token.actions.githubusercontent.com'
readonly sigstore_identity='https://github.com/robo9-cloud/machlet-release-control/.github/workflows/sign-release.yml@refs/heads/main'

channel='preview'
origin='https://downloads.example.invalid'
install_root="${XDG_DATA_HOME:-${HOME}/.local/share}/machlet-installer"
bin_dir="${HOME}/.local/bin"
allow_downgrade=false
activate=true
cacert=''

usage() {
  cat <<'EOF'
usage: install.sh [options]

Install a verified Machlet release without source-repository access.

  --channel preview|stable  Select an independent release channel (default: preview)
  --origin HTTPS_URL        Public download origin
  --install-root PATH       Versioned installer-owned files
  --bin-dir PATH            Directory for machlet and channel launchers
  --cacert PATH             Additional CA certificate for HTTPS downloads
  --allow-downgrade         Permit an older published release in this channel
  --no-activate             Do not change the unqualified machlet launcher
  -h, --help                Show this help

Requires curl, cosign, Python 3, and tar. Existing Machlet VM state,
configuration, image caches, and credentials are never modified.
EOF
}

fail() {
  printf 'machlet installer: %s\n' "$*" >&2
  exit 1
}

while (($#)); do
  case "$1" in
    --channel) channel="${2:-}"; shift 2 ;;
    --origin) origin="${2:-}"; shift 2 ;;
    --install-root) install_root="${2:-}"; shift 2 ;;
    --bin-dir) bin_dir="${2:-}"; shift 2 ;;
    --cacert) cacert="${2:-}"; shift 2 ;;
    --allow-downgrade) allow_downgrade=true; shift ;;
    --no-activate) activate=false; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument $1" ;;
  esac
done

[[ "${channel}" == preview || "${channel}" == stable ]] || \
  fail 'channel must be preview or stable'
[[ -n "${HOME:-}" && "${install_root}" == /* && "${bin_dir}" == /* ]] || \
  fail 'HOME, install root, and bin directory must resolve to absolute paths'
if [[ -n "${cacert}" && ! -f "${cacert}" ]]; then
  fail 'the CA certificate must be a regular file'
fi
for command in awk cmp curl cosign install python3 tar uname; do
  command -v "${command}" >/dev/null 2>&1 || fail "required command ${command} was not found"
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  fail 'required command sha256sum or shasum was not found'
fi

platform_os=''
case "$(uname -s)" in
  Linux) platform_os='linux' ;;
  Darwin) platform_os='darwin' ;;
  *) fail 'this installer supports Linux and macOS; use install.ps1 on Windows' ;;
esac
platform_arch=''
case "$(uname -m)" in
  x86_64|amd64) platform_arch='amd64' ;;
  arm64|aarch64) platform_arch='arm64' ;;
  *) fail "unsupported machine architecture $(uname -m)" ;;
esac
if [[ "${platform_os}" == darwin ]]; then
  for command in codesign spctl unzip; do
    command -v "${command}" >/dev/null 2>&1 || fail "required command ${command} was not found"
  done
fi

readonly temp_parent="${TMPDIR:-/tmp}"
staging="$(mktemp -d "${temp_parent%/}/machlet-install.XXXXXX")"
cleanup() {
  case "${staging}" in
    "${temp_parent%/}"/machlet-install.*) rm -rf -- "${staging}" ;;
    *) printf 'machlet installer: refusing to remove unexpected staging path\n' >&2 ;;
  esac
}
trap cleanup EXIT

curl_args=(--fail --location --silent --show-error --retry 3 --proto '=https' --tlsv1.2)
if [[ -n "${cacert}" ]]; then
  curl_args+=(--cacert "${cacert}")
fi
download() {
  local url="$1"
  local destination="$2"
  curl "${curl_args[@]}" --output "${destination}" "${url}"
  [[ -f "${destination}" && ! -L "${destination}" ]] || fail 'download did not produce a regular file'
}
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
verify_file() {
  local path="$1"
  local expected_sha="$2"
  local expected_size="$3"
  local actual_size
  actual_size="$(wc -c <"${path}" | tr -d ' ')"
  [[ "${actual_size}" == "${expected_size}" ]] || fail "download size mismatch for $(basename "${path}")"
  [[ "$(sha256_file "${path}")" == "${expected_sha}" ]] || \
    fail "SHA-256 mismatch for $(basename "${path}")"
}

origin="$(python3 - "${origin}" <<'PY'
import sys
from urllib.parse import urlsplit
value = sys.argv[1].rstrip("/")
parsed = urlsplit(value)
if (parsed.scheme != "https" or not parsed.hostname or parsed.username or
        parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
    raise SystemExit("machlet installer: origin must be a canonical HTTPS origin")
print(value)
PY
)"
channel_document="${staging}/channel.json"
download "${origin}/channels/${channel}.json" "${channel_document}"

python3 - "${channel_document}" "${origin}" "${channel}" "${sigstore_issuer}" "${sigstore_identity}" "${staging}" <<'PY'
import json, pathlib, re, sys
from urllib.parse import urlsplit

class ContractError(ValueError): pass
def reject(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ContractError("channel JSON has duplicate keys")
        result[key] = value
    return result
def write(name, value):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise ContractError("channel field has an invalid type")
    (out / name).write_text(str(value), encoding="utf-8")

path, origin, requested, issuer, identity, output = sys.argv[1:]
out = pathlib.Path(output)
try:
    document = json.loads(pathlib.Path(path).read_text(encoding="utf-8"), object_pairs_hook=reject)
    if document.get("schema_version") != 1 or document.get("product") != "machlet":
        raise ContractError("channel schema or product is unsupported")
    if document.get("channel") != requested or document.get("signing_scheme") != "sigstore-keyless-v1":
        raise ContractError("channel selection or signing scheme does not match")
    version, commit = document.get("version"), document.get("commit")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}", version):
        raise ContractError("channel release ID is invalid")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit) or not version.endswith(commit[:12]):
        raise ContractError("channel commit does not match its release ID")
    update = document.get("update_manifest")
    if not isinstance(update, dict): raise ContractError("channel update manifest is absent")
    expected_base = f"{origin}/releases/{version}"
    if update.get("url") != expected_base + "/update-manifest.json":
        raise ContractError("channel manifest URL is not immutable or canonical")
    digest, size = update.get("sha256"), update.get("size")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ContractError("channel manifest digest is invalid")
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= 4 * 1024 * 1024:
        raise ContractError("channel manifest size is invalid")
    verification = update.get("verification")
    if not isinstance(verification, dict): raise ContractError("manifest verification is absent")
    if (verification.get("scheme") != "sigstore-keyless-v1" or
            verification.get("issuer") != issuer or verification.get("identity") != identity or
            verification.get("bundle_url") != expected_base + "/update-manifest.json.sigstore.json"):
        raise ContractError("manifest verification identity is not trusted")
    write("version", version)
    write("commit", commit)
    write("manifest_url", update["url"])
    write("manifest_sha256", digest)
    write("manifest_size", size)
    write("manifest_bundle_url", verification["bundle_url"])
except (OSError, UnicodeError, json.JSONDecodeError, ContractError) as error:
    raise SystemExit(f"machlet installer: invalid channel document: {error}")
PY

version="$(<"${staging}/version")"
manifest_path="${staging}/update-manifest.json"
manifest_bundle="${staging}/update-manifest.json.sigstore.json"
download "$(<"${staging}/manifest_url")" "${manifest_path}"
download "$(<"${staging}/manifest_bundle_url")" "${manifest_bundle}"
verify_file "${manifest_path}" "$(<"${staging}/manifest_sha256")" "$(<"${staging}/manifest_size")"
cosign verify-blob \
  --bundle "${manifest_bundle}" \
  --certificate-identity "${sigstore_identity}" \
  --certificate-oidc-issuer "${sigstore_issuer}" \
  "${manifest_path}" >/dev/null

python3 - "${manifest_path}" "${origin}" "${channel}" "${version}" "${platform_os}" "${platform_arch}" "${sigstore_issuer}" "${sigstore_identity}" "${staging}" <<'PY'
import json, pathlib, re, sys

class ContractError(ValueError): pass
def reject(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ContractError("manifest JSON has duplicate keys")
        result[key] = value
    return result
def text(value, name, maximum=2048):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or any(ord(c) < 32 for c in value):
        raise ContractError(f"{name} is invalid")
    return value
def write(name, value):
    (out / name).write_text(str(value), encoding="utf-8")

path, origin, requested_channel, version, os_name, arch, issuer, identity, output = sys.argv[1:]
out = pathlib.Path(output)
try:
    document = json.loads(pathlib.Path(path).read_text(encoding="utf-8"), object_pairs_hook=reject)
    if document.get("schema_version") != 1 or document.get("product") != "machlet" or document.get("channel") != requested_channel:
        raise ContractError("manifest schema, product, or channel does not match")
    release = document.get("release")
    if not isinstance(release, dict) or release.get("id") != version:
        raise ContractError("manifest release does not match the channel")
    immutable_base = f"{origin}/releases/{version}"
    if release.get("immutable_base_url") != immutable_base:
        raise ContractError("manifest immutable base URL does not match")
    published_at = text(release.get("published_at"), "published timestamp", 32)
    verification = document.get("manifest_verification")
    if (not isinstance(verification, dict) or verification.get("scheme") != "sigstore-keyless-v1" or
            verification.get("issuer") != issuer or verification.get("identity") != identity or
            verification.get("bundle_url") != immutable_base + "/update-manifest.json.sigstore.json"):
        raise ContractError("signed manifest publisher identity does not match")
    terms, product = document.get("binary_terms"), document.get("product_metadata")
    if not isinstance(terms, dict) or not isinstance(product, dict):
        raise ContractError("terms or product metadata is absent")
    terms_version = text(terms.get("version"), "terms version", 64)
    terms_url = text(terms.get("url"), "terms URL")
    homepage_url = text(product.get("homepage_url"), "homepage URL")
    support_url = text(product.get("support_url"), "support URL")
    for url in (terms_url, homepage_url, support_url):
        if not url.startswith("https://"): raise ContractError("metadata URLs must use HTTPS")
    matches = [item for item in document.get("platforms", [])
               if isinstance(item, dict) and item.get("os") == os_name and item.get("arch") == arch]
    if len(matches) != 1: raise ContractError("manifest platform selection is absent or duplicated")
    platform = matches[0]
    support_tier = text(platform.get("support_tier"), "support tier", 32)
    if support_tier not in ("tier-1", "preview"):
        raise ContractError("platform support tier is invalid")
    minimum_os = platform.get("minimum_os")
    if not isinstance(minimum_os, dict): raise ContractError("minimum OS metadata is absent")
    minimum_os_name = text(minimum_os.get("name"), "minimum OS name", 64)
    minimum_os_version = text(minimum_os.get("version"), "minimum OS version", 64)
    archive = platform.get("archive")
    if not isinstance(archive, dict): raise ContractError("platform archive is absent")
    archive_format = "zip" if os_name in ("darwin", "windows") else "tar.gz"
    expected_name = f"machlet_{version}_{os_name}_{arch}." + archive_format
    expected_url = f"{immutable_base}/{expected_name}"
    digest, size = archive.get("sha256"), archive.get("size")
    if archive.get("url") != expected_url or archive.get("format") != archive_format:
        raise ContractError("archive URL or format is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ContractError("archive digest is invalid")
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= 2**31:
        raise ContractError("archive size is invalid")
    signatures = platform.get("signatures")
    if not isinstance(signatures, list): raise ContractError("archive signatures are absent")
    sigstore = [item for item in signatures if isinstance(item, dict) and item.get("scheme") == "sigstore-keyless-v1"]
    if len(sigstore) != 1 or sigstore[0].get("issuer") != issuer or sigstore[0].get("identity") != identity or sigstore[0].get("url") != expected_url + ".sigstore.json":
        raise ContractError("archive Sigstore identity is not trusted")
    required_native = "apple-notarization-v1" if os_name == "darwin" else None
    if required_native and sum(1 for item in signatures if isinstance(item, dict) and item.get("scheme") == required_native) != 1:
        raise ContractError("platform-native signature metadata is incomplete")
    values = {
        "published_at": published_at, "terms_version": terms_version,
        "terms_url": terms_url, "homepage_url": homepage_url, "support_url": support_url,
        "archive_url": expected_url, "archive_sha256": digest, "archive_size": size,
        "archive_bundle_url": sigstore[0]["url"], "archive_name": expected_name,
        "support_tier": support_tier, "minimum_os_name": minimum_os_name,
        "minimum_os_version": minimum_os_version,
    }
    for name, value in values.items(): write(name, value)
except (OSError, UnicodeError, json.JSONDecodeError, ContractError) as error:
    raise SystemExit(f"machlet installer: invalid signed update manifest: {error}")
PY

metadata_path="${install_root}/channels/${channel}.json"
if [[ -f "${metadata_path}" ]]; then
  current_values="$(python3 - "${metadata_path}" <<'PY'
import json, pathlib, sys
try:
    document = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(document["published_at"])
    print(document["version"])
except (OSError, KeyError, TypeError, ValueError) as error:
    raise SystemExit(f"machlet installer: existing channel metadata is invalid: {error}")
PY
)"
  current_published="${current_values%%$'\n'*}"
  current_version="${current_values#*$'\n'}"
  if [[ "${allow_downgrade}" != true ]] && \
     { [[ "$(<"${staging}/published_at")" < "${current_published}" ]] || \
       { [[ "$(<"${staging}/published_at")" == "${current_published}" ]] && \
         [[ "${version}" != "${current_version}" ]]; }; }; then
    fail 'refusing to downgrade this channel without --allow-downgrade'
  fi
fi

archive_path="${staging}/$(<"${staging}/archive_name")"
archive_bundle="${archive_path}.sigstore.json"
download "$(<"${staging}/archive_url")" "${archive_path}"
download "$(<"${staging}/archive_bundle_url")" "${archive_bundle}"
verify_file "${archive_path}" "$(<"${staging}/archive_sha256")" "$(<"${staging}/archive_size")"
cosign verify-blob \
  --bundle "${archive_bundle}" \
  --certificate-identity "${sigstore_identity}" \
  --certificate-oidc-issuer "${sigstore_issuer}" \
  "${archive_path}" >/dev/null

mkdir "${staging}/extracted"
if [[ "${platform_os}" == darwin ]]; then
  archive_listing="$(unzip -Z1 "${archive_path}")"
  [[ "${archive_listing}" == machlet ]] || fail 'archive must contain exactly the machlet executable'
  unzip -qq "${archive_path}" machlet -d "${staging}/extracted"
else
  archive_listing="$(tar -tzf "${archive_path}")"
  [[ "${archive_listing}" == machlet ]] || fail 'archive must contain exactly the machlet executable'
  tar -xzf "${archive_path}" -C "${staging}/extracted" machlet
fi
staged_binary="${staging}/extracted/machlet"
[[ -f "${staged_binary}" && ! -L "${staged_binary}" ]] || fail 'archive executable is not a regular file'
chmod 0755 "${staged_binary}"

if [[ "${platform_os}" == darwin ]]; then
  codesign --verify --deep --strict "${staged_binary}"
  spctl --assess --type exec "${staged_binary}"
fi

"${staged_binary}" version --output json >"${staging}/binary-version.json"
"${staged_binary}" --help >/dev/null
python3 - "${staging}/binary-version.json" "${version}" <<'PY'
import json, pathlib, sys
try:
    actual = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))["version"]
except (OSError, KeyError, TypeError, ValueError) as error:
    raise SystemExit(f"machlet installer: installed binary version is unreadable: {error}")
if actual != sys.argv[2]:
    raise SystemExit("machlet installer: binary version does not match signed metadata")
PY

completion_dir="${staging}/completions"
mkdir "${completion_dir}"
"${staged_binary}" completion bash >"${completion_dir}/machlet.bash"
"${staged_binary}" completion zsh >"${completion_dir}/_machlet"
"${staged_binary}" completion fish >"${completion_dir}/machlet.fish"
"${staged_binary}" completion powershell >"${completion_dir}/machlet.ps1"

mkdir -p -- "${install_root}/installations/${channel}" "${install_root}/channels" "${bin_dir}"
chmod 0700 "${install_root}" "${install_root}/installations" "${install_root}/installations/${channel}" "${install_root}/channels"
version_dir="${install_root}/installations/${channel}/${version}"
new_version_dir="${install_root}/installations/${channel}/.${version}.new.$$"
mkdir "${new_version_dir}"
install -m 0755 "${staged_binary}" "${new_version_dir}/machlet"
cp -R "${completion_dir}" "${new_version_dir}/completions"
python3 - "${new_version_dir}/install-metadata.json" "${channel}" "${version}" "$(<"${staging}/published_at")" "${origin}" "${platform_os}" "${platform_arch}" "$(<"${staging}/archive_sha256")" "$(<"${staging}/terms_version")" "$(<"${staging}/terms_url")" "$(<"${staging}/homepage_url")" "$(<"${staging}/support_url")" "$(<"${staging}/support_tier")" "$(<"${staging}/minimum_os_name")" "$(<"${staging}/minimum_os_version")" <<'PY'
import json, pathlib, sys
keys = ("channel", "version", "published_at", "origin", "os", "arch", "archive_sha256",
        "terms_version", "terms_url", "homepage_url", "support_url", "support_tier",
        "minimum_os_name", "minimum_os_version")
document = {"schema_version": 1, "product": "machlet", **dict(zip(keys, sys.argv[2:]))}
pathlib.Path(sys.argv[1]).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

if [[ -e "${version_dir}" ]]; then
  if [[ ! -f "${version_dir}/machlet" ]] || ! cmp -s "${new_version_dir}/machlet" "${version_dir}/machlet"; then
    rm -rf -- "${new_version_dir}"
    fail 'existing immutable installation is incomplete or corrupt; uninstall it explicitly before retrying'
  fi
  rm -rf -- "${new_version_dir}"
else
  mv -- "${new_version_dir}" "${version_dir}"
fi

python3 - "${version_dir}" "${install_root}/channels/${channel}.current" "${version_dir}/install-metadata.json" "${metadata_path}" "${version_dir}/machlet" "${bin_dir}/machlet-${channel}" "${activate}" "${bin_dir}/machlet" "${channel}" "${install_root}/active-channel" <<'PY'
import os, pathlib, shutil, sys, uuid
version_dir, current, source_meta, channel_meta, binary, channel_link, activate, active_link, channel, active_meta = sys.argv[1:]
def replace_symlink(target, destination):
    destination = pathlib.Path(destination)
    temporary = destination.with_name(destination.name + ".new." + uuid.uuid4().hex)
    os.symlink(target, temporary)
    os.replace(temporary, destination)
def replace_file(source, destination):
    destination = pathlib.Path(destination)
    temporary = destination.with_name(destination.name + ".new." + uuid.uuid4().hex)
    shutil.copyfile(source, temporary)
    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)
replace_symlink(version_dir, current)
replace_file(source_meta, channel_meta)
replace_symlink(binary, channel_link)
if activate == "true":
    replace_symlink(binary, active_link)
    temporary = pathlib.Path(active_meta + ".new." + uuid.uuid4().hex)
    temporary.write_text(channel + "\n", encoding="utf-8")
    os.replace(temporary, active_meta)
PY

printf 'Installed Machlet %s (%s/%s) from the %s channel.\n' \
  "${version}" "${platform_os}" "${platform_arch}" "${channel}"
printf 'Channel command: %s\n' "${bin_dir}/machlet-${channel}"
if [[ "${activate}" == true ]]; then
  printf 'Active command:  %s\n' "${bin_dir}/machlet"
fi
printf 'Completion files: %s\n' "${version_dir}/completions"
case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *) printf 'Add %s to PATH, then open a new shell.\n' "${bin_dir}" ;;
esac
