#!/usr/bin/env bash
# The release build replaces the digests below with those of the two Linux binaries.
set -euo pipefail
version=v0.6.10
amd64=@AMD64@
arm64=@ARM64@
base="https://github.com/ermiraghaei-design/erfan-tunnel/releases/download/$version"
if (( EUID != 0 )); then echo 'Please run the installer as root (sudo bash).' >&2; exit 1; fi
if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]]; then echo 'Linux with systemd required.' >&2; exit 1; fi
case "$(uname -m)" in
  x86_64) arch=amd64; digest=$amd64 ;;
  aarch64|arm64) arch=arm64; digest=$arm64 ;;
  *) echo 'Only amd64 and arm64 are supported.' >&2; exit 1 ;;
esac
for cmd in curl sha256sum systemctl mktemp; do
  command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
done
# Also support running the source checkout directly, pinned to this release.
if [[ $amd64 == @* ]]; then
  hashes=$(curl --proto '=https' --proto-redir '=https' --max-time 60 -fsSL "$base/SHA256SUMS")
  amd64=$(awk '$2=="erfan-tunnel-linux-amd64"{print $1}' <<<"$hashes")
  arm64=$(awk '$2=="erfan-tunnel-linux-arm64"{print $1}' <<<"$hashes")
  digest=${!arch}
fi
[[ $amd64 =~ ^[0-9a-f]{64}$ && $arm64 =~ ^[0-9a-f]{64}$ ]] || exit 1
umask 077
mkdir -p /usr/local/bin
file=$(mktemp /usr/local/bin/.erfan-install.XXXXXXXX)
trap 'rm -f -- "$file"' EXIT
echo "Erfan Tunnel $version · Linux $arch"
curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 240 --retry 2 -fsSL "$base/erfan-tunnel-linux-$arch" -o "$file"
printf '%s  %s\n' "$digest" "$file" | sha256sum --check --status || { echo 'Checksum mismatch' >&2; exit 1; }
chmod 700 "$file"
if [[ ${1:-} == --upgrade-peer ]]; then
  "$file" upgrade-peer
else
  "$file" setup "$amd64" "$arm64" </dev/tty
fi
