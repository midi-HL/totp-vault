#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
if [[ $EUID -ne 0 ]]; then
  echo 'Run with sudo on the assistant server.' >&2
  exit 1
fi
repo=$(pwd -P)
workspace=/home/hatch/workspace
source_uid=${SUDO_UID:-0}
[[ $source_uid =~ ^[0-9]+$ ]] || { echo 'Sudo source identity is invalid.' >&2; exit 1; }
repo_owner=$(stat -c '%u' "$repo" 2>/dev/null || true)
[[ "$repo" == "$workspace"/* && ( $repo_owner == 0 || $repo_owner == "$source_uid" ) ]] || {
  echo 'Repository must be a trusted directory under the persistent workspace.' >&2; exit 1;
}
[[ -d "$workspace" && ! -L "$workspace" && $(stat -c '%u' "$workspace") == 0 ]] || {
  echo 'Persistent workspace has an unexpected owner.' >&2; exit 1;
}

check_install_file() {
  local path=$1 owner mode
  owner=$(stat -c '%u' "$path" 2>/dev/null || true)
  [[ -f "$path" && ! -L "$path" && ( $owner == 0 || $owner == "$source_uid" ) ]] || {
    echo "Installer input is missing or has an unexpected type or owner: $path" >&2; exit 1;
  }
  mode=$(stat -c '%a' "$path")
  (( (8#$mode & 07022) == 0 )) || { echo "Unsafe installer input permissions: $path" >&2; exit 1; }
}
check_install_file ./bootstrap-install.sh

# A checkout must always build the current sources. Neither path consumes a
# previously cached bin/totp-vault, even if it is executable and root-owned.
if [[ -e ./go.mod || -L ./go.mod || -e ./main.go ]]; then
  command -v go >/dev/null || { echo 'Go is required to install from source.' >&2; exit 1; }
  tag=$(cat VERSION)
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid VERSION.' >&2; exit 1; }
  build_dir=$(mktemp -d /tmp/totp-vault-build.XXXXXXXX)
  binary="$build_dir/totp-vault"
  cleanup_build() {
    if [[ -f $binary ]]; then rm -- "$binary"; fi
    rmdir -- "$build_dir"
  }
  trap cleanup_build EXIT
  unset GOOS GOARCH GOFLAGS GOAMD64 GOARM64 GOEXPERIMENT
  GOENV=off GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$tag" -o "$binary" .
else
  binary="$repo/totp-vault"
fi
check_install_file "$binary"
[[ -x "$binary" ]] || { echo 'Vault binary is not executable.' >&2; exit 1; }
bash ./bootstrap-install.sh "$binary"
