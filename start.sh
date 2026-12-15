#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
if [[ $# == 0 && -f /etc/systemd/system/totp-vault.service ]]; then
  systemctl start totp-vault.service
  systemctl is-active totp-vault.service
  exit
fi
if [[ -e ./go.mod || -L ./go.mod || -e ./main.go ]]; then
  tag=$(cat VERSION)
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid VERSION.' >&2; exit 1; }
  [[ ! -L ./bin && ! -L ./bin/totp-vault && ! -d ./bin/totp-vault ]] || { echo 'Unsafe build output path.' >&2; exit 1; }
  mkdir -p bin
  unset GOOS GOARCH GOFLAGS GOAMD64 GOARM64 GOEXPERIMENT
  GOENV=off GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$tag" -o bin/totp-vault .
  exec ./bin/totp-vault "$@"
fi
[[ -f ./totp-vault && ! -L ./totp-vault && -x ./totp-vault ]] || { echo 'Missing release executable.' >&2; exit 1; }
exec ./totp-vault "$@"
