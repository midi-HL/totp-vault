#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
if [[ $# == 0 && -f /etc/systemd/system/totp-vault.service ]]; then
  systemctl start totp-vault.service
  systemctl is-active totp-vault.service
  exit
fi
if [[ -x ./totp-vault ]]; then
  exec ./totp-vault "$@"
fi
if [[ ! -x ./bin/totp-vault ]]; then
  mkdir -p bin
  go build -trimpath -ldflags="-s -w -X main.version=$(cat VERSION)" -o bin/totp-vault .
fi
exec ./bin/totp-vault "$@"
