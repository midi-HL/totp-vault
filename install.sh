#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ $EUID != 0 ]]; then echo 'Run as root on Linux with systemd.' >&2; exit 1; fi
binary=${1:-./bin/totp-vault}
if [[ ! -f "$binary" ]]; then
  if [[ -f ./totp-vault ]]; then
    binary=./totp-vault
  else
    mkdir -p bin
    CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$(cat VERSION)" -o "$binary" .
  fi
fi
if ! id totp-vault >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/totp-vault --shell /usr/sbin/nologin totp-vault
fi
install -d -m 0700 -o totp-vault -g totp-vault /etc/totp-vault /var/lib/totp-vault
install -d -m 0755 /usr/local/lib/totp-vault
install -m 0755 "$binary" /usr/local/lib/totp-vault/totp-vault
install -m 0644 totp-vault.service /etc/systemd/system/totp-vault.service
systemctl daemon-reload
systemctl enable totp-vault.service
systemctl restart totp-vault.service
sleep 1
systemctl is-active totp-vault.service
echo 'http://127.0.0.1:17863/  ·  Initial pairing code file: /etc/totp-vault/setup.txt'
