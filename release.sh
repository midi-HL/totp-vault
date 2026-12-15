#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tag=$(cat VERSION)
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -r "$stage"' EXIT
export CGO_ENABLED=0
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  export GOOS=${pair%/*} GOARCH=${pair#*/}
  base=totp-vault-${tag}-${GOOS}-${GOARCH}
  echo "Building $base"
  name=totp-vault
  if [[ "$GOOS" == windows ]]; then name+=.exe; fi
  go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$tag" -o "$stage/$name" .
  cp README.md LICENSE LICENSE.qrcode start.sh install.sh totp-vault.service "$stage/"
  if [[ "$GOOS" == windows ]]; then
    zip -q -j "dist/$base.zip" "$stage/$name" "$stage"/{README.md,LICENSE,LICENSE.qrcode}
  else
    tar -czf "dist/$base.tar.gz" -C "$stage" "$name" README.md LICENSE LICENSE.qrcode start.sh install.sh totp-vault.service
  fi
done
(cd dist; sha256sum totp-vault-"$tag"-*.{tar.gz,zip} > SHA256SUMS)
