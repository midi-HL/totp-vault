#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Use fixed archive metadata so local and CI builds with the same toolchain
# agree even when their checkouts have different owners, modes and mtimes.
umask 022
export LC_ALL=C TZ=UTC GOENV=off GOWORK=off
unset GOFLAGS GOAMD64 GOARM64 GOEXPERIMENT TAR_OPTIONS ZIPOPT GZIP
# DOS timestamps used by ZIP cannot represent dates before 1980.
epoch=315532800
tag=$(cat VERSION)
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p dist
stage=$(mktemp -d dist/.release-XXXXXXXX)
trap 'rm -r "$stage"' EXIT

# Build into an empty directory. Updating an existing zip can retain old files.
docs=(README.md SECURITY.md RESEARCH.md CHANGELOG.md LICENSE LICENSE.qrcode)
install -m 0644 "${docs[@]}" totp-vault.service "$stage/"
install -m 0755 start.sh install.sh "$stage/"
install -m 0755 bootstrap-install.sh restore-service.sh persistent-account.sh "$stage/"
install -m 0644 totp-vault-bootstrap.service "$stage/"
archives=()
export CGO_ENABLED=0
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  export GOOS=${pair%/*} GOARCH=${pair#*/}
  base=totp-vault-${tag}-${GOOS}-${GOARCH}
  echo "Building $base"
  name=totp-vault
  if [[ "$GOOS" == windows ]]; then name+=.exe; fi
  go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$tag" -o "$stage/$name" .
  chmod 0755 "$stage/$name"
  files=("$name" "${docs[@]}")
  if [[ "$GOOS" == windows ]]; then
    archive=$base.zip
    (cd "$stage" && touch -d "@$epoch" "${files[@]}" && zip -X -q "$archive" "${files[@]}")
  else
    archive=$base.tar.gz
    files+=(start.sh)
    if [[ "$GOOS" == linux ]]; then
      files+=(install.sh totp-vault.service bootstrap-install.sh restore-service.sh persistent-account.sh totp-vault-bootstrap.service)
    fi
    tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
      -cf - -C "$stage" "${files[@]}" | gzip -n > "$stage/$archive"
  fi
  archives+=("$archive")
done

# Preserve earlier releases, but only list files produced by this run.
(
  cd "$stage"
  sha256sum "${archives[@]}" > SHA256SUMS
  mv -- "${archives[@]}" ../
  mv -- SHA256SUMS ../
)
