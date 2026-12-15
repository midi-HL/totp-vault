#!/usr/bin/env bash
# Linux root integration test. Requires bubblewrap, util-linux, a merged /usr,
# mount and network namespaces and cached Go modules. Never run the restore
# command outside its throwaway filesystem. No host accounts or units are used.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux && $EUID == 0 ]] || { echo 'Run on Linux as root.' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
mkdir -m 700 "$work/data" "$work/keys"
GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -mod=readonly -o "$work/totp-vault" .
cp restore-service.sh persistent-account.sh totp-vault.service totp-vault-bootstrap.service "$work/"
state=/home/hatch/.local/state/totp-vault
mounts=()
for directory in bin sbin lib lib64; do
  if [[ -d /usr/$directory ]]; then
    mounts+=(--ro-bind "/usr/$directory" "/usr/$directory" --symlink "usr/$directory" "/$directory")
  fi
done
# The host exposes only read-only OS tools, the fixture and two disposable
# writable directories. Map each directory twice as systemd BindPaths would.
unshare --net bwrap --die-with-parent --unshare-pid --unshare-uts --unshare-ipc \
  --clearenv --setenv PATH /usr/bin:/usr/sbin --chdir / \
  "${mounts[@]}" --proc /proc --dev /dev --dir /etc --dir /usr/local/lib \
  --dir /tmp --dir /var/lib --dir /run --tmpfs /home/hatch --ro-bind "$work" /fixture \
  --bind "$work/data" "$state/data" --bind "$work/keys" "$state/keys" \
  --bind "$work/data" /run/totp-vault-init-data --bind "$work/keys" /run/totp-vault-init-keys \
  --cap-drop ALL --cap-add CAP_CHOWN --cap-add CAP_DAC_OVERRIDE --cap-add CAP_FOWNER \
  --cap-add CAP_SETGID --cap-add CAP_SETUID -- bash -s -- "$state" <<'ISOLATED'
set -Eeuo pipefail
trap 'echo "restore test failed at line $LINENO" >&2' ERR
umask 077
root=$1
system=$root/system
marker=$root/storage-state
db=$root/data/vault.enc
key=$root/keys/master.key
setup=$root/keys/setup.txt
runtime=/usr/local/lib/totp-vault/totp-vault
chmod 755 /usr /usr/local /usr/local/lib /run /etc
chmod 2770 /home/hatch /home/hatch/.local /home/hatch/.local/state
chgrp 65534 /home/hatch /home/hatch/.local /home/hatch/.local/state
for directory in data keys; do
  chown 791:791 "$root/$directory"
  chmod 00700 "$root/$directory"
  grep -Fxq "BindPaths=$root/$directory:/run/totp-vault-init-$directory" /fixture/totp-vault-bootstrap.service
done
install -d -m 700 "$system"
install -m 700 /fixture/*.sh "$system/"
install -m 755 /fixture/totp-vault "$system/"
install -d -m 755 /etc/systemd/system
for destination in "$system" /etc/systemd/system; do
  install -m 644 /fixture/*.service "$destination/"
done
printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' >/etc/passwd
printf '%s\n' 'root:x:0:' >/etc/group
printf '%s\n' 'root:!:0:0:99999:7:::' >/etc/shadow
printf '%s\n' 'root:!::' >/etc/gshadow
printf '%s\n' '791 791' >"$root/service-account"
printf '%s\n' provisioning-v1 >"$marker"

restore() { timeout 15 "$system/restore-service.sh"; }
expect_refusal() {
  local code=0
  restore >/tmp/result 2>&1 || code=$?
  if [[ $code != 1 ]]; then
    echo "Expected refusal ($1), got exit $code" >&2
    cat /tmp/result >&2
    exit 1
  fi
}
verify_ready() {
  [[ $(cat "$marker") == ready-v1 && $(stat -c %u:%g:%a "$marker") == 0:0:600 ]]
  [[ $(stat -c %u:%g:%a "$root") == 0:0:700 ]]
  for directory in "$root/data" "$root/keys"; do
    [[ $(stat -c %u:%g:%a "$directory") == 791:791:700 ]]
  done
  for file in "$db" "$key" "$setup"; do
    [[ -s $file && ! -L $file && $(stat -c %u:%g:%a "$file") == 791:791:600 ]]
  done
  [[ $(stat -c %u:%g:%a "$runtime") == 0:0:755 ]]
  cmp -s "$runtime" /fixture/totp-vault
  sha256sum --status -c /tmp/original
}

restore
sha256sum "$db" "$key" "$setup" >/tmp/original
verify_ready
restore
verify_ready
echo 'PASS first initialization and repeat with unchanged database and keys'

# Simulate a reset that retained only the persistent tree and restored units.
for file in passwd group shadow gshadow; do sed -i '/^totp-vault:/d' "/etc/$file"; done
rm "$runtime"
printf '%s\n' 'other:x:791:791::/nonexistent:/usr/sbin/nologin' >>/etc/passwd
expect_refusal 'saved UID already in use'
[[ ! -e $runtime ]]
sha256sum --status -c /tmp/original
sed -i '/^other:/d' /etc/passwd
restore
[[ $(id -u totp-vault) == 791 && $(id -G totp-vault) == 791 ]]
verify_ready
echo 'PASS UID conflict rejection and restoration of missing service identity and executable'

printf '%s\n' provisioning-v1 >"$marker"
restore
verify_ready
printf '%s\n' provisioning-v1 >"$marker"
cp -p "$key" /tmp/original-key
head -c 32 /dev/zero >"$key"
expect_refusal 'mismatched key during provisioning'
[[ $(cat "$marker") == provisioning-v1 ]]
cat /tmp/original-key >"$key"
restore
verify_ready
echo 'PASS interrupted provisioning after database commit and rejection of mismatched key'

for missing in "$db" "$key"; do
  mv "$missing" /tmp/saved
  expect_refusal 'missing ready file'
  [[ ! -e $missing && ! -L $missing ]]
  mv /tmp/saved "$missing"
  verify_ready
done
mv "$key" /tmp/saved
ln -s /tmp/saved "$key"
expect_refusal 'symlinked key'
[[ -L $key ]]
rm "$key"
mv /tmp/saved "$key"
chmod 644 "$db"
expect_refusal 'unsafe database permissions'
chmod 600 "$db"
verify_ready
echo 'PASS ready vault refuses partial restores, symlinks and incorrect permissions'

rm "$db" "$key" "$setup"
mv "$marker" /tmp/marker
expect_refusal 'missing marker'
[[ ! -e $marker && ! -e $db && ! -e $key && ! -e $setup ]]
printf '%s\n' unknown >"$marker"
expect_refusal 'unknown marker'
[[ $(cat "$marker") == unknown && ! -e $db && ! -e $key && ! -e $setup ]]
mv /tmp/marker "$marker"
expect_refusal 'empty ready vault'
[[ $(cat "$marker") == ready-v1 && ! -e $db && ! -e $key && ! -e $setup ]]
printf '%s\n' provisioning-v1 >"$marker"
for partial in "$key" "$setup" "$root/data/.write-incomplete" "$root/keys/.write-incomplete"; do
  install -o 791 -g 791 -m 600 /dev/null "$partial"
done
restore
[[ ! -e $root/data/.write-incomplete && ! -e $root/keys/.write-incomplete ]]
sha256sum "$db" "$key" "$setup" >/tmp/original
verify_ready
echo 'PASS missing/unknown markers and empty ready vault block initialization, pre-commit provisioning resumes'
ISOLATED
