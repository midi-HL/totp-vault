#!/usr/bin/env bash
# Called by install.sh with the freshly built or verified Linux executable.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
fail() { echo "totp-vault install: $1" >&2; exit 1; }
[[ $EUID == 0 && $# == 1 ]] || fail 'Use sudo bash install.sh.'
src=$1
source_uid=${SUDO_UID:-0}
[[ $source_uid =~ ^[0-9]+$ ]] || fail 'Invalid invoking user.'
root=/home/hatch/.local/state/totp-vault
system=$root/system
data=$root/data
keys=$root/keys
platform=/home/hatch/workspace/sysbootstrap
units=$platform/units
marker=$root/storage-state
identity=$root/service-account
for tool in curl setpriv flock mountpoint; do
  command -v "$tool" >/dev/null || fail "Missing required command: $tool"
done
mountpoint -q /home/hatch || fail 'Persistent HOME is not mounted.'
# The platform owns this shared tree. Never chmod or chown other projects.
for path in /home/hatch /home/hatch/.local /home/hatch/.local/state /home/hatch/workspace "$platform" "$units" /etc/systemd/system; do
  [[ -d $path && ! -L $path && $(stat -c %u "$path") == 0 ]] || fail "Missing or unsafe platform directory: $path"
done
[[ -f $platform/restore.sh && ! -L $platform/restore.sh && -x $platform/restore.sh && $(stat -c %u "$platform/restore.sh") == 0 ]] || fail 'Expected platform restoration hook is missing.'
for asset in "$src" ./restore-service.sh ./persistent-account.sh ./totp-vault.service ./totp-vault-bootstrap.service; do
  [[ -f $asset && ! -L $asset ]] || fail "Missing or unsafe installer input: $asset"
  owner=$(stat -c %u "$asset")
  mode=$(stat -c %a "$asset")
  [[ $owner == 0 || $owner == "$source_uid" ]] && (( (8#$mode & 07022) == 0 )) || fail "Untrusted installer input: $asset"
done
[[ -x $src ]] || fail 'Expected an executable Linux binary.'
for dir in "$units" /etc/systemd/system; do
  for name in totp-vault-bootstrap.service totp-vault.service; do
    path=$dir/$name
    if [[ -e $path || -L $path ]]; then
      [[ -f $path && ! -L $path && $(stat -c %u "$path") == 0 ]] || fail "Unsafe registration: $path"
    fi
  done
done
# v1.0.0 used these host paths. Never mask a previous database with an empty vault.
for dir in /var/lib/totp-vault /etc/totp-vault; do
  if [[ -e $dir || -L $dir ]]; then
    [[ -d $dir && ! -L $dir ]] || fail "Unexpected legacy path: $dir"
    entry=$(find "$dir" -mindepth 1 -maxdepth 1 -print -quit)
    [[ -z $entry ]] || fail 'Legacy vault files detected. Follow the migration instructions before installing.'
  fi
done
ensure_private_dir() {
  local path=$1
  if [[ ! -e $path && ! -L $path ]]; then
    mkdir -m 0700 -- "$path"
    chown root:root "$path"
    chmod 00700 "$path"  # clear inherited setgid on shared parents
    sync -f "$(dirname "$path")"
  fi
  [[ -d $path && ! -L $path && $(stat -c '%u:%g:%a' "$path") == 0:0:700 ]] || fail "Unsafe private directory: $path"
}
ensure_private_dir "$root"
exec 8>"$root/install.lock"
flock -n 8 || fail 'Another installation is in progress.'
ensure_private_dir "$system"
write_metadata() {
  local temp
  temp=$(mktemp "$root/.metadata.XXXXXXXX")
  printf '%s\n' "$2" > "$temp"
  sync -f "$temp"
  mv -fT -- "$temp" "$1"
  sync -f "$root"
}
if [[ ! -e $marker && ! -L $marker ]]; then
  for path in "$data" "$keys" "$identity"; do
    [[ ! -e $path && ! -L $path ]] || fail 'Missing marker for existing storage. Restore its original metadata.'
  done
  write_metadata "$marker" provisioning-v1
fi
[[ -f $marker && ! -L $marker && $(stat -c '%u:%g:%a' "$marker") == 0:0:600 ]] || fail 'Unsafe storage marker.'
state=$(cat "$marker")
[[ $state == provisioning-v1 || $state == ready-v1 ]] || fail 'Unknown storage marker.'
if [[ ! -e $identity && ! -L $identity ]]; then
  [[ $state == provisioning-v1 && ! -e $data && ! -L $data && ! -e $keys && ! -L $keys ]] || fail 'Missing account metadata for existing storage.'
  if ! getent passwd totp-vault >/dev/null; then
    if ! getent group totp-vault >/dev/null; then groupadd --system totp-vault; fi
    useradd --system --no-log-init --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --password '!' --gid totp-vault totp-vault
  fi
  uid=$(id -u totp-vault); gid=$(id -g totp-vault)
  (( uid >= 100 && uid <= 999 && gid >= 100 && gid <= 999 )) || fail 'Account is outside the system UID/GID range.'
  write_metadata "$identity" "$uid $gid"
fi
bash ./persistent-account.sh
uid=$(id -u totp-vault); gid=$(id -g totp-vault)
for path in "$data" "$keys"; do
  if [[ ! -e $path && ! -L $path ]]; then
    [[ $state == provisioning-v1 && ! -e $data/vault.enc && ! -L $data/vault.enc ]] || fail 'Existing storage is incomplete.'
    install -d -o "$uid" -g "$gid" -m 0700 -- "$path"
  fi
  [[ -d $path && ! -L $path && $(stat -c '%u:%g:%a' "$path") == "$uid:$gid:700" ]] || fail "Unexpected storage owner or mode: $path"
done
if [[ $state == ready-v1 || -e $data/vault.enc || -L $data/vault.enc ]]; then
  [[ -f $data/vault.enc && -f $keys/master.key ]] || fail 'Restore the original database and master key together.'
fi
for path in "$data/vault.enc" "$keys/master.key" "$keys/setup.txt" "$data/vault.lock"; do
  if [[ -e $path || -L $path ]]; then
    [[ -f $path && ! -L $path && $(stat -c '%u:%g:%a' "$path") == "$uid:$gid:600" ]] || fail "Unexpected storage file: $path"
  fi
done
# Rename complete files into place. A repeated install of identical assets does
# not interrupt an active service or invalidate pending approvals.
changed=0
copy_asset() {
  local path=$2 temp
  if [[ -f $path && ! -L $path && $(stat -c '%u:%g:%a' "$path") == "0:0:$3" ]] && cmp -s -- "$1" "$path"; then return; fi
  temp=$(mktemp "${path}.XXXXXXXX")
  install -o root -g root -m "$3" -- "$1" "$temp"
  mv -fT -- "$temp" "$path"
  changed=1
}
copy_asset ./restore-service.sh "$system/restore-service.sh" 700
copy_asset ./persistent-account.sh "$system/persistent-account.sh" 700
copy_asset "$src" "$system/totp-vault" 755
for name in totp-vault-bootstrap.service totp-vault.service; do
  copy_asset "./$name" "$system/$name" 644
  copy_asset "$system/$name" "$units/$name" 644
  copy_asset "$system/$name" "/etc/systemd/system/$name" 644
done
sync -f "$root"
systemctl daemon-reload
systemctl enable totp-vault-bootstrap.service totp-vault.service >/dev/null
running_release() {
  local pid exe runtime=/usr/local/lib/totp-vault/totp-vault
  pid=$(systemctl show -p MainPID --value totp-vault.service) || return 1
  [[ $pid =~ ^[1-9][0-9]*$ && -f $runtime && ! -L $runtime ]] || return 1
  # Container root may not read another user's /proc/PID/exe. Check its
  # device and inode as the service account, then compare the trusted file.
  exe=$(setpriv --reuid=totp-vault --regid=totp-vault --clear-groups --no-new-privs \
    stat -Lc '%d:%i' "/proc/$pid/exe" 2>/dev/null) || return 1
  [[ $exe == "$(stat -Lc '%d:%i' "$runtime")" ]] && cmp -s "$src" "$runtime"
}
if (( changed )) || ! running_release; then
  # One systemd transaction observes Before=/Requires= for both jobs.
  systemctl restart totp-vault-bootstrap.service totp-vault.service
else
  systemctl start totp-vault.service
fi
for ((attempt=0; attempt<50; attempt++)); do
  if running_release &&
     systemctl is-active --quiet totp-vault.service &&
     curl --noproxy '*' --max-time 1 -fsS -o /dev/null http://127.0.0.1:17863/ 2>/dev/null; then
    echo 'Persistent vault installed and active at http://127.0.0.1:17863/'
    echo "Persistent host path: $root"
    exit 0
  fi
  sleep 0.1
done
fail 'Service did not become ready. Inspect the two totp-vault systemd units.'
