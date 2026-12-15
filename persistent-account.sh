#!/usr/bin/env bash
# Recreate only the exact non-login service identity recorded on persistent storage.
set -euo pipefail
umask 077

fail() { echo "totp-vault account recovery: $1" >&2; exit 1; }
readonly root=/home/hatch/.local/state/totp-vault
readonly identity="$root/service-account"
mountpoint -q /home/hatch || fail 'persistent home mount is not available'
[[ -d "$root" && ! -L "$root" && $(stat -c '%u:%g:%a' "$root") == 0:0:700 ]] || fail 'persistent root directory is missing or unsafe'
[[ -f "$identity" && ! -L "$identity" ]] || fail 'persistent account identity is missing'
[[ $(stat -c '%u:%g:%a' "$identity") == 0:0:600 ]] || fail 'persistent account identity ownership or mode is unsafe'
read -r saved_uid saved_gid extra < "$identity"
[[ -z ${extra:-} && $saved_uid =~ ^[1-9][0-9]{1,2}$ && $saved_gid =~ ^[1-9][0-9]{1,2}$ ]] || fail 'persistent account identity is invalid'
(( 10#$saved_uid >= 100 && 10#$saved_uid <= 999 && 10#$saved_gid >= 100 && 10#$saved_gid <= 999 )) || fail 'persistent account identity is outside the reserved system range'

exec 9>"$root/account.lock"
flock -x 9
entry=$(getent passwd totp-vault || true)
if [[ -n "$entry" ]]; then
  IFS=: read -r name _ uid gid _ home shell <<< "$entry"
  [[ $uid == "$saved_uid" && $gid == "$saved_gid" ]] || fail 'service UID/GID differs from its persistent identity'
  [[ $home == /nonexistent && $shell == /usr/sbin/nologin ]] || fail 'service account home or shell is unsafe'
  [[ $(id -G totp-vault) == "$saved_gid" ]] || fail 'service account has unexpected supplementary groups'
  group=$(getent group "$saved_gid" || true)
  [[ ${group%%:*} == totp-vault ]] || fail 'service primary group does not match'
  shadow=$(getent shadow totp-vault || true)
  [[ -n "$shadow" ]] || fail 'service password entry is missing or exposed'
  password_field=$(cut -d: -f2 <<< "$shadow")
  [[ $password_field == '!'* || $password_field == '*' ]] || fail 'service account password is not locked'
  exit 0
fi

uid_owner=$(getent passwd "$saved_uid" || true)
[[ -z $uid_owner ]] || fail 'saved UID has been allocated to another account'
group_entry=$(getent group totp-vault || true)
if [[ -n "$group_entry" ]]; then
  IFS=: read -r _ _ gid _ <<< "$group_entry"
  [[ $gid == "$saved_gid" ]] || fail 'existing service group differs from its persistent identity'
else
  gid_owner=$(getent group "$saved_gid" || true)
  [[ -z $gid_owner ]] || fail 'saved GID has been allocated to another group'
  groupadd --system --gid "$saved_gid" totp-vault
fi
useradd --system --no-log-init --uid "$saved_uid" --gid "$saved_gid" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --password '!' totp-vault
entry=$(getent passwd totp-vault || true)
IFS=: read -r name _ uid gid _ home shell <<< "$entry"
[[ $uid == "$saved_uid" && $gid == "$saved_gid" && $home == /nonexistent && $shell == /usr/sbin/nologin ]] || fail 'restored service identity did not match'
[[ $(id -G totp-vault) == "$saved_gid" ]] || fail 'restored service account has extra groups'
